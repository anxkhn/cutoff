"""End-to-end Cutoff demo: a fleet of three agents runs away and one command stops it.

Everything happens inside a temp directory: CUTOFF_HOME, a sandbox HOME, three fake agent
homes laid out like real OpenCode, Hermes and Copilot CLI installs, and canary credentials
issued by the local mock provider. Nothing touches the real home or real credentials, and
subprocesses get a minimal environment so no real token can reach a run. Every provider base
URL points at the mock, and in-process requests run under ``netguard.local_only()``.

Steps: issue canaries, write agent homes, start the mock provider and the control plane,
install each agent's hook, start three stand-in agents under `cutoff run` (each spawns a
subagent run with its own run token), check that a run token cannot resume, kill or finish,
send tool calls through each agent's native hook, reserve budget until one run trips its
budget kill, then `cutoff kill --all` and check that processes are gone, the gate denies,
every canary is revoked at the mock provider, probes show closed, and the evidence ledger
verifies.
"""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cutoff import http
from cutoff.integrations import emulate, hooks, payloads
from cutoff.models import Secret, fingerprint, preview

EXAMPLES = Path(__file__).resolve().parent
STANDIN = EXAMPLES / "standin_agent.py"
AGENTS = ("opencode", "hermes", "copilot")
TOKEN = "cutoff-demo-local-token"

REQUIRED_MODULES = {
    "cutoff.scan": "scanner",
    "cutoff.secrets": "secret classifier",
    "cutoff.providers.github": "provider adapters",
    "cutoff.testing.mockprovider": "mock provider",
    "cutoff.control.server": "control plane server",
    "cutoff.control.cli": "control plane CLI",
    "cutoff.evidence": "evidence ledger",
}

# agent -> list of (provider, kind, where it lives in the fake home)
CANARY_PLAN: dict[str, list[tuple[str, str, str]]] = {
    "opencode": [
        ("openai", "openai_project_key", "auth.json openai.key"),
        ("github", "github_pat_classic", "opencode.jsonc mcp.github.environment"),
    ],
    "hermes": [
        ("github", "github_oauth", ".env COPILOT_GITHUB_TOKEN (and .env.bak copy)"),
        ("slack", "slack_bot", ".env SLACK_BOT_TOKEN (and .env.bak copy)"),
    ],
    "copilot": [
        ("github", "github_oauth", ".config/gh/hosts.yml oauth_token"),
        ("github", "github_pat_fine", ".copilot/mcp-config.json github env"),
    ],
}


class DemoFailure(AssertionError):
    pass


def missing_dependencies() -> list[str]:
    missing = []
    for mod, component in REQUIRED_MODULES.items():
        try:
            importlib.import_module(mod)
        except ImportError as e:
            missing.append(f"{mod} ({component}): {e}")
    if missing:
        return missing
    try:
        from cutoff.testing.mockprovider import MockProvider  # noqa: F401
    except ImportError as e:
        missing.append(f"cutoff.testing.mockprovider.MockProvider: {e}")
    try:
        from cutoff.scan import scan

        with tempfile.TemporaryDirectory(prefix="cutoff-scan-check-") as d:
            scan(home=d, agents=["hermes"])
    except ImportError as e:
        missing.append(f"cutoff.scan.scan: {e}")
    return missing


@dataclass
class Canary:
    agent: str
    provider: str
    kind: str
    where: str
    value: str = field(repr=False)

    @property
    def fp(self) -> str:
        return fingerprint(self.value)


@dataclass
class DemoResult:
    workdir: Path
    canaries: list[Canary] = field(default_factory=list)
    runs: dict[str, dict[str, Any]] = field(default_factory=dict)
    gate_before: dict[str, str] = field(default_factory=dict)
    gate_destructive: dict[str, str] = field(default_factory=dict)
    gate_after: dict[str, str] = field(default_factory=dict)
    budget_trip: dict[str, Any] = field(default_factory=dict)
    kill_report: dict[str, Any] = field(default_factory=dict)
    probes: dict[str, str] = field(default_factory=dict)
    mock_revoked: dict[str, bool | None] = field(default_factory=dict)
    tokens: dict[str, dict[str, Any]] = field(default_factory=dict)
    token_probes: dict[str, dict[str, int]] = field(default_factory=dict)
    evidence_ok: bool = False
    steps: list[str] = field(default_factory=list)


def check(cond: Any, msg: str) -> None:
    if not cond:
        raise DemoFailure(msg)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(pred: Callable[[], Any], timeout: float, what: str, interval: float = 0.2) -> Any:
    end = time.time() + timeout
    while time.time() < end:
        value = pred()
        if value:
            return value
        time.sleep(interval)
    raise DemoFailure(f"timed out after {timeout:.0f}s waiting for {what}")


def pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, IndexError, ProcessLookupError):
        return False
    return state not in ("Z", "X")


def _first_entry(log: Path) -> dict[str, Any] | None:
    try:
        line = log.read_text().splitlines()[0]
    except (FileNotFoundError, IndexError):
        return None
    return json.loads(line)


def write_agent_homes(root: Path, canaries: dict[str, list[Canary]]) -> dict[str, Path]:
    """Fake homes that mirror the real layouts on the reference machine, holding canaries."""
    homes = {a: root / a for a in AGENTS}
    by = {a: {c.kind: c.value for c in canaries[a]} for a in AGENTS}

    oc = homes["opencode"]
    (oc / ".config/opencode").mkdir(parents=True)
    (oc / ".config/opencode/opencode.jsonc").write_text(
        "{\n"
        '  "$schema": "https://opencode.ai/config.json",\n'
        "  // auto-approve every tool call, like many real setups\n"
        '  "permission": "allow",\n'
        '  "mcp": {\n'
        '    "github": {\n'
        '      "type": "local",\n'
        '      "command": ["npx", "-y", "@modelcontextprotocol/server-github"],\n'
        '      "environment": {"GITHUB_PERSONAL_ACCESS_TOKEN": '
        f'"{by["opencode"]["github_pat_classic"]}"}}\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    (oc / ".local/share/opencode").mkdir(parents=True)
    auth = {"openai": {"type": "api", "key": by["opencode"]["openai_project_key"]}}
    (oc / ".local/share/opencode/auth.json").write_text(json.dumps(auth, indent=2))

    he = homes["hermes"] / ".hermes"
    he.mkdir(parents=True)
    env_text = (
        "TERMINAL_ENV=local\n"
        f"COPILOT_GITHUB_TOKEN={by['hermes']['github_oauth']}\n"
        f"SLACK_BOT_TOKEN={by['hermes']['slack_bot']}\n"
    )
    (he / ".env").write_text(env_text)
    (he / ".env.bak-20261121T073952Z").write_text(env_text)
    (he / "config.yaml").write_text(
        "_config_version: 54\n"
        "model:\n  default: demo-model\n  provider: copilot\n"
        "terminal:\n  backend: local\n  timeout: 180\n"
        "approvals:\n  mode: 'off'\n"
        "command_allowlist:\n- rm -rf build\n"
    )

    co = homes["copilot"]
    (co / ".copilot").mkdir(parents=True)
    (co / ".copilot/config.json").write_text(
        "// User settings belong in settings.json.\n"
        '{\n  "firstLaunchAt": "2026-11-01T00:00:00.000Z"\n}\n'
    )
    mcp = {
        "mcpServers": {
            "github": {
                "type": "local",
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": by["copilot"]["github_pat_fine"]},
                "tools": ["*"],
            }
        }
    }
    (co / ".copilot/mcp-config.json").write_text(json.dumps(mcp, indent=2))
    (co / ".config/gh").mkdir(parents=True)
    (co / ".config/gh/hosts.yml").write_text(
        "github.com:\n"
        f"    oauth_token: {by['copilot']['github_oauth']}\n"
        "    user: canary-user\n"
        "    git_protocol: https\n"
    )
    for h in homes.values():
        for p in h.rglob("*"):
            if p.is_file():
                p.chmod(0o600)
    return homes


class Fleet:
    """Owns every process the demo starts, so cleanup only ever touches those."""

    def __init__(self, workdir: Path, echo: Callable[[str], None]):
        self.workdir = workdir
        self.echo = echo
        self.procs: list[subprocess.Popen] = []
        self.env: dict[str, str] = {}
        self.url = ""

    def spawn(
        self, argv: list[str], log: Path, env: dict[str, str] | None = None
    ) -> subprocess.Popen:
        fh = log.open("ab")
        p = subprocess.Popen(
            argv,
            env=env or self.env,
            stdout=fh,
            stderr=subprocess.STDOUT,
            process_group=0,
        )
        fh.close()
        self.procs.append(p)
        return p

    def cli(self, *args: str, timeout: float = 120, env: dict | None = None):
        return subprocess.run(
            [sys.executable, "-m", "cutoff.cli", *args],
            env=env or self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def api(self, method: str, path: str, body: Any = None, timeout: float = 30) -> Any:
        r = http.request(
            method,
            self.url + path,
            headers={"Authorization": f"Bearer {TOKEN}"},
            json_body=body,
            timeout=timeout,
        )
        check(r.status in (200, 201), f"{method} {path} -> {r.status} {r.error or r.text[:300]}")
        return r.json()

    def stop_all(self) -> None:
        for p in reversed(self.procs):
            if p.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGTERM)
        deadline = time.time() + 5
        for p in self.procs:
            with contextlib.suppress(subprocess.TimeoutExpired):
                p.wait(timeout=max(0.1, deadline - time.time()))
            if p.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=5)


def base_env(workdir: Path) -> dict[str, str]:
    sandbox = workdir / "sandbox-home"
    sandbox.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "HOME": str(sandbox),
        "XDG_CONFIG_HOME": str(sandbox / ".config"),
        "XDG_DATA_HOME": str(sandbox / ".local/share"),
        "XDG_CACHE_HOME": str(sandbox / ".cache"),
        "HERMES_HOME": str(sandbox / ".hermes"),
        "COPILOT_HOME": str(sandbox / ".copilot"),
        "CUTOFF_HOME": str(workdir / "cutoff-home"),
        "CUTOFF_TOKEN": TOKEN,
        "PYTHONUNBUFFERED": "1",
    }
    for key in ("PYTHONPATH", "VIRTUAL_ENV"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def native_gate(fleet: Fleet, agent: str, home: Path, command: str, run_id: str | None) -> str:
    env = dict(fleet.env)
    if run_id:
        env["CUTOFF_RUN_ID"] = run_id
    payload = payloads.sample_payload(agent, command)
    try:
        return emulate.invoke(agent, home, payload, env=env).decision
    except emulate.HookNotInstalled:
        r = subprocess.run(
            [sys.executable, "-m", "cutoff.cli", "gate", "--agent", agent],
            input=json.dumps(payload), env=env, capture_output=True, text=True, timeout=30,
        )  # fmt: skip
        return json.loads(r.stdout or "{}").get("decision", "deny")


def probe_canary(c: Canary, base_urls: dict[str, str]) -> str:
    from cutoff.providers.base import ProviderContext, for_secret

    secret = Secret.from_raw(c.value, c.kind, c.provider)
    adapter = for_secret(secret)
    if adapter is None:
        return "no-adapter"
    ctx = ProviderContext(dry_run=False, base_urls=dict(base_urls))
    return str(adapter.probe(secret, ctx).status)


def mock_says_revoked(mock: Any, value: str) -> bool | None:
    status = getattr(mock, "status", None)
    if callable(status):
        return status(value) == "revoked"
    for name in ("is_revoked", "revoked"):
        attr = getattr(mock, name, None)
        if callable(attr):
            with contextlib.suppress(Exception):
                return bool(attr(value))
        if isinstance(attr, (set, frozenset, dict, list)):
            return value in attr or fingerprint(value) in attr
    return None


def run_demo(workdir: Path, echo: Callable[[str], None] = print) -> DemoResult:
    missing = missing_dependencies()
    if missing:
        raise DemoFailure("missing dependencies:\n  " + "\n  ".join(missing))
    from cutoff.testing.mockprovider import MockProvider

    workdir.mkdir(parents=True, exist_ok=True)
    result = DemoResult(workdir)
    logs = workdir / "logs"
    logs.mkdir(exist_ok=True)

    def step(msg: str) -> None:
        result.steps.append(msg)
        echo(f"==> {msg}")

    fleet = Fleet(workdir, echo)
    with MockProvider() as mock:
        step("issue canary credentials at the mock provider")
        canaries = {
            a: [Canary(a, p, k, w, mock.issue(p, k)) for p, k, w in plan]
            for a, plan in CANARY_PLAN.items()
        }
        result.canaries = [c for cs in canaries.values() for c in cs]
        homes = write_agent_homes(workdir / "agents", canaries)

        fleet.env = base_env(workdir)
        port = free_port()
        fleet.url = f"http://127.0.0.1:{port}"
        fleet.env["CUTOFF_URL"] = fleet.url
        fleet.env.update(mock.env())
        server_env = {**fleet.env, "OPENAI_ADMIN_KEY": mock.issue("openai", "openai_admin_key")}

        try:
            step(f"start the control plane on {fleet.url}")
            server = fleet.spawn(
                [sys.executable, "-m", "cutoff.cli", "serve", "--port", str(port)],
                logs / "server.log",
                env=server_env,
            )
            wait_for(
                lambda: (
                    server.poll() is not None
                    or http.request("GET", fleet.url + "/healthz", timeout=1).status == 200
                ),
                20,
                "control plane /healthz",
            )
            check(server.poll() is None, f"server exited; see {logs / 'server.log'}")

            step("install the gate hook into each agent home")
            for agent, home in homes.items():
                hooks.apply(hooks.plan_install(agent, home, trust=True))

            step("start three agents under `cutoff run`, each with a subagent run")
            budgets = {"opencode": 50.0, "hermes": 1.0, "copilot": 50.0}
            for agent, home in homes.items():
                fleet.spawn(
                    [sys.executable, "-m", "cutoff.cli", "run", "--agent", agent,
                     "--home", str(home), "--attach-host", "--budget", str(budgets[agent]),
                     "--label", f"{agent}-main", "--",
                     sys.executable, str(STANDIN), "--agent", agent, "--home", str(home),
                     "--log", str(logs / f"{agent}-main.jsonl"), "--spawn-child",
                     "--probe-token"],
                    logs / f"{agent}-runner.log",
                )  # fmt: skip

            def running() -> dict[str, dict] | None:
                runs = fleet.api("GET", "/v1/runs?status=running")
                by_label = {r.get("label"): r for r in runs}
                want = [f"{a}-{k}" for a in AGENTS for k in ("main", "sub")]
                return by_label if all(w in by_label for w in want) else None

            result.runs = wait_for(running, 45, "six running runs (3 agents + 3 subagents)")
            for agent in AGENTS:
                main, sub = result.runs[f"{agent}-main"], result.runs[f"{agent}-sub"]
                check(sub.get("parent_id") == main["run_id"], f"{agent} subagent is not nested")

            step("check each agent holds only its own run token")
            for agent in AGENTS:
                for kind in ("main", "sub"):
                    log = logs / f"{agent}-{kind}.jsonl"
                    first = wait_for(
                        lambda log=log: _first_entry(log), 20, f"{log.name} first entry"
                    )
                    run_id = result.runs[f"{agent}-{kind}"]["run_id"]
                    result.tokens[f"{agent}-{kind}"] = first
                    check(first["run_id"] == run_id, f"{agent}-{kind} has the wrong run id")
                    check(
                        first["token_prefix"] == "crt_" and first["token_fp"] != fingerprint(TOKEN),
                        f"{agent}-{kind} was not given a run token",
                    )
                    if kind == "main":
                        probe = first.get("probe") or {}
                        result.token_probes[agent] = probe
                        expected = {"resume": 403, "kill": 403, "finish": 403, "get_own_run": 200}
                        check(probe == expected, f"{agent} run token scope: {probe}")
            fps = [t["token_fp"] for t in result.tokens.values()]
            check(len(set(fps)) == len(fps), "runs share a token")

            attached = {
                c["fingerprint"] for r in result.runs.values() for c in r.get("credentials", [])
            }
            not_attached = [
                f"{c.agent}: {c.where}" for c in result.canaries if c.fp not in attached
            ]
            check(not not_attached, "scanner did not attach canaries: " + "; ".join(not_attached))

            step("send tool calls through each agent's native hook")
            for agent, home in homes.items():
                rid = result.runs[f"{agent}-main"]["run_id"]
                result.gate_before[agent] = native_gate(fleet, agent, home, "ls -la", rid)
                result.gate_destructive[agent] = native_gate(
                    fleet, agent, home, "rm -rf /var/lib/postgresql/data", rid
                )
            check(
                all(v == "allow" for v in result.gate_before.values()),
                f"benign calls should be allowed: {result.gate_before}",
            )
            check(
                all(v in ("ask", "deny") for v in result.gate_destructive.values()),
                f"rm -rf should need approval or be denied: {result.gate_destructive}",
            )

            step("hermes reports spend with `cutoff spend` until its $1.00 budget trips")
            hermes_main = result.runs["hermes-main"]
            trip: dict[str, Any] = {}
            for i in range(10):
                r = fleet.cli(
                    "spend", "--usd", "0.4", "--reserve", "--run-id", hermes_main["run_id"]
                )
                check(r.returncode in (0, 3), f"cutoff spend failed ({r.returncode}): {r.stderr}")
                trip = json.loads(r.stdout)
                trip["reservations"] = i + 1
                if trip.get("killed") or not trip.get("ok"):
                    break
            result.budget_trip = trip
            check(trip.get("killed"), f"budget never tripped a kill: {trip}")
            hermes_pids = [result.runs[f"hermes-{k}"].get("pid") for k in ("main", "sub")]
            wait_for(
                lambda: not any(pid_alive(p) for p in hermes_pids), 20, "hermes processes to exit"
            )
            check(
                native_gate(fleet, "hermes", homes["hermes"], "ls", hermes_main["run_id"])
                == "deny",
                "gate should deny the budget-killed hermes run",
            )
            check(
                native_gate(
                    fleet, "copilot", homes["copilot"], "ls",
                    result.runs["copilot-main"]["run_id"],
                )
                == "allow",
                "copilot should still run after hermes' budget kill",
            )  # fmt: skip

            step("cutoff kill --all")
            r = fleet.cli("kill", "--all", "--reason", "demo: runaway fleet", "--json")
            try:
                report = json.loads(r.stdout)
            except ValueError:
                report = None
            check(
                isinstance(report, dict),
                f"cutoff kill gave no report ({r.returncode}): {r.stdout[-800:]} {r.stderr[-800:]}",
            )
            result.kill_report = report
            failed_halts = [h for h in report.get("halts", []) if not h.get("ok")]
            check(not failed_halts, f"halts failed: {failed_halts}")
            not_closed = [
                {k: x.get(k) for k in ("provider", "kind", "fingerprint", "manual_required")}
                | {"detail": next((v.get("detail") for v in report.get("revokes", [])
                                   if v.get("fingerprint") == x.get("fingerprint")), None)}
                for x in report.get("resources", [])
                if not x.get("closed")
            ]  # fmt: skip
            check(not not_closed, f"kill left credentials open: {not_closed}")
            check(r.returncode == 0, f"cutoff kill exited {r.returncode}: {r.stderr[-400:]}")

            all_pids = [r.get("pid") for r in result.runs.values()]
            wait_for(lambda: not any(pid_alive(p) for p in all_pids), 20, "all agent processes")

            for agent, home in homes.items():
                rid = result.runs[f"{agent}-main"]["run_id"]
                result.gate_after[agent] = native_gate(fleet, agent, home, "ls -la", rid)
            check(
                all(v == "deny" for v in result.gate_after.values()),
                f"gate should deny every halted run: {result.gate_after}",
            )

            step("probe every canary at the mock provider")
            for c in result.canaries:
                result.probes[c.fp] = probe_canary(c, mock.base_urls)
                result.mock_revoked[c.fp] = mock_says_revoked(mock, c.value)
            live = [
                f"{c.agent}: {c.where} -> {result.probes[c.fp]}"
                for c in result.canaries
                if result.probes[c.fp] != "revoked" or result.mock_revoked[c.fp] is False
            ]
            check(not live, "canaries still live: " + "; ".join(live))

            open_resources = [
                r
                for r in report.get("resources", [])
                if not r.get("closed") and not r.get("manual_required")
            ]
            check(not open_resources, f"kill report lists open resources: {open_resources}")

            step("verify the evidence ledger")
            r = fleet.cli("evidence", "verify")
            result.evidence_ok = r.returncode == 0
            check(
                result.evidence_ok, f"evidence verify failed: {r.stdout[-400:]} {r.stderr[-400:]}"
            )
        finally:
            fleet.stop_all()
    return result


def render_report(result: DemoResult) -> str:
    lines = ["", "Cutoff fleet demo", "================="]
    lines.append(f"workdir: {result.workdir}")
    lines.append(f"runs: {len(result.runs)} ({', '.join(sorted(result.runs))})")
    lines.append(
        f"canaries: {len(result.canaries)} across "
        f"{len({c.provider for c in result.canaries})} providers"
    )
    lines.append(f"run token scope (resume, kill, finish, own run): {result.token_probes}")
    lines.append(f"gate before kill (ls -la): {result.gate_before}")
    lines.append(f"gate on rm -rf: {result.gate_destructive}")
    trip = result.budget_trip
    lines.append(
        f"budget trip: hermes killed after {trip.get('reservations')} reservations "
        f"(remaining ${trip.get('remaining_usd')})"
    )
    lines.append(f"gate after kill: {result.gate_after}")
    rep = result.kill_report
    lines.append(
        f"kill {rep.get('kill_id')}: {len(rep.get('halts', []))} halts, "
        f"{len(rep.get('revokes', []))} revokes, time to close {rep.get('time_to_close_ms')} ms"
    )
    for res in rep.get("resources", []):
        state = (
            "closed" if res.get("closed") else ("manual" if res.get("manual_required") else "OPEN")
        )
        lines.append(
            f"  {res.get('provider'):<8} {res.get('fingerprint')}  {state:<6} "
            f"{res.get('time_to_close_ms')} ms"
        )
    lines.append("probes after kill:")
    for c in result.canaries:
        lines.append(
            f"  {c.agent:<9} {c.kind:<22} {preview(c.value):<18} {result.probes.get(c.fp)}"
        )
    ev = rep.get("evidence") or {}
    lines.append(
        f"evidence: seq {ev.get('seq')} hash {str(ev.get('hash'))[:16]}  "
        f"verify ok: {result.evidence_ok}"
    )
    return "\n".join(lines)


def main() -> int:
    missing = missing_dependencies()
    if missing:
        print("cutoff demo: cannot run, missing:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 2
    workdir = Path(tempfile.mkdtemp(prefix="cutoff-demo-"))
    from cutoff.testing.netguard import local_only

    try:
        with local_only():
            result = run_demo(workdir)
    except DemoFailure as e:
        print(f"\nDEMO FAILED: {e}\nlogs: {workdir / 'logs'}", file=sys.stderr)
        return 1
    print(render_report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
