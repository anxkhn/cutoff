"""`cutoff doctor`: check that the install, the control plane, the hooks and the halt state are
in shape, and print the command that fixes each problem. Read only: it never writes a file,
creates the token or starts the server."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cutoff import __version__, config

OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "-"

DOCTOR_EPILOG = """\
Read only: doctor writes nothing, does not create the admin token and does not start the
control plane. Warnings are things a first run usually lacks (no control plane yet, an agent
without a hook); problems break the kill switch (a hook that calls a missing executable, an
admin token other users can read).

exit codes: 0 no problems (warnings allowed), 1 at least one problem, 2 usage error
"""

_GATE_RE = re.compile(
    r"""(?:'([^']+)'|"([^"]+)"|([^\s"';]+))(?:\s+-m\s+cutoff\.cli)?\s+gate\s+--agent"""
)


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "doctor",
        help="check the install, control plane, hooks and halt state (read only)",
        description="Check that Cutoff is installed where hooks can find it, that the control "
        "plane answers, which agents have the gate hook, whether a halt is in effect, and that "
        "the admin token is private. Prints the fix for each problem.",
        epilog=DOCTOR_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--home", type=Path, default=None, help="home whose agent hooks to check (default: ~)"
    )
    p.add_argument("--json", action="store_true", help="JSON output")
    p.set_defaults(func=cmd_doctor)


def _short(path: Path | str, home: Path) -> str:
    text = str(path)
    root = str(home)
    return "~" + text[len(root) :] if text == root or text.startswith(root + "/") else text


def _home_arg(home: Path) -> str:
    return "~" if home == Path.home() else shlex.quote(str(home))


def check_install() -> Check:
    from cutoff.integrations import hooks

    base, warning = hooks.default_gate_base()
    if warning:
        return Check(
            "install",
            WARN,
            warning,
            "uv tool install git+https://github.com/anxkhn/cutoff, then reinstall the hooks",
        )
    return Check("install", OK, f"hooks will call {shlex.join(base)}")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def check_cutoff_home() -> tuple[Check, Path]:
    home = Path(os.environ.get("CUTOFF_HOME", Path.home() / ".cutoff")).expanduser()
    if not home.exists():
        return Check("cutoff home", OK, f"{home} (created on first use)"), home
    mode = _mode(home)
    if mode & 0o077:
        return (
            Check(
                "cutoff home",
                FAIL,
                f"{home} is mode {mode:o}; other users can read the ledger and halt files",
                f"chmod 700 {shlex.quote(str(home))}",
            ),
            home,
        )
    return Check("cutoff home", OK, f"{home} (mode {mode:o})"), home


def check_token(cutoff_home: Path) -> Check:
    env = os.environ.get("CUTOFF_TOKEN", "")
    if env and not env.startswith("crt_"):
        return Check(
            "admin token",
            WARN,
            "CUTOFF_TOKEN holds the admin token, and every agent started from this shell "
            "inherits it",
            "unset CUTOFF_TOKEN; Cutoff reads $CUTOFF_HOME/token on its own",
        )
    token = cutoff_home / "token"
    if not token.exists():
        return Check("admin token", OK, "not created yet; `cutoff serve` creates it (mode 600)")
    mode = _mode(token)
    if mode & 0o077:
        return Check(
            "admin token",
            FAIL,
            f"{token} is mode {mode:o}; anyone who can read it can kill runs and resume halts",
            f"chmod 600 {shlex.quote(str(token))}",
        )
    return Check("admin token", OK, f"{token} (mode {mode:o})")


def plane_status(timeout: float = 1.0) -> str:
    """ "up", "down", "untrusted" (something answers but cannot prove it holds our token) or
    "no-token" (something answers and this CUTOFF_HOME has no token yet). Never creates the
    token file."""
    from cutoff import http
    from cutoff.control.client import Client

    url = config.server_url()
    has_token = (
        bool(os.environ.get("CUTOFF_TOKEN"))
        or (
            Path(os.environ.get("CUTOFF_HOME", Path.home() / ".cutoff")).expanduser() / "token"
        ).exists()
    )
    if not has_token:
        r = http.request("GET", f"{url.rstrip('/')}/healthz", timeout=timeout)
        return "no-token" if r.status == 200 else "down"
    if Client(url).up(timeout=timeout):
        return "up"
    r = http.request("GET", f"{url.rstrip('/')}/healthz", timeout=timeout)
    return "untrusted" if r.status == 200 else "down"


def check_control_plane() -> Check:
    url = config.server_url()
    try:
        state = plane_status()
    except Exception as e:  # noqa: BLE001 - doctor reports, never crashes
        return Check("control plane", FAIL, f"{url}: {type(e).__name__}: {e}", "cutoff serve")
    if state == "up":
        return Check("control plane", OK, f"answering at {url}")
    if state in ("no-token", "untrusted"):
        return Check(
            "control plane",
            FAIL,
            f"something answers at {url} but cannot prove it holds this CUTOFF_HOME's token "
            "(a control plane started with another CUTOFF_HOME, or another program on the port)",
            "run cutoff with the same CUTOFF_HOME as `cutoff serve`, or stop whatever holds the "
            "port and start `cutoff serve`",
        )
    hint = "" if "CUTOFF_URL" in os.environ else " (default port; set CUTOFF_URL if you moved it)"
    return Check(
        "control plane",
        WARN,
        f"nothing answers at {url}{hint}. Kills still work from the CLI, but hooks only see "
        "halt files",
        "cutoff serve   (leave it running in its own terminal or a service)",
    )


def check_halt() -> Check:
    from cutoff.control import haltfiles

    g = haltfiles.global_halt()
    runs_dir = haltfiles.runs_dir(create=False)
    halted = sum(1 for _ in runs_dir.iterdir()) if runs_dir.is_dir() else 0
    runs = f"; {halted} halted run(s)" if halted else ""
    if g is not None:
        reason = g.get("reason") or "no reason recorded"
        return Check(
            "halt",
            WARN,
            f"global halt is ON ({reason!r}): every hooked agent is denied{runs}",
            "cutoff resume   (once you are sure the fleet may run again)",
        )
    return Check("halt", OK, f"no global halt{runs}")


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _hook_text(agent: str, home: Path) -> tuple[Path, Path, str]:
    """(agent config dir, file that should hold the hook, the gate command text found)."""
    from cutoff.integrations import hooks

    paths = hooks.agent_paths(agent, home)
    if agent == "opencode":
        plugin = paths["plugin"]
        lines = [ln for ln in _read(plugin).splitlines() if hooks.GATE_CMD_MARKER in ln]
        gate = ""
        if lines:
            try:
                gate = shlex.join(json.loads(lines[0].split("=", 1)[1].split("//")[0]))
            except (ValueError, IndexError):
                gate = lines[0]
        elif plugin.exists():
            gate = "cutoff gate --agent opencode"
        return plugin.parent.parent, plugin, gate
    if agent == "hermes":
        cfg, script = paths["config"], paths["script"]
        if str(script) not in _read(cfg) and "cutoff-gate.sh" not in _read(cfg):
            return cfg.parent, cfg, ""
        gate = next((ln for ln in _read(script).splitlines() if " gate --agent" in ln), "")
        return cfg.parent, script, gate
    key = "hooks" if agent == "copilot" else "settings"
    f = paths[key]
    root = f.parent.parent if agent == "copilot" else f.parent
    m = _GATE_RE.search(_read(f))
    return root, f, m.group(0) if m else ""


def _gate_executable(gate: str) -> str | None:
    """The program a hook's gate command starts, or None when it uses `cutoff` from PATH."""
    m = _GATE_RE.search(gate)
    if not m:
        return None
    exe = next(g for g in m.groups() if g)
    if exe in ("cutoff", "${CUTOFF_BIN:-cutoff}"):
        return None
    return exe


def check_agent(agent: str, home: Path) -> Check:
    from cutoff.integrations import hooks

    root, where, gate = _hook_text(agent, home)
    install = f"cutoff hooks install --agent {agent} --home {_home_arg(home)} --yes"
    if agent == "hermes":
        install += " --trust"
    if not gate:
        if not root.is_dir():
            return Check(agent, SKIP, f"not found ({_short(root, home)} does not exist)")
        return Check(agent, WARN, f"found {_short(root, home)}, but no Cutoff gate hook", install)
    exe = _gate_executable(gate)
    if exe is None:
        if shutil.which("cutoff") is None:
            return Check(
                agent,
                FAIL,
                f"hook in {_short(where, home)} calls `cutoff` from PATH, and there is none",
                install,
            )
    elif not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        return Check(
            agent,
            FAIL,
            f"hook in {_short(where, home)} calls {exe}, which no longer exists; tool calls are "
            "not gated",
            install,
        )
    elif hooks.is_ephemeral(exe):
        return Check(
            agent,
            WARN,
            f"hook in {_short(where, home)} calls {exe}, which lives in a cache or temp dir and "
            "can disappear",
            "uv tool install git+https://github.com/anxkhn/cutoff, then " + install,
        )
    test = f"cutoff hooks test --agent {agent} --home {_home_arg(home)}"
    return Check(agent, OK, f"gate hook in {_short(where, home)}; try it: {test}")


def run_checks(home: Path) -> list[Check]:
    from cutoff.integrations import payloads

    checks = [check_install()]
    home_check, cutoff_home = check_cutoff_home()
    checks += [home_check, check_token(cutoff_home), check_control_plane(), check_halt()]
    checks += [check_agent(a, home) for a in payloads.AGENTS]
    return checks


def render(checks: list[Check]) -> str:
    width = max(len(c.name) for c in checks)
    out = [f"cutoff doctor: cutoff {__version__}, Python {platform.python_version()}"]
    for c in checks:
        out.append(f"  {c.status:<4}  {c.name:<{width}}  {c.detail}")
        if c.fix and c.status != OK:
            out.append(f"        {'':<{width}}  fix: {c.fix}")
    fails = sum(1 for c in checks if c.status == FAIL)
    warns = sum(1 for c in checks if c.status == WARN)
    if fails:
        out.append(f"{fails} problem(s), {warns} warning(s). Run the fix lines above, then doctor.")
    elif warns:
        out.append(f"no problems, {warns} warning(s).")
    else:
        out.append("no problems. Rehearse a kill with `cutoff drill`.")
    return "\n".join(out) + "\n"


def cmd_doctor(args: argparse.Namespace) -> int:
    home = (args.home or Path.home()).expanduser()
    if not home.is_dir():
        print(f"cutoff doctor: --home {home} is not a directory", file=sys.stderr)
        return 2
    checks = run_checks(home)
    if args.json:
        doc: dict[str, Any] = {
            "ok": not any(c.status == FAIL for c in checks),
            "version": __version__,
            "checks": [asdict(c) for c in checks],
        }
        print(json.dumps(doc, indent=2))
    else:
        from cutoff.term import emit

        emit(render(checks).splitlines(), details=True)
    return 1 if any(c.status == FAIL for c in checks) else 0
