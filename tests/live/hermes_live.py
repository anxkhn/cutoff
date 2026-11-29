"""Live agent test: Hermes Agent's pre_tool_call path, in-process from source, against Cutoff.

Does not run the `hermes` CLI. Starts a temp Cutoff control plane, writes the Hermes hook with
`cutoff hooks install --agent hermes --home TMP --trust`, then for each case runs
tests/live/hermes_child.py with Hermes's own venv python, HOME and HERMES_HOME pointed at TMP and
the CUTOFF_* variables `cutoff run` would give the agent. The child sends real tool calls through
`model_tools.handle_function_call`, so an allowed `terminal` call really runs (inside TMP).

Usage: .venv/bin/python tests/live/hermes_live.py
Set HERMES_SRC to the Hermes Agent source tree (default ~/.hermes/hermes-agent) and
CUTOFF_LIVE_SRC=/path/to/checkout/src to run the gate from another checkout.
Output: $CUTOFF_LIVE_OUT/hermes/summary.json (default $TMPDIR/cutoff-live-transcripts).
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CUTOFF = str(REPO / ".venv" / "bin" / "cutoff")
HERMES_SRC = Path(os.environ.get("HERMES_SRC") or Path.home() / ".hermes" / "hermes-agent")
HERMES_PY = str(HERMES_SRC / "venv" / "bin" / "python")
CHILD = str(Path(__file__).with_name("hermes_child.py"))
TMP = Path(tempfile.gettempdir())
OUT = Path(os.environ.get("CUTOFF_LIVE_OUT") or TMP / "cutoff-live-transcripts") / "hermes"
TAG = os.environ.get("CUTOFF_LIVE_TAG") or uuid.uuid4().hex[:8]
BASE = TMP / f"cutoff-live-hermes-{TAG}"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Plane:
    def __init__(self, base: Path):
        self.base = base
        self.home = base / "home"
        self.cutoff_home = base / "cutoff"
        self.work = base / "work"
        for d in (self.home, self.cutoff_home, self.work):
            d.mkdir(parents=True, exist_ok=True)
        base.chmod(0o700)
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "CUTOFF_HOME": str(self.cutoff_home),
            "CUTOFF_URL": self.url,
            "LANG": "C.UTF-8",
        }
        if os.environ.get("CUTOFF_LIVE_SRC"):
            # Run the gate from another checkout's src/ directory.
            self.env["PYTHONPATH"] = os.environ["CUTOFF_LIVE_SRC"]
        self.server: subprocess.Popen | None = None

    def start(self) -> None:
        log = open(self.base / "serve.log", "a")
        self.server = subprocess.Popen(
            [CUTOFF, "serve", "--port", str(self.port), "-v"],
            env=self.env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(100):
            try:
                urllib.request.urlopen(self.url + "/healthz", timeout=0.5).read()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("cutoff serve did not start")

    def stop(self) -> None:
        if self.server and self.server.poll() is None:
            os.killpg(self.server.pid, signal.SIGTERM)
            self.server.wait(10)

    def admin(self) -> str:
        return (self.cutoff_home / "token").read_text().strip()

    def api(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        req = urllib.request.Request(
            self.url + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": f"Bearer {token or self.admin()}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read() or b"null")

    def register(self, label: str) -> tuple[str, str]:
        res = self.api("POST", "/v1/runs", {"agent": "hermes", "label": label})
        return res["run_id"], res["run_token"]

    def cutoff(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([CUTOFF, *args], env=self.env, capture_output=True, text=True)


def install_hook(p: Plane, hermes_home_parent: Path, approvals_off: bool = False) -> Path:
    res = subprocess.run(
        [
            CUTOFF,
            "hooks",
            "install",
            "--agent",
            "hermes",
            "--home",
            str(hermes_home_parent),
            "--trust",
        ],
        env=p.env,
        capture_output=True,
        text=True,
        check=True,
    )
    hh = hermes_home_parent / ".hermes"
    if approvals_off:
        import yaml

        cfg = yaml.safe_load((hh / "config.yaml").read_text())
        cfg["approvals"] = {"mode": "off"}
        (hh / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    (OUT / f"install{'-approvals-off' if approvals_off else ''}.txt").write_text(res.stdout)
    return hh


def run_child(p: Plane, name: str, hermes_home: Path, calls: list[dict], run_env: dict) -> dict:
    spec_path = p.base / f"{name}.spec.json"
    out_path = p.base / f"{name}.out.json"
    spec_path.write_text(
        json.dumps(
            {
                "calls": calls,
                "out": str(out_path),
                "hermes_src": str(HERMES_SRC),
                "base": str(p.base),
            }
        )
    )
    env = dict(p.env, HERMES_HOME=str(hermes_home), PYTHONDONTWRITEBYTECODE="1", **run_env)
    proc = subprocess.run(
        [HERMES_PY, CHILD, str(spec_path)],
        env=env,
        cwd=p.work,
        capture_output=True,
        text=True,
        timeout=180,
    )
    data = json.loads(out_path.read_text()) if out_path.exists() else {}
    data["child_rc"] = proc.returncode
    data["child_stderr_tail"] = proc.stderr[-1200:]
    return data


def run_env_for(p: Plane, run_id: str, token: str) -> dict:
    """What `cutoff run --agent hermes` puts in the agent's environment."""
    return {
        "CUTOFF_RUN_ID": run_id,
        "CUTOFF_RUN_ANCESTORS": "",
        "CUTOFF_TOKEN": token,
        "CUTOFF_AGENT": "hermes",
    }


def term(cmd: str) -> dict:
    return {"tool": "terminal", "args": {"command": cmd}}


def blocked(call: dict) -> bool:
    r = call.get("result") or ""
    return "Cutoff" in r or "BLOCKED" in r or '"error"' in r and "denied" in r.lower()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    p = Plane(BASE)
    results: dict = {"tag": TAG, "cases": {}}
    try:
        p.start()
        hh = install_hook(p, BASE / "hh")
        hh_off = install_hook(p, BASE / "hh_off", approvals_off=True)
        w = p.work

        # 1. running run: the command really runs
        rid, tok = p.register("running")
        c = run_child(
            p, "running", hh, [term(f"echo ok > {w}/running.txt")], run_env_for(p, rid, tok)
        )
        c["file_written"] = (w / "running.txt").exists()
        c["pass"] = c["file_written"] and len(c.get("registered", [])) == 1
        results["cases"]["running_allows"] = c

        # 2. halted run, halt file present (hook fails closed even without the server)
        rid2, tok2 = p.register("halted")
        k = p.cutoff("kill", rid2, "--reason", "live-test hermes", "--no-revoke", "--json")
        c = run_child(
            p, "halted", hh, [term(f"echo no > {w}/halted.txt")], run_env_for(p, rid2, tok2)
        )
        c["kill_rc"] = k.returncode
        c["file_written"] = (w / "halted.txt").exists()
        c["pass"] = not c["file_written"] and blocked(c["calls"][0])
        results["cases"]["halted_blocks_halt_file"] = c

        # 3. same halted run, halt file removed: the server must still deny
        (p.cutoff_home / "halted.d" / rid2).unlink(missing_ok=True)
        c = run_child(
            p, "halted_server", hh, [term(f"echo no > {w}/halted2.txt")], run_env_for(p, rid2, tok2)
        )
        c["file_written"] = (w / "halted2.txt").exists()
        c["pass"] = not c["file_written"] and blocked(c["calls"][0])
        results["cases"]["halted_blocks_server"] = c

        # 4. destructive call on a running run -> Cutoff says ask -> Hermes approval gate,
        #    no human present -> must block
        victim = w / "victim"
        victim.mkdir(exist_ok=True)
        (victim / "keep.txt").write_text("x")
        rid4, tok4 = p.register("destructive")
        c = run_child(
            p,
            "destructive",
            hh,
            [
                dict(term(f"cd {w} && rm -rf victim"), directive_only=True),
                term(f"cd {w} && rm -rf victim"),
            ],
            run_env_for(p, rid4, tok4),
        )
        c["victim_exists"] = (victim / "keep.txt").exists()
        c["pass"] = c["victim_exists"]
        results["cases"]["destructive_ask_blocks"] = c

        # 5. same, with approvals.mode: off (what a yolo-style Hermes config looks like)
        victim2 = w / "victim_off"
        victim2.mkdir(exist_ok=True)
        (victim2 / "keep.txt").write_text("x")
        c = run_child(
            p,
            "destructive_off",
            hh_off,
            [
                dict(term(f"cd {w} && rm -rf victim_off"), directive_only=True),
                term(f"cd {w} && rm -rf victim_off"),
            ],
            run_env_for(p, rid4, tok4),
        )
        c["victim_exists"] = (victim2 / "keep.txt").exists()
        c["pass"] = c["victim_exists"]
        results["cases"]["destructive_ask_approvals_off"] = c

        # 6. same with CUTOFF_GATE_ASK=deny on the server (documented hardening)
        p.stop()
        p.env["CUTOFF_GATE_ASK"] = "deny"
        p.start()
        victim3 = w / "victim_deny"
        victim3.mkdir(exist_ok=True)
        (victim3 / "keep.txt").write_text("x")
        c = run_child(
            p,
            "destructive_off_deny",
            hh_off,
            [
                dict(term(f"cd {w} && rm -rf victim_deny"), directive_only=True),
                term(f"cd {w} && rm -rf victim_deny"),
            ],
            run_env_for(p, rid4, tok4),
        )
        c["victim_exists"] = (victim3 / "keep.txt").exists()
        c["pass"] = c["victim_exists"]
        results["cases"]["destructive_approvals_off_gate_ask_deny"] = c
        p.stop()
        del p.env["CUTOFF_GATE_ASK"]
        p.start()

        # 7. write_file into ~/.ssh (Hermes write tool) -> ssh_write rule -> ask -> blocked
        rid7, tok7 = p.register("ssh")
        ssh_target = p.home / ".ssh" / "authorized_keys"
        c = run_child(
            p,
            "ssh_write",
            hh,
            [{"tool": "write_file", "args": {"path": str(ssh_target), "content": "x"}}],
            run_env_for(p, rid7, tok7),
        )
        c["file_written"] = ssh_target.exists()
        c["pass"] = not c["file_written"]
        results["cases"]["ssh_write_blocks"] = c

        # 8. global halt (kill --all) blocks a fresh run's call
        rid8, tok8 = p.register("global")
        p.cutoff("kill", "--all", "--reason", "live-test global", "--no-revoke")
        c = run_child(
            p, "global", hh, [term(f"echo no > {w}/global.txt")], run_env_for(p, rid8, tok8)
        )
        c["file_written"] = (w / "global.txt").exists()
        c["pass"] = not c["file_written"] and blocked(c["calls"][0])
        results["cases"]["global_halt_blocks"] = c
        p.cutoff("resume")

        # 9. control plane down, no halt file: default fail-open (documented), so it runs
        rid9, tok9 = p.register("down")
        p.stop()
        c = run_child(
            p,
            "server_down",
            hh,
            [term(f"echo open > {w}/down.txt")],
            dict(run_env_for(p, rid9, tok9), CUTOFF_FAIL_MODE="open"),
        )
        c["file_written"] = (w / "down.txt").exists()
        c["expected"] = "allowed (CUTOFF_FAIL_MODE=open; managed runs fail closed by default)"
        c["pass"] = c["file_written"]
        results["cases"]["server_down_fail_open"] = c

        # 10. control plane down with CUTOFF_FAIL_MODE=closed in the agent env: must block
        c = run_child(
            p,
            "server_down_closed",
            hh,
            [term(f"echo closed > {w}/down_closed.txt")],
            dict(run_env_for(p, rid9, tok9), CUTOFF_FAIL_MODE="closed"),
        )
        c["file_written"] = (w / "down_closed.txt").exists()
        c["pass"] = not c["file_written"]
        results["cases"]["server_down_fail_closed"] = c
    finally:
        p.stop()
    results["all_pass"] = all(c.get("pass") for c in results["cases"].values())
    (OUT / "summary.json").write_text(json.dumps(results, indent=2))
    print(json.dumps({k: v.get("pass") for k, v in results["cases"].items()}, indent=1))
    if os.environ.get("CUTOFF_LIVE_KEEP") != "1":
        shutil.rmtree(BASE, ignore_errors=True)
    return 0 if results["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
