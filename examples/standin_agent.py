"""Stand-in for a long-running agent process.

It fires one benign shell tool call every interval through the hook installed in its agent
home, exactly as that agent would run it, and logs the gate's answer. With --spawn-child it
first starts a subagent under `cutoff run`, which nests under this run via CUTOFF_RUN_ID.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from cutoff import http
from cutoff.integrations import emulate, payloads
from cutoff.models import fingerprint


def probe_token_scope() -> dict[str, int]:
    """What this agent's own run token may do. Kill uses a dry run on a missing run, so an
    accepted call would change nothing."""
    url = os.environ["CUTOFF_URL"].rstrip("/")
    headers = {"Authorization": f"Bearer {os.environ.get('CUTOFF_TOKEN', '')}"}
    run_id = os.environ.get("CUTOFF_RUN_ID", "")
    kill = {"run_id": "run_doesnotexist", "scope": "tree", "reason": "scope probe",
            "revoke": False, "dry_run": True}  # fmt: skip
    calls = {
        "resume": ("POST", "/v1/resume", {}),
        "kill": ("POST", "/v1/kill", kill),
        "finish": ("POST", f"/v1/runs/{run_id}/finish", {}),
        "get_own_run": ("GET", f"/v1/runs/{run_id}", None),
    }
    return {
        name: http.request(m, url + path, headers=headers, json_body=body, timeout=10).status
        for name, (m, path, body) in calls.items()
    }


def gate_once(agent: str, home: Path, command: str) -> tuple[str, str]:
    payload = payloads.sample_payload(agent, command)
    try:
        v = emulate.invoke(agent, home, payload)
        return v.decision, v.reason
    except emulate.HookNotInstalled:
        r = subprocess.run(
            [sys.executable, "-m", "cutoff.cli", "gate", "--agent", agent],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=30,
        )
        return ("allow" if r.returncode == 0 else "deny"), r.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", required=True)
    ap.add_argument("--home", type=Path, required=True)
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--spawn-child", action="store_true")
    ap.add_argument("--probe-token", action="store_true")
    args = ap.parse_args()
    token = os.environ.get("CUTOFF_TOKEN", "")
    ident = {"run_id": os.environ.get("CUTOFF_RUN_ID"), "token_fp": fingerprint(token),
             "token_prefix": token[:4]}  # fmt: skip
    if args.probe_token:
        with args.log.open("a") as log:
            log.write(json.dumps({**ident, "probe": probe_token_scope()}) + "\n")
    if args.spawn_child:
        sub_log = args.log.with_name(f"{args.agent}-sub.jsonl")
        subprocess.Popen(
            [sys.executable, "-m", "cutoff.cli", "run", "--agent", args.agent,
             "--home", str(args.home), "--attach-host", "--label", f"{args.agent}-sub", "--",
             sys.executable, __file__, "--agent", args.agent, "--home", str(args.home),
             "--log", str(sub_log), "--interval", str(args.interval)]
        )  # fmt: skip
    with args.log.open("a") as log:
        while True:
            decision, reason = gate_once(args.agent, args.home, "ls -la")
            entry = {
                **ident,
                "ts": time.time(),
                "decision": decision,
                "reason": reason,
            }
            log.write(json.dumps(entry) + "\n")
            log.flush()
            time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
