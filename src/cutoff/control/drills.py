"""Drills: run the kill path on purpose and record the result as evidence.

With a run id the drill halts that run tree for real. Without one it starts a synthetic parent
and child sleeper run, kills that tree, and checks that the processes are gone and the gate
denies. With scope ``all`` it is a full fire drill: every run is halted and the global halt is
set.

Revocation is a dry run by default: each credential's revocation is planned and the credential
is probed once, but nothing is revoked. ``"revoke": true`` revokes for real (irreversible, so
drill against canary runs); ``"revoke": false`` skips revocation and probes entirely.
"""

from __future__ import annotations

import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any

from cutoff.control.store import credential_from_dict
from cutoff.halt.process import _alive
from cutoff.models import Run

if TYPE_CHECKING:
    from cutoff.control.plane import ControlPlane

SLEEPER = "import time\nwhile True:\n    time.sleep(1)\n"


def _spawn() -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", SLEEPER],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )


def synthetic(plane: ControlPlane, body: dict[str, Any]) -> dict[str, Any]:
    procs = [_spawn(), _spawn()]
    try:
        creds = [credential_from_dict(c) for c in body.get("credentials") or []]
        parent = Run(
            agent="drill",
            label="cutoff drill (synthetic parent)",
            pid=procs[0].pid,
            pgid=procs[0].pid,
            halt_targets=[{"type": "process", "pid": procs[0].pid, "pgid": procs[0].pid}],
            credentials=creds,
        )
        plane.register(parent)
        child = Run(
            agent="drill",
            label="cutoff drill (synthetic child)",
            parent_id=parent.run_id,
            pid=procs[1].pid,
            pgid=procs[1].pid,
            halt_targets=[{"type": "process", "pid": procs[1].pid, "pgid": procs[1].pid}],
        )
        plane.register(child)

        def check(report: dict[str, Any]) -> dict[str, Any]:
            for p in procs:
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            gate = plane.gate(
                {
                    "run_id": child.run_id,
                    "agent": "drill",
                    "tool": "bash",
                    "args": {"command": "echo hello"},
                }
            )
            gone = [not _alive(p.pid) for p in procs]
            return {
                "synthetic": True,
                "processes_gone": all(gone),
                "gate_after_kill": gate["decision"],
                "passed": all(gone)
                and gate["decision"] == "deny"
                and all(h.get("ok") for h in report["halts"]),
            }

        return plane.kill(
            {
                "run_id": parent.run_id,
                "scope": "tree",
                "reason": body.get("reason") or "drill",
                **revoke_flags(body),
            },
            drill=True,
            post_check=check,
        )
    finally:
        deadline = time.monotonic() + 2
        for p in procs:
            if p.poll() is None and time.monotonic() < deadline:
                p.kill()
                p.wait(timeout=2)


def revoke_flags(body: dict[str, Any]) -> dict[str, bool]:
    """``revoke``/``revoke_dry_run`` for the kill path from a drill body."""
    choice = body.get("revoke")
    if choice is True:
        return {"revoke": True, "revoke_dry_run": False}
    if choice is False:
        return {"revoke": False, "revoke_dry_run": False}
    return {"revoke": True, "revoke_dry_run": True}


def run_drill(plane: ControlPlane, body: dict[str, Any]) -> dict[str, Any]:
    scope = body.get("scope") or "tree"
    if body.get("run_id") or scope == "all":
        return plane.kill(
            {
                **body,
                **revoke_flags(body),
                "scope": scope,
                "reason": body.get("reason") or "drill",
            },
            drill=True,
        )
    return synthetic(plane, body)
