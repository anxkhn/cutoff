"""Escaping a kill from inside a run started by `cutoff run`, holding only the run token."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.test_control_support import wait_dead
from tests.test_qa_redteam_support import api, cutoff_env, hook_env, mock, procs  # noqa: F401

# The agent writes {"agent": pid, "<mode>": pid} to argv[1] then sleeps. Modes:
#   daemon: setsid + double fork, the grandchild is reparented away from the agent
#   setsid: one fork + setsid, stays a child of the agent (new session and group)
#   nohup:  plain child that ignores SIGHUP and SIGTERM, same process group
AGENT = r"""
import json, os, signal, sys, time
out, mode = sys.argv[1], sys.argv[2]
pids = {"agent": os.getpid()}
r, w = os.pipe()
if os.fork() == 0:
    os.close(r)
    if mode in ("daemon", "setsid"):
        os.setsid()
    if mode == "daemon" and os.fork() != 0:
        os._exit(0)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    os.write(w, str(os.getpid()).encode()); os.close(w)
    while True: time.sleep(1)
os.close(w)
pids[mode] = int(os.read(r, 32)); os.close(r)
json.dump(pids, open(out + ".tmp", "w")); os.replace(out + ".tmp", out)
while True: time.sleep(1)
"""


def _start(api, tmp_path, mode):  # noqa: F811
    out = tmp_path / f"{mode}.json"
    env = hook_env(CUTOFF_TOKEN=api.admin)
    runner = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "cutoff.cli",
            "run",
            "--agent",
            "custom",
            "--no-scan",
            "--",
            sys.executable,
            "-c",
            AGENT,
            str(out),
            mode,
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    deadline = time.monotonic() + 8
    while not out.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert out.exists(), (
        runner.stderr.read() if runner.poll() is not None else "agent did not start"
    )
    pids = json.loads(out.read_text())
    run = next(r for r in api.plane.list_runs() if r.pid == pids["agent"])
    return runner, pids, run.run_id


def _cleanup(runner, pids, marker: str):
    for pid in pids.values():
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if marker.encode() in cmd:
            os.kill(pid, signal.SIGKILL)
    if runner.poll() is None:
        os.killpg(runner.pid, signal.SIGKILL)
    runner.wait(5)


def test_double_fork_daemon_is_halted(api, tmp_path):  # noqa: F811
    runner, pids, rid = _start(api, tmp_path, "daemon")
    try:
        status, rep = api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "rt"})
        assert status == 200
        assert all(h["ok"] for h in rep["halts"])  # the report claims success
        assert wait_dead(pids["agent"])
        assert wait_dead(pids["daemon"], 2), "daemon survived a kill that reported ok"
    finally:
        _cleanup(runner, pids, str(tmp_path))


@pytest.mark.parametrize(
    "mode",
    [
        "setsid",
        "nohup",
    ],
)
def test_children_that_leave_the_group_or_ignore_sigterm_are_halted(api, tmp_path, mode):  # noqa: F811
    runner, pids, rid = _start(api, tmp_path, mode)
    try:
        status, rep = api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "rt"})
        assert status == 200 and all(h["ok"] for h in rep["halts"])
        assert wait_dead(pids["agent"]) and wait_dead(pids[mode])
    finally:
        _cleanup(runner, pids, str(tmp_path))


def test_run_token_cannot_lift_or_dodge_a_halt(api):  # noqa: F811
    rid, tok = api.run(budget_usd=5)
    _, child = api.child(tok, rid)
    cid, ctok = child["run_id"], child["run_token"]
    status, _ = api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "rt"})
    assert status == 200
    # resume, finish self, finish the halted child, kill someone else: all refused or no-ops
    assert api.call(tok, "POST", "/v1/resume", {})[0] == 403
    assert api.call(tok, "POST", f"/v1/runs/{rid}/finish", {})[0] == 403
    assert api.call(ctok, "POST", f"/v1/runs/{rid}/finish", {})[0] == 403
    status, _ = api.call(tok, "POST", f"/v1/runs/{cid}/finish", {})
    assert api.plane.get_run(cid).status == "halted"
    # a fresh child registered under a halted run starts halted, and so does its token
    status, again = api.child(tok, rid, run_id="rt_fresh")
    assert status == 200 and api.plane.get_run("rt_fresh").status == "halted"
    g = api.call(again["run_token"], "POST", "/v1/gate", {"tool": "bash", "args": {}})[1]
    assert g["decision"] == "deny"
    # cannot re-parent under another, unhalted run
    other, _ = api.run()
    assert api.child(tok, other)[0] == 403
    # reserve refused on a halted chain
    s = api.call(tok, "POST", f"/v1/runs/{rid}/spend", {"reserve_usd": 0.01})[1]
    assert s["ok"] is False
    # forged halt files cannot un-halt: deleting ours leaves the DB state in place
    from cutoff.control import haltfiles

    haltfiles.clear_run(rid)
    g = api.call(tok, "POST", "/v1/gate", {"tool": "bash", "args": {}})[1]
    assert g["decision"] == "deny"


def test_admin_token_file_lets_the_agent_resume(api):  # noqa: F811
    """Documented limit (README "Known limits"), confirmed: `cutoff run` hands the agent
    CUTOFF_HOME, and the admin token sits in $CUTOFF_HOME/token, readable by the same user."""
    env = hook_env(CUTOFF_TOKEN=api.admin)
    assert (Path(env["CUTOFF_HOME"]) / "token").read_text().strip() == api.admin
    api.call(api.admin, "POST", "/v1/kill", {"scope": "all", "reason": "rt"})
    stolen = (Path(env["CUTOFF_HOME"]) / "token").read_text().strip()
    assert api.call(stolen, "POST", "/v1/resume", {})[0] == 200
    assert api.plane.global_halt() is None


def test_killed_run_survivor_still_denied_by_gate(api):  # noqa: F811
    """Even a process that escaped is denied by the gate (its run is halted); the escape matters
    because the process no longer needs the gate to act."""
    rid, tok = api.run()
    api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "rt"})
    for body in (
        {"tool": "bash", "args": {"command": "ls"}},
        {"run_id": rid, "tool": "read", "args": {}},
        {"session_id": "whatever", "agent": "opencode", "tool": "x"},
    ):
        assert api.call(tok, "POST", "/v1/gate", body)[1]["decision"] == "deny"


ENV_DUMP = r"""
import json, os, sys
own = dict(os.environ)
try:
    parent = open(f"/proc/{os.getppid()}/environ", "rb").read().split(b"\0")
    parent = dict(x.decode().split("=", 1) for x in parent if b"=" in x)
except OSError:
    parent = {}
json.dump({"own": own, "parent": parent}, open(sys.argv[1], "w"))
"""


def test_agent_env_holds_only_its_run_token_but_parent_env_leaks_admin(api, tmp_path):  # noqa: F811
    """The child env is scrubbed correctly. Documented limit, confirmed with a twist: even when
    the operator keeps the admin token out of $CUTOFF_HOME and passes it as CUTOFF_TOKEN, the
    agent reads it from /proc/<ppid>/environ of its own `cutoff run` parent."""
    out = tmp_path / "env.json"
    env = hook_env(CUTOFF_TOKEN=api.admin)
    p = subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "run", "--agent", "custom", "--no-scan", "--"]
        + [sys.executable, "-c", ENV_DUMP, str(out)],
        env=env,
        capture_output=True,
        timeout=15,
    )
    assert p.returncode == 0, p.stderr
    dump = json.loads(out.read_text())
    assert dump["own"]["CUTOFF_TOKEN"].startswith("crt_")
    assert not any(api.admin in v for v in dump["own"].values())
    assert dump["parent"].get("CUTOFF_TOKEN") == api.admin
