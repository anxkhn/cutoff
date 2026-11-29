from __future__ import annotations

import os
import signal
import subprocess
import sys

import pytest

from cutoff.halt.base import get
from cutoff.halt.process import _alive
from tests.test_control_support import procs, reap, wait_dead  # noqa: F401

STUBBORN = (
    "import signal, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "print('ready', flush=True)\n"
    "while True: time.sleep(1)\n"
)


def test_registered():
    assert get("process").type == "process"
    assert {get(t).type for t in ("process", "docker", "opencode", "http")} == {
        "process",
        "docker",
        "opencode",
        "http",
    }


def test_kills_group_and_grandchild_leaves_bystander(procs):  # noqa: F811
    agent, grandchild = procs.tree_agent()
    bystander = procs.sleeper()
    res = get("process").halt({"type": "process", "pid": agent.pid, "pgid": agent.pid})
    assert res.ok, res.detail
    assert "2 process" in res.detail
    assert reap(agent)
    assert wait_dead(grandchild)
    assert _alive(bystander.pid)
    again = get("process").halt({"type": "process", "pid": agent.pid, "pgid": agent.pid})
    assert again.ok and again.detail == "already gone"


def test_escalates_to_sigkill(procs):  # noqa: F811
    p = subprocess.Popen(
        [sys.executable, "-c", STUBBORN],
        start_new_session=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    procs.started.append(p)
    assert p.stdout.readline().strip() == "ready"
    res = get("process").halt({"type": "process", "pid": p.pid, "pgid": p.pid, "grace_s": 0.3})
    assert res.ok, res.detail
    assert "SIGKILL" in res.detail
    reap(p)
    assert p.returncode == -signal.SIGKILL


def test_pid_only_target_kills_descendants(procs):  # noqa: F811
    agent, grandchild = procs.tree_agent()
    res = get("process").halt({"type": "process", "pid": agent.pid})
    assert res.ok, res.detail
    assert reap(agent)
    assert wait_dead(grandchild)


@pytest.mark.parametrize(
    "target",
    [
        {"type": "process"},
        {"type": "process", "pid": os.getpid()},
        {"type": "process", "pgid": os.getpgrp()},
        {"type": "process", "pid": 1},
    ],
)
def test_refuses_bad_targets(target):
    res = get("process").halt(target)
    assert not res.ok
