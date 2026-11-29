"""Budget invariants under concurrent spend, and hostile numeric inputs."""

from __future__ import annotations

import os
import random
import signal
import subprocess
import threading
import time

import pytest

from cutoff.control.plane import BadRequest, ControlPlane
from cutoff.evidence import Ledger
from tests.test_control_support import cutoff_env  # noqa: F401

SEED = 20261128


@pytest.fixture
def plane(cutoff_env):  # noqa: F811
    return ControlPlane(probe_timeout=0.5, halt_timeout=1.0)


@pytest.mark.parametrize("kill_on_budget", [False, True])
def test_concurrent_children_never_overspend_the_parent(plane, kill_on_budget):
    budget, max_res = 5.0, 0.2
    parent = plane.register({"agent": "qa", "budget_usd": budget, "kill_on_budget": kill_on_budget})
    kids = [plane.register({"agent": "qa", "parent_id": parent}) for _ in range(50)]
    peak = [0.0]
    lock = threading.Lock()
    errors: list[str] = []
    barrier = threading.Barrier(len(kids))

    def child(i: int) -> None:
        rng = random.Random(SEED + i)
        barrier.wait()
        for _ in range(30):
            amt = round(rng.uniform(0.01, max_res), 4)
            r = plane.spend(kids[i], {"reserve_usd": amt})
            if not r["ok"]:
                return
            used = round(amt * rng.uniform(0.3, 1.0), 4)
            plane.spend(kids[i], {"commit_usd": used, "release_usd": round(amt - used, 4)})
            p = plane.get_run(parent)
            with lock:
                peak[0] = max(peak[0], p.spent_usd + p.reserved_usd)
                if p.reserved_usd < -1e-9 or p.spent_usd < -1e-9:
                    errors.append(f"negative totals {p}")

    ts = [threading.Thread(target=child, args=(i,)) for i in range(len(kids))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    p = plane.get_run(parent)
    runs = [plane.get_run(k) for k in kids]
    assert not errors
    assert p.spent_usd <= budget + 1e-6
    assert peak[0] <= budget + 1e-6
    assert p.spent_usd == pytest.approx(sum(r.spent_usd for r in runs), abs=1e-6)
    assert p.reserved_usd == pytest.approx(sum(r.reserved_usd for r in runs), abs=1e-6)
    assert p.reserved_usd == pytest.approx(0, abs=1e-6)
    if kill_on_budget:
        assert p.status == "halted" and all(r.status == "halted" for r in runs)


@pytest.mark.parametrize("key", ["reserve_usd", "commit_usd", "release_usd"])
def test_nan_amounts_are_rejected_as_bad_request(plane, key):
    rid = plane.register({"agent": "qa", "budget_usd": 1.0})
    with pytest.raises(BadRequest):
        plane.spend(rid, {key: "nan"})


def test_nan_budget_is_rejected(plane):
    with pytest.raises(BadRequest):
        plane.register({"agent": "qa", "budget_usd": "nan"})


def test_infinite_commit_trips_the_budget(plane):
    rid = plane.register({"agent": "qa", "budget_usd": 1.0})
    r = plane.spend(rid, {"commit_usd": "inf"})
    assert r["killed"] is True
    assert plane.gate({"run_id": rid, "tool": "bash", "args": {}})["decision"] == "deny"


def test_kill_time_is_bounded_by_halt_timeout(plane):
    p = subprocess.Popen(
        ["bash", "-c", 'trap "" TERM; while :; do sleep 0.2; done'],
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.2)
        target = {"type": "process", "pid": p.pid, "pgid": p.pid, "grace_s": 5}
        rid = plane.register({"agent": "qa", "halt_targets": [target]})
        t0 = time.monotonic()
        plane.kill({"run_id": rid, "reason": "qa", "revoke": False})
        assert time.monotonic() - t0 < 3.0
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait(5)
    assert [e for e in Ledger().entries() if e["type"] == "kill"]
