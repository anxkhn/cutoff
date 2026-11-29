from __future__ import annotations

import pytest

from cutoff.control import budget
from cutoff.control.plane import ControlPlane
from cutoff.models import Run
from tests.test_control_support import cutoff_env  # noqa: F401


@pytest.fixture
def plane(cutoff_env):  # noqa: F811
    return ControlPlane()


def _tree(plane, parent_budget=1.0, child_budget=None, kill_on_budget=True):
    parent = plane.register(
        {"agent": "opencode", "budget_usd": parent_budget, "kill_on_budget": kill_on_budget}
    )
    child = plane.register({"agent": "opencode", "parent_id": parent, "budget_usd": child_budget})
    return parent, child


def test_child_reservation_counts_against_parent(plane):
    parent, child = _tree(plane)
    assert budget.reserve(plane.store, child, 0.6).ok
    assert plane.get_run(parent).reserved_usd == pytest.approx(0.6)
    assert budget.remaining(plane.store, child) == pytest.approx(0.4)
    out = budget.reserve(plane.store, child, 0.5)
    assert not out.ok
    assert out.exceeded_run_id == parent
    assert plane.get_run(parent).reserved_usd == pytest.approx(0.6)
    assert budget.reserve(plane.store, parent, 0.4).ok
    assert not budget.reserve(plane.store, parent, 0.01).ok


def test_child_budget_is_checked_too(plane):
    parent, child = _tree(plane, parent_budget=10.0, child_budget=0.5)
    out = budget.reserve(plane.store, child, 0.6)
    assert not out.ok and out.exceeded_run_id == child
    assert budget.remaining(plane.store, child) == pytest.approx(0.5)


def test_commit_and_release_only_return_own_reservation(plane):
    parent, child = _tree(plane, parent_budget=2.0)
    budget.reserve(plane.store, parent, 0.5)
    budget.reserve(plane.store, child, 0.5)
    budget.commit(plane.store, child, 0.3)
    p, c = plane.get_run(parent), plane.get_run(child)
    assert c.spent_usd == pytest.approx(0.3) and c.reserved_usd == pytest.approx(0.2)
    assert p.spent_usd == pytest.approx(0.3) and p.reserved_usd == pytest.approx(0.7)
    budget.release(plane.store, child, 5.0)
    p = plane.get_run(parent)
    assert p.reserved_usd == pytest.approx(0.5)
    assert budget.remaining(plane.store, parent) == pytest.approx(1.2)


def test_exhausted_and_overspend(plane):
    parent, child = _tree(plane, parent_budget=1.0)
    assert budget.exhausted(plane.store, child) is None
    out = budget.commit(plane.store, child, 1.5)
    assert out.ok and out.exceeded_run_id == parent
    assert budget.exhausted(plane.store, child) == parent


def test_spend_refusal_kills_tree_by_default(plane):
    parent, child = _tree(plane)
    r = plane.spend(child, {"reserve_usd": 0.9})
    assert r == {"ok": True, "remaining_usd": pytest.approx(0.1), "killed": False}
    r = plane.spend(child, {"reserve_usd": 0.5})
    assert r["ok"] is False and r["killed"] is True
    assert plane.get_run(parent).status == "halted"
    assert plane.get_run(child).status == "halted"
    assert plane.store.last_kill()["reason"] == "budget"
    r = plane.spend(child, {"reserve_usd": 0.01})
    assert r["ok"] is False and r["killed"] is False


def test_spend_refusal_without_kill(plane):
    parent, child = _tree(plane, kill_on_budget=False)
    r = plane.spend(child, {"reserve_usd": 5})
    assert r["ok"] is False and r["killed"] is False
    assert plane.get_run(child).status == "running"


def test_unbudgeted_run(plane):
    rid = plane.register({"agent": "hermes"})
    assert plane.spend(rid, {"reserve_usd": 100, "commit_usd": 3}) == {
        "ok": True,
        "remaining_usd": None,
        "killed": False,
    }
    assert plane.get_run(rid).spent_usd == pytest.approx(3)


def test_finish_releases_reservation(plane):
    parent, child = _tree(plane)
    plane.spend(child, {"reserve_usd": 0.7})
    plane.finish(child)
    assert plane.get_run(child).status == "finished"
    assert plane.get_run(parent).reserved_usd == pytest.approx(0)


def test_negative_amount_rejected(plane):
    rid = plane.register(Run(agent="x"))
    with pytest.raises(ValueError):
        plane.spend(rid, {"reserve_usd": -1})
