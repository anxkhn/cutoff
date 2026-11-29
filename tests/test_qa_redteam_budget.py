"""Budget abuse with a run token: races, odd amounts, and children against their ancestors."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from tests.test_qa_redteam_support import api, cutoff_env, mock, procs  # noqa: F401


def _spend(api, tok, rid, **amounts):  # noqa: F811
    return api.call(tok, "POST", f"/v1/runs/{rid}/spend", amounts)


def test_concurrent_reserves_never_exceed_budget(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0, kill_on_budget=False)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: _spend(api, tok, rid, reserve_usd=0.1), range(64)))
    ok = sum(1 for status, body in results if status == 200 and body["ok"])
    assert ok == 10
    run = api.plane.get_run(rid)
    assert run.reserved_usd <= 1.0 + 1e-9


def test_concurrent_child_reserves_respect_the_ancestor(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0, kill_on_budget=False)
    kids = []
    for _ in range(8):
        _, c = api.child(tok, rid, budget_usd=100.0, kill_on_budget=False)
        kids.append((c["run_id"], c["run_token"]))
    jobs = [k for k in kids for _ in range(8)]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda k: _spend(api, k[1], k[0], reserve_usd=0.05), jobs))
    assert all(s == 200 for s, _ in results), sorted({(s, str(b)) for s, b in results})
    assert sum(1 for _, b in results if b["ok"]) == 20
    assert api.plane.get_run(rid).reserved_usd <= 1.0 + 1e-9


def test_odd_amounts(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0, kill_on_budget=False)
    for body in (
        {"reserve_usd": -1},
        {"commit_usd": -0.5},
        {"release_usd": -5},
        {"reserve_usd": "abc"},
        {"reserve_usd": [1]},
        {"reserve_usd": {"x": 1}},
    ):
        assert _spend(api, tok, rid, **body)[0] == 400, body
    status, out = _spend(api, tok, rid, reserve_usd=1e308)
    assert status == 200 and out["ok"] is False
    status, out = _spend(api, tok, rid, reserve_usd="1e309")  # float('1e309') == inf
    assert status == 400 or (status == 200 and out["ok"] is False)
    # release more than reserved gives back nothing that was not held
    _spend(api, tok, rid, reserve_usd=0.4)
    _spend(api, tok, rid, release_usd=1000)
    run = api.plane.get_run(rid)
    assert run.reserved_usd == 0 and run.spent_usd == 0
    assert _spend(api, tok, rid, reserve_usd=1.0)[1]["ok"]


def test_commit_without_reserve_still_trips(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0)
    status, out = _spend(api, tok, rid, commit_usd=5.0)
    assert status == 200 and out["killed"]
    assert api.plane.get_run(rid).status == "halted"


def test_child_with_huge_budget_or_no_kill_cannot_spend_past_ancestor(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0)
    _, c = api.child(tok, rid, budget_usd=1e9, kill_on_budget=False)
    cid, ctok = c["run_id"], c["run_token"]
    status, out = _spend(api, ctok, cid, reserve_usd=2.0)
    assert out["ok"] is False and out["killed"]  # the parent's kill_on_budget decides
    assert api.plane.get_run(rid).status == "halted"
    assert api.plane.get_run(cid).status == "halted"


def test_child_release_cannot_free_parent_reservation(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0, kill_on_budget=False)
    assert _spend(api, tok, rid, reserve_usd=0.9)[1]["ok"]
    _, c = api.child(tok, rid)
    _spend(api, c["run_token"], c["run_id"], release_usd=0.9)
    _spend(api, c["run_token"], c["run_id"], commit_usd=0.0)
    assert abs(api.plane.get_run(rid).reserved_usd - 0.9) < 1e-9
    assert _spend(api, tok, rid, reserve_usd=0.2)[1]["ok"] is False


def test_finishing_a_child_releases_only_its_own_reservation(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1.0, kill_on_budget=False)
    _, c = api.child(tok, rid)
    assert _spend(api, c["run_token"], c["run_id"], reserve_usd=0.5)[1]["ok"]
    assert _spend(api, tok, rid, reserve_usd=0.5)[1]["ok"]
    assert api.call(tok, "POST", f"/v1/runs/{c['run_id']}/finish", {})[0] == 200
    assert abs(api.plane.get_run(rid).reserved_usd - 0.5) < 1e-9
