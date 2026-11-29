"""Per-run scoped tokens: a run token can gate, spend on and read its own run and register
children; everything else needs the admin token."""

from __future__ import annotations

import hashlib
import os
import signal

import pytest

from cutoff import config, http
from cutoff.control.plane import ControlPlane
from cutoff.control.server import make_server, start_in_thread
from tests.test_control_support import cutoff_env, procs, reap, wait_dead  # noqa: F401


@pytest.fixture
def srv(cutoff_env, monkeypatch):  # noqa: F811
    s = make_server(port=0, plane=ControlPlane(probe_timeout=1, halt_timeout=5))
    start_in_thread(s)
    monkeypatch.setenv("CUTOFF_URL", s.url)
    yield s
    s.shutdown()
    s.server_close()


def call(srv, token, method, path, body=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    r = http.request(method, srv.url + path, headers=headers, json_body=body, timeout=30)
    return r.status, r.json()


@pytest.fixture
def tree(srv):
    admin = config.api_token()
    _, parent = call(srv, admin, "POST", "/v1/runs", {"agent": "opencode", "budget_usd": 2.0})
    _, other = call(srv, admin, "POST", "/v1/runs", {"agent": "hermes"})
    return admin, parent, other


def test_token_is_random_and_only_hashed(srv, tree, cutoff_env):  # noqa: F811
    admin, parent, other = tree
    assert parent["run_token"].startswith("crt_")
    assert parent["run_token"] != other["run_token"] != admin
    for path in cutoff_env.rglob("*"):
        if path.is_file():
            assert parent["run_token"].encode() not in path.read_bytes()
    rows = srv.plane.store._q("SELECT token_hash FROM runs WHERE run_id=?", (parent["run_id"],))
    assert rows[0]["token_hash"] == hashlib.sha256(parent["run_token"].encode()).hexdigest()
    _, run = call(srv, admin, "GET", f"/v1/runs/{parent['run_id']}")
    assert "run_token" not in run and "token_hash" not in run


def test_run_token_allowed_routes(srv, tree):
    admin, parent, other = tree
    tok, rid = parent["run_token"], parent["run_id"]
    status, g = call(srv, tok, "POST", "/v1/gate", {"agent": "opencode", "tool": "bash"})
    assert status == 200 and g["decision"] == "allow"
    status, g = call(srv, tok, "POST", "/v1/gate", {"run_id": rid, "tool": "bash", "args": {}})
    assert status == 200
    status, s = call(srv, tok, "POST", f"/v1/runs/{rid}/spend", {"reserve_usd": 0.5})
    assert status == 200 and s["ok"]
    status, run = call(srv, tok, "GET", f"/v1/runs/{rid}")
    assert status == 200 and run["run_id"] == rid

    status, child = call(srv, tok, "POST", "/v1/runs", {"agent": "opencode", "parent_id": rid})
    assert status == 200 and child["run_token"] not in (tok, admin)
    ctok, cid = child["run_token"], child["run_id"]
    assert call(srv, ctok, "POST", f"/v1/runs/{cid}/spend", {"reserve_usd": 0.5})[0] == 200
    assert call(srv, tok, "POST", "/v1/gate", {"run_id": cid, "tool": "bash"})[0] == 200
    status, grandchild = call(srv, ctok, "POST", "/v1/runs", {"agent": "x", "parent_id": cid})
    assert status == 200


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/v1/runs", None),
        ("GET", "/v1/status", None),
        ("POST", "/v1/kill", {"scope": "all", "reason": "x"}),
        ("POST", "/v1/kill", {"run_id": "{own}", "scope": "tree", "reason": "x"}),
        ("POST", "/v1/runs/{own}/finish", {}),
        ("POST", "/v1/resume", {}),
        ("POST", "/v1/drills", {}),
        ("GET", "/v1/kills/kill_x", None),
        ("GET", "/v1/runs/{other}", None),
        ("POST", "/v1/runs/{other}/spend", {"reserve_usd": 1}),
        ("POST", "/v1/runs", {"agent": "x"}),
        ("POST", "/v1/runs", {"agent": "x", "parent_id": "{other}"}),
        ("POST", "/v1/gate", {"run_id": "{other}", "tool": "bash"}),
    ],
)
def test_run_token_forbidden_routes(srv, tree, method, path, body):
    admin, parent, other = tree
    fill = {"own": parent["run_id"], "other": other["run_id"]}
    path = path.format(**fill)
    if body:
        body = {k: v.format(**fill) if isinstance(v, str) else v for k, v in body.items()}
    status, resp = call(srv, parent["run_token"], method, path, body)
    assert status == 403, resp
    _, run = call(srv, admin, "GET", f"/v1/runs/{parent['run_id']}")
    assert run["status"] == "running"


def test_child_token_cannot_touch_parent(srv, tree):
    admin, parent, other = tree
    _, child = call(
        srv, parent["run_token"], "POST", "/v1/runs", {"agent": "x", "parent_id": parent["run_id"]}
    )
    ctok = child["run_token"]
    assert call(srv, ctok, "GET", f"/v1/runs/{parent['run_id']}")[0] == 403
    assert call(srv, ctok, "POST", "/v1/gate", {"run_id": parent["run_id"], "tool": "x"})[0] == 403


def test_run_token_cannot_clear_halt_and_sees_deny(srv, tree, procs):  # noqa: F811
    admin, parent, other = tree
    tok, rid = parent["run_token"], parent["run_id"]
    call(srv, admin, "POST", "/v1/kill", {"scope": "all", "reason": "incident"})
    assert call(srv, tok, "POST", "/v1/resume", {})[0] == 403
    status, g = call(srv, tok, "POST", "/v1/gate", {"tool": "bash"})
    assert status == 200 and g["decision"] == "deny"
    status, child = call(srv, tok, "POST", "/v1/runs", {"agent": "x", "parent_id": rid})
    assert status == 200
    _, crun = call(srv, admin, "GET", f"/v1/runs/{child['run_id']}")
    assert crun["status"] == "halted"


def test_bad_tokens(srv, tree):
    assert call(srv, None, "POST", "/v1/gate", {"tool": "bash"})[0] == 401
    assert call(srv, "crt_not_a_real_token", "POST", "/v1/gate", {"tool": "bash"})[0] == 401
    assert call(srv, "garbage", "GET", "/v1/status")[0] == 401
    assert call(srv, None, "GET", "/healthz") == (200, {"ok": True})


def test_old_database_is_migrated(cutoff_env):  # noqa: F811
    import sqlite3

    from cutoff.control.store import Store

    db = sqlite3.connect(config.db_path())
    db.execute(
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, parent_id TEXT, agent TEXT NOT NULL,"
        " session_id TEXT, status TEXT NOT NULL, budget_usd REAL, spent_usd REAL NOT NULL"
        " DEFAULT 0, reserved_usd REAL NOT NULL DEFAULT 0, own_reserved_usd REAL NOT NULL"
        " DEFAULT 0, kill_on_budget INTEGER NOT NULL DEFAULT 1, started_at REAL NOT NULL,"
        " ended_at REAL, halt_reason TEXT, data TEXT NOT NULL)"
    )
    db.commit()
    db.close()
    plane = ControlPlane(Store())
    rid, tok = plane.register_with_token({"agent": "x"})
    assert plane.run_for_token(tok) == rid


def test_run_token_finishes_child_only_after_its_processes_exit(srv, tree, procs):  # noqa: F811
    admin = tree[0]
    agent, sub = procs.tree_agent()  # the subagent process is a real descendant of the agent
    _, parent = call(
        srv, admin, "POST", "/v1/runs", {"agent": "opencode", "pid": agent.pid, "pgid": agent.pid}
    )
    tok = parent["run_token"]
    body = {"agent": "opencode", "parent_id": parent["run_id"], "pid": sub}
    status, child = call(srv, tok, "POST", "/v1/runs", body)
    assert status == 200, child
    cid = child["run_id"]
    assert call(srv, tok, "POST", f"/v1/runs/{cid}/finish")[0] == 409
    os.kill(sub, signal.SIGKILL)
    assert wait_dead(sub)
    assert call(srv, tok, "POST", f"/v1/runs/{cid}/finish")[0] == 200
    assert call(srv, admin, "GET", f"/v1/runs/{cid}")[1]["status"] == "finished"
    assert call(srv, child["run_token"], "POST", f"/v1/runs/{cid}/finish")[0] == 403
    assert call(srv, tok, "POST", f"/v1/runs/{parent['run_id']}/finish")[0] == 403


def test_run_token_cannot_finish_unrelated_run(srv, tree):
    _, parent, other = tree
    path = f"/v1/runs/{other['run_id']}/finish"
    assert call(srv, parent["run_token"], "POST", path)[0] == 403
