"""Run-token scope: what a run token can reach, and how attacker-chosen run fields are used."""

from __future__ import annotations

import socket

import pytest

from cutoff.control import haltfiles
from tests.test_qa_redteam_support import api, cutoff_env, mock, procs  # noqa: F401


@pytest.fixture
def two(api):  # noqa: F811
    rid, tok = api.run(budget_usd=5)
    other, other_tok = api.run(agent="hermes")
    api.call(api.admin, "POST", "/v1/kill", {"run_id": other, "reason": "seed a kill"})
    kill_id = api.plane.store.last_kill()["kill_id"]
    return rid, tok, other, other_tok, kill_id


def test_run_token_route_matrix(api, two):  # noqa: F811
    rid, tok, other, _, kill_id = two
    forbidden = [
        ("GET", "/v1/runs", None),
        ("GET", "/v1/runs?status=running", None),
        ("GET", "/v1/status", None),
        ("GET", f"/v1/kills/{kill_id}", None),
        ("POST", "/v1/kill", {"scope": "all", "reason": "x"}),
        ("POST", "/v1/kill", {"run_id": rid, "reason": "x"}),
        ("POST", "/v1/drills", {}),
        ("POST", "/v1/resume", {}),
        ("GET", f"/v1/runs/{other}", None),
        ("POST", f"/v1/runs/{other}/spend", {"commit_usd": 1}),
        ("POST", f"/v1/runs/{other}/finish", {}),
        ("POST", f"/v1/runs/{rid}/finish", {}),
        ("POST", "/v1/runs", {"agent": "x"}),
        ("POST", "/v1/runs", {"agent": "x", "parent_id": other}),
        ("POST", "/v1/gate", {"run_id": other, "tool": "bash"}),
        ("POST", "/v1/gate", {"run_id": [rid], "tool": "bash"}),
        ("POST", "/v1/gate", {"run_id": 0, "tool": "bash"}),
    ]
    for method, path, body in forbidden:
        status, out = api.call(tok, method, path, body)
        assert status == 403, (method, path, status, out)


@pytest.mark.parametrize(
    "path",
    [
        "/v1/runs/{rid}/../../status",
        "/v1/runs/{rid}%2F..%2F..%2Fstatus",
        "/v1/runs/{rid}/spend/../../{other}",
        "//v1/runs/{other}",
        "/v1/runs/{other}?run_id={rid}",
    ],
)
def test_path_tricks_do_not_widen_scope(api, two, path):  # noqa: F811
    rid, tok, other, _, _ = two
    status, _ = api.call(tok, "GET", path.format(rid=rid, other=other))
    assert status in (403, 404, 405)


def test_header_and_query_token_tricks(api, two):  # noqa: F811
    rid, tok, _, _, _ = two
    for headers in (
        {"Authorization": f"bearer {tok}"},
        {"Authorization": f"Token {tok}"},
        {"Authorization": tok},
        {"X-Cutoff-Token": api.admin.lower()},
        {"Authorization": "Bearer " + api.admin[:-1]},
        {"Authorization": "Bearer " + api.admin + "x"},
        {"Authorization": "Bearer crt_"},
        {"Authorization": "Bearer "},
    ):
        assert api.call(None, "GET", "/v1/status", headers=headers)[0] == 401
    assert api.call(None, "GET", f"/v1/status?token={api.admin}")[0] == 401
    assert api.call(None, "GET", f"/v1/runs/{rid}?access_token={tok}")[0] == 401


def test_duplicate_authorization_headers(api, two):  # noqa: F811
    """First header wins; a second admin header cannot be smuggled behind a run token."""
    rid, tok, _, _, _ = two
    host, port = api.url.removeprefix("http://").split(":")
    req = (
        f"GET /v1/status HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\n"
        f"Authorization: Bearer {api.admin}\r\nConnection: close\r\n\r\n"
    )
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.sendall(req.encode())
        resp = s.recv(4096).decode()
    assert resp.startswith("HTTP/1.1 403")


def test_registration_cannot_forge_status_or_spend(api, two):  # noqa: F811
    rid, tok, _, _, _ = two
    status, child = api.child(
        tok, rid, status="finished", spent_usd=-100, reserved_usd=-100, budget_usd=1
    )
    assert status == 200
    run = api.plane.get_run(child["run_id"])
    assert run.status == "running" and run.spent_usd == 0 and run.reserved_usd == 0


def test_session_lookup_cannot_be_shadowed(api):  # noqa: F811
    victim, _ = api.run(agent="opencode", session_id="ses_victim")
    rid, tok = api.run(agent="hermes")
    api.child(tok, rid, agent="opencode", session_id="ses_victim", started_at=9e15)
    api.call(api.admin, "POST", "/v1/kill", {"run_id": victim, "reason": "operator"})
    # a hook with no CUTOFF_RUN_ID (agent not started by `cutoff run`) identifies by session
    body = {"agent": "opencode", "session_id": "ses_victim", "tool": "bash", "args": {}}
    status, g = api.call(api.admin, "POST", "/v1/gate", body)
    assert g["decision"] == "deny", g


@pytest.mark.parametrize("bad_id", ["rt child", "x" * 200, "../../halted", "a:b", "run\n1"])
def test_run_ids_must_be_halt_file_safe(api, bad_id):  # noqa: F811
    rid, tok = api.run()
    status, _ = api.child(tok, rid, run_id=bad_id)
    if status == 200:
        api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "operator"})
        assert haltfiles.run_halt(bad_id) is not None, "halted run has no halt file"
    else:
        assert status == 400


def test_nan_and_inf_amounts_are_refused_cleanly(api):  # noqa: F811
    """NaN reaches sqlite as NULL and fails the NOT NULL constraint: no overspend, but a 500."""
    rid, tok = api.run(budget_usd=1)
    for raw in (b'{"reserve_usd": NaN}', b'{"commit_usd": NaN}', b'{"release_usd": NaN}'):
        status, _ = api.call(tok, "POST", f"/v1/runs/{rid}/spend", raw=raw)
        assert status in (400, 500)
    run = api.plane.get_run(rid)
    assert run.spent_usd == 0 and run.reserved_usd == 0


def test_nan_amounts_are_400(api):  # noqa: F811
    rid, tok = api.run(budget_usd=1)
    status, _ = api.call(tok, "POST", f"/v1/runs/{rid}/spend", raw=b'{"commit_usd": NaN}')
    assert status == 400
