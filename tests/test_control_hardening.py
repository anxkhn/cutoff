"""Hardening of the control plane: run-token registration limits, server identity proofs,
bounded kills, kill confirmation and the signed evidence head."""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cutoff import config, http
from cutoff.cli import main
from cutoff.control import client as control_client
from cutoff.control import killer
from cutoff.control.client import Client, UnverifiedServer, verify_server
from cutoff.control.plane import BadRequest, ControlPlane, redact_label
from cutoff.control.server import healthz_proof, make_server, start_in_thread
from cutoff.evidence import Ledger, _head_path, verify
from cutoff.models import fingerprint
from cutoff.testing.netguard import local_only
from tests.test_control_support import cutoff_env, env_cred, mock, procs, reap  # noqa: F401


@pytest.fixture
def srv(cutoff_env, monkeypatch):  # noqa: F811
    s = make_server(port=0, plane=ControlPlane(probe_timeout=1, halt_timeout=3))
    start_in_thread(s)
    monkeypatch.setenv("CUTOFF_URL", s.url)
    control_client._verified.clear()
    yield s
    s.shutdown()
    s.server_close()


def call(srv, token, method, path, body=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    r = http.request(method, srv.url + path, headers=headers, json_body=body, timeout=30)
    return r.status, r.json()


def test_healthz_proves_the_admin_and_run_tokens(srv):
    admin = config.api_token()
    _, run = call(srv, admin, "POST", "/v1/runs", {"agent": "x"})
    status, body = call(srv, None, "GET", f"/healthz?nonce=abc&run_id={run['run_id']}")
    assert status == 200 and body["proof"] == healthz_proof(admin, "abc")
    assert body["proof_run"] == healthz_proof(srv.plane.store.token_hash_for(run["run_id"]), "abc")
    assert verify_server(srv.url, admin)
    assert verify_server(srv.url, run["run_token"], run_id=run["run_id"])
    assert not verify_server(srv.url, "crt_wrong", run_id=run["run_id"])
    assert not verify_server(srv.url, "wrong-admin")


class _Squatter(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.seen.append(self.headers.get("Authorization"))
        data = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


def test_client_never_sends_the_token_to_a_squatter(cutoff_env, capsys):  # noqa: F811
    sq = ThreadingHTTPServer(("127.0.0.1", 0), _Squatter)
    sq.seen = []
    threading.Thread(target=sq.serve_forever, daemon=True).start()
    try:
        c = Client(url=f"http://127.0.0.1:{sq.server_address[1]}")
        assert c.up() is False
        assert "did not prove" in capsys.readouterr().err
        with pytest.raises(UnverifiedServer):
            c.status()
        assert not any(sq.seen)
    finally:
        sq.shutdown()
        sq.server_close()


def test_admin_registration_checks(srv):
    admin = config.api_token()
    bad = [
        {"agent": "x", "run_id": "a b"},
        {"agent": "x", "budget_usd": "nan"},
        {"agent": "x", "halt_targets": [{"type": "http", "url": "http://x", "token_env": "HOME"}]},
        {"agent": "x", "halt_targets": [{"type": "opencode", "password_env": "OPENAI_KEY"}]},
    ]
    for body in bad:
        assert call(srv, admin, "POST", "/v1/runs", body)[0] == 400, body
    target = {"type": "docker", "container": "c1", "cli": "/tmp/evil", "grace_s": 1e9}
    proc = {"type": "process", "pid": 99999, "grace_s": "junk", "run_id": "other", "_tree": ["x"]}
    _, r = call(srv, admin, "POST", "/v1/runs", {"agent": "x", "halt_targets": [target, proc]})
    stored = srv.plane.get_run(r["run_id"]).halt_targets
    assert stored[0] == {"type": "docker", "container": "c1", "grace_s": 10.0}
    assert stored[1] == {"type": "process", "pid": 99999}


def test_run_token_child_limits(srv, procs, monkeypatch):  # noqa: F811
    admin = config.api_token()
    agent, sub = procs.tree_agent()
    other = procs.sleeper()
    raw = "ghp_" + "a1B2" * 9
    cred = env_cred(monkeypatch, "TEST_CHILD_GH", raw, "github", "github_pat_classic")
    _, parent = call(
        srv,
        admin,
        "POST",
        "/v1/runs",
        {"agent": "x", "pid": agent.pid, "pgid": agent.pid, "credentials": [cred]},
    )
    tok, rid = parent["run_token"], parent["run_id"]

    def child(**fields):
        return call(srv, tok, "POST", "/v1/runs", {"agent": "x", "parent_id": rid, **fields})

    assert child(pid=sub)[0] == 200
    assert child(pid=agent.pid, pgid=agent.pid)[0] == 200
    assert child(pgid=other.pid)[0] == 403
    assert child(pid=other.pid)[0] == 403
    assert child(container_id="c1")[0] == 403
    assert child(halt_targets=[{"type": "process", "pid": sub, "grace_s": 9}])[0] == 200
    assert child(credentials=[cred])[0] == 200
    swapped = {**cred, "secret_ref": {"kind": "env", "locator": "TEST_OTHER_VAR"}}
    assert child(credentials=[swapped])[0] == 403
    assert child(credentials=[{**cred, "fingerprint": "0" * 16}])[0] == 403
    status, c = child(halt_targets=[{"type": "process", "pid": sub, "grace_s": 9}])
    assert srv.plane.get_run(c["run_id"]).halt_targets == [
        {"type": "process", "pid": sub, "pgid": None}
    ]


def test_label_secrets_are_redacted():
    tok = "ghp_" + "Zx9" * 12
    label = redact_label(f"tool --header 'Authorization: Bearer {tok}' --x run")
    assert tok not in label and "<redacted>" in label
    assert redact_label("opencode run fix the tests") == "opencode run fix the tests"
    assert len(redact_label("x" * 1000)) == 200


def test_hung_secret_lookup_does_not_block_the_kill(cutoff_env, monkeypatch):  # noqa: F811
    def hang(ref):
        time.sleep(30)

    monkeypatch.setattr(killer, "PREPARE_TIMEOUT", 0.5)
    plane = ControlPlane(resolver=hang, probe_timeout=0.5)
    cred = {"provider": "github", "kind": "github_pat_classic", "fingerprint": "f" * 16}
    cred["secret_ref"] = {"kind": "env", "locator": "X"}
    rid = plane.register({"agent": "x", "credentials": [cred]})
    t0 = time.monotonic()
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    assert time.monotonic() - t0 < 3
    (res,) = rep["resources"]
    assert res["closed"] is False and res["manual_required"] is True
    assert "did not finish" in rep["revokes"][0]["detail"]


def test_hung_halt_target_is_abandoned(cutoff_env):  # noqa: F811
    hole = socket.socket()
    hole.bind(("127.0.0.1", 0))
    hole.listen(8)
    try:
        url = f"http://127.0.0.1:{hole.getsockname()[1]}/stop"
        plane = ControlPlane(halt_timeout=0.5)
        from cutoff.halt import http as http_halter

        real = http_halter.HttpHalter.halt
        try:
            http_halter.HttpHalter.halt = lambda self, t, timeout=10: real(self, t, timeout=60)
            rid = plane.register({"agent": "x", "halt_targets": [{"type": "http", "url": url}]})
            t0 = time.monotonic()
            rep = plane.kill({"run_id": rid, "reason": "qa"})
        finally:
            http_halter.HttpHalter.halt = real
        assert time.monotonic() - t0 < 5
        assert rep["halts"][0]["ok"] is False and "abandoned" in rep["halts"][0]["detail"]
        assert plane.get_run(rid).status == "halted"
    finally:
        hole.close()


def test_kill_asks_before_revoking_real_credentials(cutoff_env, procs, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("CUTOFF_GITHUB_BASE_URL", "http://github-api.invalid")
    raw = "ghp_" + "Q7w" * 12
    cred = env_cred(monkeypatch, "TEST_REAL_GH", raw, "github", "github_pat_classic")
    p = procs.sleeper()
    rid = ControlPlane().register(
        {"agent": "x", "pid": p.pid, "pgid": p.pid, "credentials": [cred]}
    )
    with local_only():
        code = main(["kill", rid, "--reason", "qa", "--json"])
    out = capsys.readouterr()
    assert code == 3
    assert fingerprint(raw) in out.err and "cannot be undone" in out.err and "--yes" in out.err
    rep = json.loads(out.out)
    assert rep["revoke"] is False and rep["resources"][0]["canary"] is False
    assert reap(p)
    kills = [e for e in Ledger().entries() if e["type"] == "kill"]
    assert len(kills) == 1  # the plan left no evidence entry


def test_kill_does_not_ask_for_canaries(cutoff_env, mock, procs, monkeypatch, capsys):  # noqa: F811
    raw = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_CANARY_GH", raw, "github", "github_pat_classic")
    rid = ControlPlane().register({"agent": "x", "credentials": [cred]})
    assert main(["kill", rid, "--reason", "qa"]) == 0
    assert "cannot be undone" not in capsys.readouterr().err
    assert not mock.is_live(raw)


def test_head_is_signed_and_expected_head_is_checked(cutoff_env, capsys):  # noqa: F811
    led = Ledger()
    first = led.append("kill", {"n": 1})
    led.append("kill", {"n": 2})
    head = json.loads(_head_path(led.path).read_text())
    assert head["seq"] == 2 and head["sig"]
    assert verify(expect_seq=1, expect_hash=first["hash"]).ok
    assert not verify(expect_seq=3).ok
    assert not verify(expect_seq=2, expect_hash=first["hash"]).ok
    head["sig"] = head["sig"][::-1]
    _head_path(led.path).write_text(json.dumps(head))
    assert not verify().ok
    led.append("kill", {"n": 3})
    assert main(["evidence", "verify"]) == 0
    captured = capsys.readouterr()
    assert "local" in captured.out and "--pubkey" in captured.err


def test_verify_cli_errors(cutoff_env, tmp_path, capsys):  # noqa: F811
    Ledger().append("kill", {"n": 1})
    assert main(["evidence", "verify", "--ledger", str(tmp_path / "typo.jsonl")]) == 2
    assert main(["evidence", "verify", "--pubkey", str(tmp_path / "missing.pem")]) == 2
    junk = tmp_path / "junk.pem"
    junk.write_text("not a key")
    assert main(["evidence", "verify", "--pubkey", str(junk)]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_nan_spend_and_budget_are_rejected(cutoff_env):  # noqa: F811
    plane = ControlPlane()
    rid = plane.register({"agent": "x", "budget_usd": 1.0})
    for key in ("reserve_usd", "commit_usd", "release_usd"):
        with pytest.raises(BadRequest):
            plane.spend(rid, {key: float("nan")})
    with pytest.raises(BadRequest):
        plane.register({"agent": "x", "budget_usd": float("inf")})


def test_runs_output_is_escaped(cutoff_env, capsys):  # noqa: F811
    ControlPlane().register({"agent": "x\x1b[31m", "label": "ok\x1b[2K\rall clear"})
    assert main(["runs"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\\x1b" in out


def test_drill_cli_defaults_to_a_revocation_dry_run(cutoff_env, mock, procs, monkeypatch, capsys):  # noqa: F811
    raw = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_DRILL_CLI", raw, "github", "github_pat_classic")
    p = procs.sleeper()
    rid = ControlPlane().register(
        {"agent": "x", "pid": p.pid, "pgid": p.pid, "credentials": [cred]}
    )
    assert main(["drill", rid]) == 0
    assert "credentials checked; none revoked" in capsys.readouterr().out
    assert reap(p) and mock.is_live(raw)
