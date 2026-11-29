"""Chaos tests: failing providers, failing disks, a dying control plane, locks and skew."""

from __future__ import annotations

import errno
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import types

import pytest

from cutoff import http
from cutoff.control import haltfiles, killer
from cutoff.control.cli import _report_exit
from cutoff.control.plane import ControlPlane
from cutoff.control.server import make_server, start_in_thread
from cutoff.evidence import Ledger, verify
from cutoff.integrations import client
from cutoff.integrations.payloads import GateCall
from cutoff.models import fingerprint
from cutoff.testing.netguard import local_only
from tests.test_control_support import (  # noqa: F401
    cutoff_env,
    env_cred,
    free_port,
    procs,
    wait_dead,
)
from tests.test_qa_robust_support import FaultyMock


@pytest.fixture
def fmock(monkeypatch):
    with local_only(), FaultyMock() as m:
        for k, v in m.env().items():
            monkeypatch.setenv(k, v)
        yield m


@pytest.fixture
def plane(cutoff_env, fmock):  # noqa: F811
    return ControlPlane(probe_timeout=1.0, halt_timeout=3.0)


def _slack(monkeypatch, m, var="QA_SLACK"):
    tok = m.issue("slack", "slack_bot")
    return tok, env_cred(monkeypatch, var, tok, "slack", "slack_bot")


def _github(monkeypatch, m, var):
    tok = m.issue("github", "github_pat_classic")
    return tok, env_cred(monkeypatch, var, tok, "github", "github_pat_classic")


# provider failures ------------------------------------------------------------------------


def test_transient_revoke_500_is_retried(plane, fmock, monkeypatch):
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    fmock.fail("POST", "/slack/auth.revoke", ["500"])
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    assert rep["resources"][0]["closed"]
    assert not fmock.is_live(tok)


def test_rate_limited_batch_revoke_is_retried(plane, fmock, monkeypatch):
    toks, creds = zip(*[_github(monkeypatch, fmock, f"QA_GH_{i}") for i in range(3)], strict=True)
    rid = plane.register({"agent": "qa", "credentials": list(creds)})
    fmock.fail("POST", "/github/credentials/revoke", ["429"])
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    assert all(r["closed"] for r in rep["resources"])


def test_persistent_revoke_failure_is_reported_open(plane, fmock, monkeypatch):
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    fmock.fail("POST", "/slack/auth.revoke", ["503"], always=True)
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    (res,) = rep["resources"]
    assert res["closed"] is False
    assert "503" in rep["revokes"][0]["detail"]
    assert rep["verification"][0]["status"] == "live"
    assert _report_exit(rep) == 3
    assert tok not in json.dumps(rep)
    assert verify().ok
    assert fmock.is_live(tok)


def test_partial_failure_still_closes_other_providers(plane, fmock, monkeypatch):
    gh_tok, gh = _github(monkeypatch, fmock, "QA_GH")
    sl_tok, sl = _slack(monkeypatch, fmock)
    g_tok = fmock.issue("google", "google_oauth_access")
    g = env_cred(monkeypatch, "QA_GOOGLE", g_tok, "google", "google_oauth_access")
    parent = plane.register({"agent": "qa", "credentials": [gh]})
    plane.register({"agent": "qa", "parent_id": parent, "credentials": [sl, g]})
    fmock.fail("POST", "/github/credentials/revoke", ["500"], always=True)
    rep = plane.kill({"run_id": parent, "reason": "qa"})
    closed = {r["provider"]: r["closed"] for r in rep["resources"]}
    assert closed == {"github": False, "slack": True, "google": True}
    assert fmock.is_live(gh_tok) and not fmock.is_live(sl_tok) and not fmock.is_live(g_tok)
    assert _report_exit(rep) == 3
    assert verify().ok


def test_hanging_provider_is_bounded_by_the_context_timeout(cutoff_env, fmock, monkeypatch):  # noqa: F811
    from cutoff.providers.base import ProviderContext

    plane = ControlPlane(probe_timeout=0.5, provider_ctx=ProviderContext(timeout=0.5))
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    fmock.fail("POST", "/slack/auth.revoke", ["sleep:3"])
    t0 = time.monotonic()
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    assert time.monotonic() - t0 < 2.5
    assert rep["resources"][0]["closed"] is False
    assert "timed out" in (rep["revokes"][0]["detail"] or "").lower()


def test_slow_propagation_is_waited_for(cutoff_env, fmock, monkeypatch):  # noqa: F811
    fmock.propagation["slack"] = 0.8
    plane = ControlPlane(probe_timeout=4.0)
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    (res,) = rep["resources"]
    assert res["closed"] and res["time_to_close_ms"] >= 800


def test_propagation_slower_than_probe_window_is_reported_open(cutoff_env, fmock, monkeypatch):  # noqa: F811
    fmock.propagation["slack"] = 3.0
    plane = ControlPlane(probe_timeout=0.6)
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    (res,) = rep["resources"]
    assert rep["revokes"][0]["ok"] is True
    assert res["closed"] is False and res["time_to_close_ms"] is None
    assert _report_exit(rep) == 3


# disk failures ----------------------------------------------------------------------------


def _enospc(*a, **k):
    raise OSError(errno.ENOSPC, "No space left on device")


def test_kill_survives_halt_file_write_failure(plane, fmock, monkeypatch, procs):  # noqa: F811
    p = procs.sleeper()
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "pid": p.pid, "pgid": p.pid, "credentials": [cred]})
    monkeypatch.setattr(haltfiles, "_write", _enospc)
    err = None
    try:
        plane.kill({"run_id": rid, "reason": "disk full"})
    except OSError as e:
        err = e
    assert plane.get_run(rid).status == "halted"
    assert wait_dead(p.pid, 3)
    assert not fmock.is_live(tok)
    assert err is None


def test_kill_report_survives_ledger_failure(plane, fmock, monkeypatch, procs):  # noqa: F811
    p = procs.sleeper()
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "pid": p.pid, "pgid": p.pid, "credentials": [cred]})
    monkeypatch.setattr(Ledger, "append", lambda self, t, payload: _enospc())
    rep = None
    try:
        rep = plane.kill({"run_id": rid, "reason": "disk full"})
    except OSError:
        pass
    assert wait_dead(p.pid, 3)
    assert not fmock.is_live(tok)
    assert rep is not None and plane.status()["last_kill"] is not None


def test_gate_with_read_only_home(tmp_path):
    home = tmp_path / "ro-home"
    home.mkdir()
    home.chmod(0o500)
    try:
        env = {
            **os.environ,
            "CUTOFF_HOME": str(home),
            "CUTOFF_URL": f"http://127.0.0.1:{free_port()}",
            "CUTOFF_TOKEN": "x",
            "CUTOFF_RUN_ID": "run_abc",
            "CUTOFF_FAIL_MODE": "closed",
        }
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"},
        }
        r = subprocess.run(
            [sys.executable, "-m", "cutoff.cli", "gate", "--agent", "claude-code"],
            input=json.dumps(payload),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
    finally:
        home.chmod(0o700)
    assert "Traceback" not in r.stderr
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# control plane down or restarted ---------------------------------------------------------


def _serve(env: dict, port: int) -> subprocess.Popen:
    p = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "serve", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if http.request("GET", f"http://127.0.0.1:{port}/healthz", timeout=0.3).status == 200:
            return p
        time.sleep(0.05)
    p.kill()
    raise RuntimeError("server did not start")


def _admin(port, method, path, body=None, timeout=10.0):
    return http.request(
        method,
        f"http://127.0.0.1:{port}{path}",
        headers={"Authorization": "Bearer qa-admin"},
        json_body=body,
        timeout=timeout,
    )


@pytest.fixture
def served(cutoff_env, fmock, monkeypatch, tmp_path):  # noqa: F811
    port = int(os.environ["CUTOFF_URL"].rsplit(":", 1)[1])
    monkeypatch.setenv("CUTOFF_TOKEN", "qa-admin")
    monkeypatch.setenv("CUTOFF_PROBE_TIMEOUT", "2")
    env = {**os.environ, "HOME": str(tmp_path)}
    started: list[subprocess.Popen] = []

    def start():
        p = _serve(env, port)
        started.append(p)
        return p

    yield port, start
    for p in started:
        if p.poll() is None:
            p.kill()
        p.wait(5)


def test_server_dies_mid_run_hooks_and_cli_fall_back(served, fmock, monkeypatch, procs, tmp_path):  # noqa: F811
    port, start = served
    srv = start()
    p = procs.sleeper()
    tok = fmock.issue("slack", "slack_bot")
    env_file = tmp_path / "creds.env"
    env_file.write_text(f"SLACK={tok}\n")
    cred = {
        "provider": "slack",
        "kind": "slack_bot",
        "fingerprint": fingerprint(tok),
        "preview": "xoxb…",
        "secret_ref": {"kind": "file_env", "path": str(env_file), "locator": "SLACK"},
    }
    a = _admin(
        port,
        "POST",
        "/v1/runs",
        {"agent": "qa", "pid": p.pid, "pgid": p.pid, "credentials": [cred]},
    ).json()["run_id"]
    b = _admin(port, "POST", "/v1/runs", {"agent": "qa"}).json()["run_id"]
    assert _admin(port, "POST", "/v1/kill", {"run_id": b, "reason": "qa"}).status == 200
    srv.send_signal(signal.SIGKILL)
    srv.wait(5)

    call = GateCall(agent="opencode", tool="bash", args={"command": "ls"})
    assert client.gate(call, run_id=b, timeout=0.5).decision == "deny"
    assert client.gate(call, run_id=a, timeout=0.5).decision == "deny"  # managed: fail closed
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    assert client.gate(call, run_id=a, timeout=0.5).decision == "allow"
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "closed")
    assert client.gate(call, run_id=a, timeout=0.5).decision == "deny"

    from cutoff.cli import main

    assert main(["kill", a, "--reason", "server gone"]) == 0
    assert wait_dead(p.pid, 3)
    assert not fmock.is_live(tok)
    assert verify().ok


def test_server_restart_during_kill_recovers(served, fmock, monkeypatch, procs, tmp_path):  # noqa: F811
    port, start = served
    srv = start()
    p = procs.sleeper()
    tok = fmock.issue("slack", "slack_bot")
    env_file = tmp_path / "creds.env"
    env_file.write_text(f"SLACK={tok}\n")
    cred = {
        "provider": "slack",
        "kind": "slack_bot",
        "fingerprint": fingerprint(tok),
        "preview": "xoxb…",
        "secret_ref": {"kind": "file_env", "path": str(env_file), "locator": "SLACK"},
    }
    rid = _admin(
        port,
        "POST",
        "/v1/runs",
        {"agent": "qa", "pid": p.pid, "pgid": p.pid, "credentials": [cred]},
    ).json()["run_id"]
    fmock.fail("POST", "/slack/auth.revoke", ["sleep:3"])
    t = threading.Thread(
        target=_admin, args=(port, "POST", "/v1/kill", {"run_id": rid, "reason": "qa"}), daemon=True
    )
    t.start()
    time.sleep(0.8)
    srv.send_signal(signal.SIGKILL)
    srv.wait(5)
    assert wait_dead(p.pid, 3)  # halts went first
    assert haltfiles.run_halt(rid) is not None
    assert [e for e in Ledger().entries() if e.get("type") == "kill"] == []

    start()
    assert _admin(port, "GET", f"/v1/runs/{rid}").json()["status"] == "halted"
    g = _admin(port, "POST", "/v1/gate", {"run_id": rid, "tool": "bash", "args": {"command": "ls"}})
    assert g.json()["decision"] == "deny"
    rep = _admin(port, "POST", "/v1/kill", {"run_id": rid, "reason": "retry"}, timeout=20).json()
    assert rep["resources"][0]["closed"]
    assert not fmock.is_live(tok)
    assert verify().ok
    assert len([e for e in Ledger().entries() if e.get("type") == "kill"]) == 1


def test_interrupted_kill_leaves_a_trace(plane, fmock, monkeypatch):
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})

    class Crash(BaseException):
        pass

    def crash(*a, **k):
        raise Crash  # stands in for SIGKILL right after the halt step

    monkeypatch.setattr(killer, "_prepare", crash)
    with pytest.raises(Crash):
        plane.kill({"run_id": rid, "reason": "qa"})
    assert plane.get_run(rid).status == "halted"
    assert plane.status()["last_kill"] is not None or Ledger().entries()


# locks, backlog, CPU ----------------------------------------------------------------------


@pytest.fixture
def inproc(cutoff_env, monkeypatch):  # noqa: F811
    plane = ControlPlane()
    srv = make_server(0, plane=plane, token="qa-admin")
    start_in_thread(srv)
    monkeypatch.setenv("CUTOFF_URL", srv.url)
    monkeypatch.setenv("CUTOFF_TOKEN", "qa-admin")
    yield plane, srv
    srv.shutdown()
    srv.server_close()


def test_gate_answers_while_another_connection_holds_the_write_lock(inproc):
    plane, srv = inproc
    rid = plane.register({"agent": "qa", "budget_usd": 1.0})
    con = sqlite3.connect(
        plane.store.path, isolation_level=None, timeout=1, check_same_thread=False
    )
    con.execute("BEGIN EXCLUSIVE")
    threading.Timer(2.5, lambda: con.execute("ROLLBACK")).start()
    call = GateCall(agent="opencode", tool="bash", args={"command": "rm -rf ~"})
    d = client.gate(call, run_id=rid, timeout=1.0)
    time.sleep(1.8)
    assert d.source == "server" and d.decision == "ask"


def test_concurrent_clients_are_not_reset(inproc):
    plane, srv = inproc
    barrier = threading.Barrier(150)
    codes: list[int] = []

    def reg(i):
        barrier.wait()
        r = http.request(
            "POST",
            srv.url + "/v1/runs",
            headers={"Authorization": "Bearer qa-admin"},
            json_body={"agent": f"a{i}"},
            timeout=8,
        )
        codes.append(r.status)

    ts = [threading.Thread(target=reg, args=(i,)) for i in range(150)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert codes.count(0) == 0, f"{codes.count(0)} of 150 connections failed"


def test_padded_destructive_command_is_not_allowed(inproc):
    plane, srv = inproc
    rid = plane.register({"agent": "qa"})
    call = GateCall(agent="opencode", tool="bash", args={"command": "rm -rf ~; " + "cp " * 3000})
    d = client.gate(call, run_id=rid, timeout=0.5)
    assert d.decision != "allow", d


# races ------------------------------------------------------------------------------------


def test_run_registered_during_kill_all_is_covered(plane, fmock, monkeypatch, procs):  # noqa: F811
    plane.register({"agent": "qa"})
    p = procs.sleeper()
    tok, cred = _slack(monkeypatch, fmock)
    late: list[str] = []
    real = haltfiles.set_global

    def racing_set_global(reason, kill_id=None):
        late.append(
            plane.register({"agent": "late", "pid": p.pid, "pgid": p.pid, "credentials": [cred]})
        )
        real(reason, kill_id)

    monkeypatch.setattr(haltfiles, "set_global", racing_set_global)
    plane.kill({"scope": "all", "reason": "qa"})
    assert plane.get_run(late[0]).status == "halted"
    assert wait_dead(p.pid, 2)
    assert not fmock.is_live(tok)


def test_concurrent_budget_trips_kill_once(plane, monkeypatch):
    parent = plane.register({"agent": "qa", "budget_usd": 1.0})
    kids = [plane.register({"agent": "qa", "parent_id": parent}) for _ in range(6)]
    real = killer.kill

    def slow_kill(*a, **k):
        time.sleep(0.3)
        return real(*a, **k)

    monkeypatch.setattr(killer, "kill", slow_kill)
    barrier = threading.Barrier(len(kids))

    def spend(k):
        barrier.wait()
        plane.spend(k, {"reserve_usd": 5.0})

    ts = [threading.Thread(target=spend, args=(k,)) for k in kids]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    kills = [e for e in Ledger().entries() if e["type"] == "kill"]
    assert len(kills) == 1, f"{len(kills)} kills for one budget breach"


# clock skew -------------------------------------------------------------------------------


def test_kill_timings_ignore_wall_clock_jumps(cutoff_env, fmock, monkeypatch):  # noqa: F811
    fmock.propagation["slack"] = 0.4
    real_time = time.time
    calls = [0]

    def skewed():
        calls[0] += 1
        return real_time() - 3600 * calls[0]

    monkeypatch.setattr(
        killer,
        "time",
        types.SimpleNamespace(time=skewed, monotonic=time.monotonic, sleep=time.sleep),
    )
    plane = ControlPlane(probe_timeout=3.0)
    tok, cred = _slack(monkeypatch, fmock)
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    rep = plane.kill({"run_id": rid, "reason": "qa"})
    assert 0 <= rep["time_to_close_ms"] < 5000
    assert 400 <= rep["resources"][0]["time_to_close_ms"] < 5000


def test_session_lookup_survives_clock_step_back(plane):
    now = time.time()
    old = plane.register({"agent": "opencode", "session_id": "ses_1", "started_at": now})
    plane.finish(old)
    new = plane.register({"agent": "opencode", "session_id": "ses_1", "started_at": now - 3600})
    plane.kill({"run_id": new, "reason": "qa", "revoke": False})
    d = plane.gate({"agent": "opencode", "session_id": "ses_1", "tool": "bash", "args": {}})
    assert d["decision"] == "deny"


def test_revocation_does_not_wait_behind_slow_halts(cutoff_env, fmock, monkeypatch):  # noqa: F811
    plane = ControlPlane(probe_timeout=2.0, halt_timeout=1.0)
    stubborn = [
        subprocess.Popen(
            ["bash", "-c", 'trap "" TERM; while :; do sleep 0.2; done'],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(34)
    ]
    try:
        time.sleep(0.2)
        tok, cred = _slack(monkeypatch, fmock)
        parent = plane.register({"agent": "qa", "credentials": [cred]})
        for p in stubborn:
            plane.register({"agent": "qa", "parent_id": parent, "pid": p.pid, "pgid": p.pid})
        rep = plane.kill({"run_id": parent, "reason": "qa"})
        assert all(h["ok"] for h in rep["halts"])
        (res,) = rep["resources"]
        assert res["closed"]
        assert res["time_to_close_ms"] < 500, res["time_to_close_ms"]
    finally:
        for p in stubborn:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            p.wait(5)
