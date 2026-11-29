"""CLI tests: `cutoff serve` as a real subprocess, plus the in-process fallback."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from cutoff import config
from cutoff.cli import main
from cutoff.control.client import Client, ServerError, gate_with_fallback
from cutoff.control.plane import ControlPlane
from tests.test_control_support import cutoff_env, free_port, procs, reap  # noqa: F401


@pytest.fixture
def server(cutoff_env, monkeypatch):  # noqa: F811
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("CUTOFF_URL", url)
    proc = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "serve", "--port", str(port)],
        env={**os.environ},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    client = Client()
    deadline = time.monotonic() + 15
    while not client.up(timeout=0.5):
        assert proc.poll() is None, proc.stdout.read()
        assert time.monotonic() < deadline, "server did not start"
        time.sleep(0.1)
    yield client
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    proc.stdout.close()


def test_serve_status_runs_kill(server, procs, capsys):  # noqa: F811
    agent, grandchild = procs.tree_agent()
    parent = server.register(
        {"agent": "opencode", "pid": agent.pid, "pgid": agent.pid, "label": "demo"}
    )
    child = server.register({"agent": "opencode", "parent_id": parent})

    assert main(["status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["server"] == server.url and st["runs"]["running"] == 2

    assert main(["runs"]) == 0
    out = capsys.readouterr().out
    assert parent in out and child in out and "demo" in out

    assert main(["kill", parent, "--reason", "cli test"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Kill complete. 1 of 1 stop target confirmed")
    assert "Evidence: seq 1" in out
    assert reap(agent)
    assert (
        server.gate({"run_id": child, "agent": "opencode", "tool": "bash", "args": {}})["decision"]
        == "deny"
    )

    assert main(["drill", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["drill"] is True and rep["checks"]["passed"] is True

    assert main(["status"]) == 0
    assert "last drill" in capsys.readouterr().out
    assert main(["evidence", "verify"]) == 0

    with pytest.raises(ServerError) as e:
        Client(token="wrong").status()
    assert e.value.status == 401


def test_kill_runs_in_process_when_server_down(cutoff_env, procs, capsys):  # noqa: F811
    p = procs.sleeper()
    rid = ControlPlane().register({"agent": "hermes", "pid": p.pid, "pgid": p.pid})
    assert main(["kill", "--all", "--reason", "offline", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["run_ids"] == [rid] and rep["halts"][0]["ok"]
    assert reap(p)
    assert (config.home() / "halted").exists()
    assert main(["status"]) == 0
    assert "global halt: ON" in capsys.readouterr().out
    assert main(["resume"]) == 0
    assert not (config.home() / "halted").exists()
    assert main(["evidence", "verify"]) == 0


def test_kill_argument_errors(cutoff_env, capsys):  # noqa: F811
    assert main(["kill", "--reason", "x"]) == 2
    assert main(["kill", "run_a", "--all", "--reason", "x"]) == 2
    assert main(["kill", "run_missing", "--reason", "x"]) == 2
    assert "not found" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["kill", "run_a"])


def test_evidence_verify_fails_after_tamper(cutoff_env, capsys):  # noqa: F811
    assert main(["drill"]) == 0
    path = config.ledger_path()
    entry = json.loads(path.read_text())
    entry["payload"]["reason"] = "edited"
    path.write_text(json.dumps(entry) + "\n")
    capsys.readouterr()
    assert main(["evidence", "verify"]) == 1
    assert "hash mismatch" in capsys.readouterr().out


def test_gate_fallback(cutoff_env, monkeypatch, capsys):  # noqa: F811
    payload = {"run_id": "run_offline", "agent": "opencode", "tool": "bash", "args": {}}
    d = gate_with_fallback(payload)
    assert d["decision"] == "allow"
    assert "failing open" in capsys.readouterr().err
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "closed")
    assert gate_with_fallback(payload)["decision"] == "deny"
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    from cutoff.control import haltfiles

    haltfiles.set_run("run_offline", "test")
    d = gate_with_fallback(payload)
    assert d["decision"] == "deny" and d["rule"] == "halt"
    assert haltfiles.check("run_other") is None
    haltfiles.set_global("everything")
    assert "global" in haltfiles.check("run_other")
    assert haltfiles.run_path("../etc") is None
