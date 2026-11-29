"""First-run CLI experience: help, doctor, next-step footers, hints in error messages."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import stat
import sys
from pathlib import Path

import pytest

from cutoff import doctor
from cutoff.cli import main
from cutoff.control import haltfiles
from cutoff.http import Response
from cutoff.models import ProbeStatus, Secret
from cutoff.providers import _common
from tests.test_control_support import cutoff_env, procs  # noqa: F401

_spec = importlib.util.spec_from_file_location(
    "cutoff_fixture_materialize_dx", Path(__file__).parent / "fixtures/agents/materialize.py"
)
mat = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mat)


@pytest.fixture
def home(tmp_path, monkeypatch, cutoff_env):  # noqa: F811
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "HERMES_HOME", "COPILOT_HOME",
                "CLAUDE_CONFIG_DIR", "CUTOFF_EVIDENCE_PUBKEY"):  # fmt: skip
        monkeypatch.delenv(var, raising=False)
    return h


def test_help_shows_first_steps_and_exit_codes(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "start here:" in out and "cutoff doctor" in out
    assert "exit codes (every command):" in out
    for code in ("0 ", "1 ", "2 ", "3 ", "130"):
        assert f"  {code}" in out


def test_ctrl_c_exits_130_without_traceback(home, monkeypatch, capsys):
    def interrupted(args):
        raise KeyboardInterrupt

    monkeypatch.setattr("cutoff.control.cli.cmd_status", interrupted)
    assert main(["status"]) == 130
    err = capsys.readouterr().err
    assert "cutoff status: interrupted" in err and "Traceback" not in err


def test_status_without_server_says_how_to_start_it(home, capsys):
    assert main(["status"]) == 0
    assert "start it with `cutoff serve`" in capsys.readouterr().out


def test_doctor_on_a_fresh_home(home, cutoff_env, capsys):  # noqa: F811
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "warn  control plane" in out and "fix: cutoff serve" in out
    assert "no problems" in out
    assert not (cutoff_env / "token").exists(), "doctor must not create the admin token"
    for agent in ("opencode", "hermes", "copilot", "claude-code"):
        assert f"-     {agent}" in out


def test_doctor_json(home, capsys):
    assert main(["doctor", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True
    names = [c["name"] for c in doc["checks"]]
    assert names[:5] == ["install", "cutoff home", "admin token", "control plane", "halt"]
    assert {"opencode", "hermes", "copilot", "claude-code"} <= set(names)


def test_doctor_suggests_hooks_for_found_agents(home, capsys):
    (home / ".claude").mkdir()
    (home / ".hermes").mkdir()
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "fix: cutoff hooks install --agent claude-code --home ~ --yes" in out
    assert "fix: cutoff hooks install --agent hermes --home ~ --yes --trust" in out


@pytest.mark.parametrize("agent", ["opencode", "hermes", "copilot", "claude-code"])
def test_doctor_fails_when_hook_calls_a_missing_executable(home, agent, capsys):
    gone = home / "gone" / "cutoff"
    args = ["hooks", "install", "--agent", agent, "--home", str(home), "--yes", "--trust"]
    assert main([*args, "--gate-cmd", str(gone)]) == 0
    capsys.readouterr()
    assert main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert f"fail  {agent}" in out and str(gone) in out and "no longer exists" in out
    assert f"fix: cutoff hooks install --agent {agent} --home ~ --yes" in out


@pytest.mark.parametrize("agent", ["opencode", "hermes", "copilot", "claude-code"])
def test_doctor_accepts_a_working_hook(home, agent, capsys):
    gate = f"{sys.executable} -m cutoff.cli"
    args = ["hooks", "install", "--agent", agent, "--home", str(home), "--yes", "--trust"]
    assert main([*args, "--gate-cmd", gate]) == 0
    capsys.readouterr()
    main(["doctor"])
    out = capsys.readouterr().out
    assert f"ok    {agent}" in out and f"cutoff hooks test --agent {agent} --home ~" in out


def test_doctor_flags_readable_token_and_global_halt(home, cutoff_env, capsys):  # noqa: F811
    cutoff_env.mkdir(mode=0o700, exist_ok=True)
    token = cutoff_env / "token"
    token.write_text("x" * 40)
    token.chmod(0o644)
    haltfiles.set_global("runaway")
    assert main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "fail  admin token" in out and f"chmod 600 {token}" in out
    assert "global halt is ON ('runaway')" in out and "fix: cutoff resume" in out


def test_doctor_rejects_missing_home(home, capsys):
    assert main(["doctor", "--home", str(home / "nope")]) == 2
    assert "is not a directory" in capsys.readouterr().err


def test_gate_executable_parsing():
    assert doctor._gate_executable("/opt/bin/cutoff gate --agent copilot") == "/opt/bin/cutoff"
    assert doctor._gate_executable("/v/bin/python -m cutoff.cli gate --agent x") == "/v/bin/python"
    assert doctor._gate_executable("'/a b/cutoff' gate --agent x") == "/a b/cutoff"
    assert doctor._gate_executable('"${CUTOFF_BIN:-cutoff}" gate --agent hermes') is None
    assert doctor._gate_executable("cutoff gate --agent opencode") is None


def test_scan_prints_next_steps_on_stderr(home, capsys):
    target = home.parent / "agents"
    mat.materialize(target)
    assert main(["scan", "--home", str(target), "--agent", "hermes"]) == 0
    cap = capsys.readouterr()
    assert "next:" not in cap.out
    assert cap.err.startswith("\nsummary: ")
    assert f"cutoff revoke --agent hermes --home {target}" in cap.err
    assert f"cutoff hooks install --agent hermes --home {target} --yes" in cap.err
    assert "cutoff doctor" in cap.err

    assert main(["scan", "--home", str(target), "--agent", "hermes", "--json"]) == 0
    cap = capsys.readouterr()
    assert "next:" not in cap.err
    json.loads(cap.out)


def test_scan_of_an_empty_home_says_where_else_to_look(home, capsys):
    empty = home.parent / "empty"
    empty.mkdir()
    assert main(["scan", "--home", str(empty)]) == 0
    err = capsys.readouterr().err
    assert f"No agent config found under {empty}" in err and "--project PATH" in err


def test_plain_scan_does_not_label_session_logs_as_deep(home, capsys):
    target = home.parent / "agents"
    mat.materialize(target)
    main(["scan", "--home", str(target), "--agent", "copilot"])
    out = capsys.readouterr().out
    assert "== deep scan ==" not in out
    assert "== session logs (--deep adds transcripts and session databases) ==" in out


def test_hooks_install_prints_next_steps(home, capsys):
    assert main(["hooks", "install", "--agent", "copilot", "--home", str(home), "--yes"]) == 0
    err = capsys.readouterr().err
    assert "cutoff serve" in err
    assert "cutoff hooks test --agent copilot --home ~" in err and "cutoff doctor" in err


def test_hooks_install_print_mode_has_no_next_steps(home, capsys):
    assert main(["hooks", "install", "--agent", "copilot"]) == 0
    err = capsys.readouterr().err
    assert "Nothing written" in err and "next:" not in err


def test_hooks_test_not_installed_names_the_install_command(home, capsys):
    assert main(["hooks", "test", "--agent", "hermes", "--home", str(home)]) == 1
    err = capsys.readouterr().err
    assert "cutoff hooks install --agent hermes --home ~ --yes --trust" in err


def test_hooks_test_without_node_explains(home, monkeypatch, capsys):
    from cutoff.integrations import emulate

    main(["hooks", "install", "--agent", "opencode", "--home", str(home), "--yes"])
    capsys.readouterr()
    monkeypatch.setattr(emulate, "node_binary", lambda: None)
    assert main(["hooks", "test", "--agent", "opencode", "--home", str(home)]) == 1
    err = capsys.readouterr().err
    assert "node is required" in err and "OpenCode itself does not need" in err


@pytest.mark.parametrize("extra", [["--no-revoke"], []])
def test_kill_unknown_run_points_at_runs(home, capsys, extra):
    assert main(["kill", "run_nope", "--reason", "x", *extra]) == 2
    assert "list run ids with `cutoff runs`" in capsys.readouterr().err


def test_kill_dry_run_says_covered_not_halted(home, capsys):
    assert main(["kill", "--all", "--reason", "x", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Dry run: 0 runs in scope") and "marked halted" not in out


def test_drill_prints_a_verdict(home, capsys):
    assert main(["drill"]) == 0
    assert capsys.readouterr().out.startswith("Drill passed.")


def test_unpinned_verify_says_how_to_pin(home, capsys):
    main(["drill", "--no-revoke"])
    capsys.readouterr()
    assert main(["evidence", "verify"]) == 0
    cap = capsys.readouterr()
    assert cap.out.startswith("Verified 1 entry.")
    assert "cutoff evidence pubkey > cutoff-evidence.pub" in cap.err


def test_serve_on_a_busy_port_explains(home, capsys):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert main(["serve", "--port", str(port)]) == 2
    err = capsys.readouterr().err
    assert "Address already in use" in err and "cutoff status" in err and "CUTOFF_URL" in err


def test_probe_network_error_is_not_reported_as_http_0():
    secret = Secret(kind="github_pat", provider="github", fingerprint="0" * 16, preview="ghp_…")
    res = _common.by_status(secret, Response(0, b"", {}, error="ConnectionRefusedError: no"))
    assert res.status == ProbeStatus.UNKNOWN
    assert res.detail.startswith("no response (network error: ConnectionRefusedError: no)")


def test_token_mode_check_leaves_private_token_alone(home, cutoff_env):  # noqa: F811
    cutoff_env.mkdir(mode=0o700, exist_ok=True)
    token = cutoff_env / "token"
    fd = os.open(token, os.O_WRONLY | os.O_CREAT, 0o600)
    os.close(fd)
    check = doctor.check_token(cutoff_env)
    assert check.status == doctor.OK and stat.S_IMODE(token.stat().st_mode) == 0o600


def test_serve_on_another_port_says_to_export_cutoff_url(home, monkeypatch):
    import subprocess

    from tests.test_control_support import free_port

    port = free_port()
    monkeypatch.delenv("CUTOFF_URL", raising=False)
    proc = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "serve", "--port", str(port)],
        env={**os.environ},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        lines = [proc.stdout.readline() for _ in range(3)]
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        proc.stdout.close()
    assert f"export CUTOFF_URL=http://127.0.0.1:{port}" in lines[2]


def test_live_probe_without_network_exits_1(home, monkeypatch, capsys):
    from cutoff.testing.mockprovider import MockProvider
    from cutoff.testing.netguard import local_only
    from tests.test_control_support import free_port

    with local_only(), MockProvider() as m:
        monkeypatch.setenv("CANARY", m.issue("github"))
        monkeypatch.setenv("CUTOFF_GITHUB_BASE_URL", f"http://127.0.0.1:{free_port()}")
        code = main(["probe", "--env", "CANARY", "--live", "--timeout", "1"])
    cap = capsys.readouterr()
    assert code == 1, cap
    assert "No response (network error" in cap.out
    assert "1 provider(s) did not answer" in cap.err
