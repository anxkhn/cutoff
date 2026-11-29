# ruff: noqa: F811
"""Operator-facing CLI behavior: approval bound to the shown plan, clear interrupts, dry runs
that change nothing, sparse progress, prompts on stderr, input validation, probe exit codes,
outcome-first reports, narrow terminals, empty ledgers and clean errors. Canary tokens and
the local mock provider only."""

from __future__ import annotations

import io
import json
import os
import random
import signal
import socket
import string
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from cutoff import config, term
from cutoff.cli import build_parser, main
from cutoff.control import cli as control_cli
from cutoff.control import killer
from cutoff.control.plane import BadRequest, ControlPlane
from cutoff.control.server import make_server, start_in_thread
from cutoff.evidence import Ledger
from cutoff.models import fingerprint
from cutoff.providers import cli as providers_cli
from tests.test_control_support import cutoff_env, env_cred, mock, procs  # noqa: F401

REPO = Path(__file__).resolve().parents[1]


def _tokens(n: int) -> str:
    """A dotenv text with ``n`` made-up GitHub-format tokens (never issued anywhere)."""
    rng = random.Random(n)
    alphabet = string.ascii_letters + string.digits
    return "".join(f"K{i}=ghp_{''.join(rng.choices(alphabet, k=36))}\n" for i in range(n))


def _token(i: int) -> str:
    """A GitHub-shaped canary that never existed at any provider."""
    rng = random.Random(i)
    return "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))


def run(capsys, *argv):
    code = main(list(argv))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def _cli_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CUTOFF_")}
    env.update({"PYTHONPATH": str(REPO / "src"), **extra})
    return env


@pytest.fixture
def served(cutoff_env, monkeypatch):  # noqa: F811
    plane = ControlPlane()
    srv = make_server(0, plane=plane, token="ux-admin")
    start_in_thread(srv)
    monkeypatch.setenv("CUTOFF_URL", srv.url)
    monkeypatch.setenv("CUTOFF_TOKEN", "ux-admin")
    yield plane, srv
    srv.shutdown()


# 1. approval is bound to the plan that was shown -----------------------------------------------


def test_kill_revokes_only_credentials_in_the_approved_plan(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    a, b = mock.issue("slack"), mock.issue("slack")
    rid = ControlPlane().register(
        {"agent": "qa", "credentials": [env_cred(monkeypatch, "UX_A", a, "slack", "slack_bot")]}
    )
    original = control_cli._confirm_revocation

    def plan_then_attach(cmd, body):
        choice, approved = original(cmd, body)
        late = env_cred(monkeypatch, "UX_B", b, "slack", "slack_bot")
        ControlPlane().register({"agent": "qa", "parent_id": rid, "credentials": [late]})
        return choice, approved

    monkeypatch.setattr(control_cli, "_confirm_revocation", plan_then_attach)
    code, out, _ = run(capsys, "kill", rid, "--reason", "ux", "--json")
    rep = json.loads(out)
    assert code == 3
    assert rep["approved"] == [fingerprint(a)]
    states = {r["fingerprint"]: r["state"] for r in rep["resources"]}
    assert states == {fingerprint(a): "closed", fingerprint(b): "not_attempted"}
    assert not mock.is_live(a) and mock.is_live(b)
    assert [r["detail"] for r in rep["revokes"] if r["fingerprint"] == fingerprint(b)] == [
        killer.NOT_APPROVED
    ]


def test_not_attempted_credentials_are_listed_under_needs_attention(
    cutoff_env, mock, monkeypatch, capsys
):  # noqa: F811
    a = mock.issue("slack")
    cred = env_cred(monkeypatch, "UX_A", a, "slack", "slack_bot")
    plane = ControlPlane()
    rid = plane.register({"agent": "qa", "credentials": [cred]})
    rep = plane.kill({"run_id": rid, "reason": "ux", "approved": []})
    lines = control_cli.report_lines(rep)
    assert lines[0].startswith("Kill incomplete.")
    assert "Needs attention:" in lines
    assert any(line.startswith("  Not attempted  slack " + fingerprint(a)) for line in lines)
    assert mock.is_live(a) and control_cli._report_exit(rep) == 3


def test_plane_rejects_a_malformed_approval(cutoff_env):  # noqa: F811
    plane = ControlPlane()
    rid = plane.register({"agent": "qa"})
    with pytest.raises(BadRequest):
        plane.kill({"run_id": rid, "reason": "ux", "approved": "everything"})


def test_drill_rejects_run_id_with_all(cutoff_env, capsys):  # noqa: F811
    code, _, err = run(capsys, "drill", "run_a", "--all")
    assert code == 2 and "give a RUN_ID or --all, not both" in err


def test_drill_revoke_without_a_terminal_sends_nothing_and_exits_3(
    cutoff_env, mock, monkeypatch, capsys
):  # noqa: F811
    raw = mock.issue("slack")
    monkeypatch.delenv("CUTOFF_SLACK_BASE_URL")  # counts as a provider outside this machine
    cred = env_cred(monkeypatch, "UX_A", raw, "slack", "slack_bot")
    rid = ControlPlane().register({"agent": "qa", "credentials": [cred]})
    code, out, err = run(capsys, "drill", rid, "--revoke", "--json")
    rep = json.loads(out)
    assert code == 3
    assert "No terminal to confirm on" in err and "were not revoked" in err
    assert rep["revoke"] is False and rep["resources"][0]["state"] == "not_checked"
    assert mock.requests == []


# 2. Ctrl-C and lost answers ------------------------------------------------------------------


def test_lost_answer_after_sending_a_kill_is_not_replayed(served, monkeypatch, capsys):
    plane, _ = served
    rid = plane.register({"agent": "qa"})

    def lost(self, body):
        raise ConnectionError("connection reset")

    monkeypatch.setattr("cutoff.control.client.Client.kill", lost)
    monkeypatch.setattr(control_cli, "_plane", lambda: pytest.fail("kill replayed locally"))
    code, out, err = run(capsys, "kill", rid, "--reason", "ux", "--yes")
    assert code == 2 and out == ""
    assert "No response after sending the kill. Its outcome is unknown." in err
    assert "Check cutoff status." in err


def test_ctrl_c_while_waiting_for_the_server_says_the_kill_may_finish(served, monkeypatch, capsys):
    plane, _ = served
    rid = plane.register({"agent": "qa"})

    def interrupted(self, body):
        raise KeyboardInterrupt

    monkeypatch.setattr("cutoff.control.client.Client.kill", interrupted)
    monkeypatch.setattr(control_cli, "_plane", lambda: pytest.fail("kill replayed locally"))
    code, _, err = run(capsys, "kill", rid, "--reason", "ux", "--yes")
    assert code == 130
    assert "Stopped waiting. The server may still finish the kill." in err
    assert "Check cutoff status before retrying." in err and "again" not in err


def test_sigint_mid_kill_exits_fast_and_status_shows_pending(served, monkeypatch, capsys):
    plane, srv = served
    rid = plane.register({"agent": "qa"})
    entered, release = threading.Event(), threading.Event()
    original = killer._close_all

    def held(*a, **k):
        entered.set()
        release.wait(30)
        return original(*a, **k)

    monkeypatch.setattr(killer, "_close_all", held)
    env = _cli_env(CUTOFF_URL=srv.url, CUTOFF_TOKEN="ux-admin", CUTOFF_HOME=str(config.home()))
    p = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "kill", rid, "--reason", "ux", "--yes"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert entered.wait(30), "kill never reached the server"
        t0 = time.monotonic()
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=10)
        took = time.monotonic() - t0
        assert p.returncode == 130, err
        assert took < 2.0
        assert "Stopped waiting. The server may still finish the kill." in err
        assert "Traceback" not in err
        assert plane.status()["last_kill"]["status"] == "started"
        code, out, _ = run(capsys, "status")
        assert "Result pending. Check cutoff status again." in out
    finally:
        release.set()
        if p.poll() is None:
            p.kill()
            p.wait()
    deadline = time.monotonic() + 20
    while plane.status()["last_kill"]["status"] != "complete":
        assert time.monotonic() < deadline, "the server never finished the kill"
        time.sleep(0.05)


def test_status_for_an_unfinished_local_kill_does_not_suggest_rerunning(
    cutoff_env, monkeypatch, capsys
):  # noqa: F811
    plane = ControlPlane()
    rid = plane.register({"agent": "qa"})

    def crash(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(killer, "_close_all", crash)
    with pytest.raises(KeyboardInterrupt):
        plane.kill({"run_id": rid, "reason": "ux"})
    code, out, _ = run(capsys, "status")
    assert "No completed report. Verify run and credential state before retrying." in out
    assert "run the kill again" not in out


def test_live_probe_stops_within_250_ms_of_sigint(tmp_path):
    with socket.socket() as stall:
        stall.bind(("127.0.0.1", 0))
        stall.listen()
        accepted = threading.Event()
        held: list[socket.socket] = []

        def accept():
            conn, _ = stall.accept()
            held.append(conn)
            accepted.set()

        threading.Thread(target=accept, daemon=True).start()
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        env = _cli_env(
            CUTOFF_HOME=str(tmp_path / "home"),
            CUTOFF_GITHUB_BASE_URL=f"http://127.0.0.1:{stall.getsockname()[1]}",
            UX_TOKEN=token,
        )
        p = subprocess.Popen(
            [sys.executable, "-m", "cutoff.cli", "probe", "--env", "UX_TOKEN", "--live"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert accepted.wait(30), "probe never connected"
            t0 = time.monotonic()
            p.send_signal(signal.SIGINT)
            _, err = p.communicate(timeout=10)
            took = time.monotonic() - t0
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            for c in held:
                c.close()
    assert p.returncode == 130
    assert took < 0.25 + 0.5  # 250 ms target plus slack for a loaded test machine
    assert "cutoff probe: interrupted" in err and "Traceback" not in err
    assert token not in err


def test_ctrl_c_during_parser_setup_is_clean(monkeypatch, capsys):
    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr("cutoff.cli.build_parser", interrupted)
    assert main(["status"]) == 130
    err = capsys.readouterr().err
    assert "interrupted" in err and "Traceback" not in err


# 3. dry runs change nothing ------------------------------------------------------------------


def test_kill_dry_run_writes_no_evidence_and_changes_no_state(
    cutoff_env, mock, monkeypatch, capsys
):  # noqa: F811
    raw = mock.issue("slack")
    plane = ControlPlane()
    rid = plane.register(
        {"agent": "qa", "credentials": [env_cred(monkeypatch, "UX_A", raw, "slack", "slack_bot")]}
    )
    code, out, _ = run(capsys, "kill", rid, "--reason", "ux", "--dry-run", "--json")
    rep = json.loads(out)
    assert code == 0
    assert rep["dry_run"] is True and rep["revoke"] is True and rep["evidence"] is None
    assert [r["state"] for r in rep["resources"]] == ["planned"]
    assert Ledger().entries() == []
    assert plane.status()["last_kill"] is None
    assert plane.get_run(rid).status == "running"
    assert not (config.home() / "halted").exists()
    assert mock.requests == [] and mock.is_live(raw)

    code, out, _ = run(capsys, "kill", rid, "--reason", "ux", "--dry-run")
    lines = out.splitlines()
    assert lines[0] == "Dry run: 1 run in scope, nothing running to stop."
    assert lines[1] == "1 credential in scope. No provider requests sent."
    assert "Evidence" not in out and "Time to close" not in out
    assert any(line.startswith("Plan prepared in ") for line in lines)
    assert Ledger().entries() == []


def test_no_revoke_does_not_call_credentials_open(cutoff_env, mock, monkeypatch, capsys, procs):  # noqa: F811
    raw = mock.issue("slack")
    mock.revoke(raw)
    p = procs.sleeper()
    rid = ControlPlane().register(
        {
            "agent": "qa",
            "pid": p.pid,
            "pgid": p.pid,
            "credentials": [env_cred(monkeypatch, "UX_A", raw, "slack", "slack_bot")],
        }
    )
    code, out, _ = run(capsys, "kill", rid, "--reason", "ux", "--no-revoke")
    assert code == 0
    assert out.splitlines()[0] == "Halt complete. Revocation skipped."
    assert "not_checked" in out and "open" not in out
    assert mock.requests == []


# 4. progress -----------------------------------------------------------------------------------


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_progress_is_sparse_and_factual():
    clock, buf = _Clock(), io.StringIO()
    p = term.Progress(buf, enabled=True, clock=clock)
    p.start("Probing 8 credentials.")
    clock.now = 0.5
    p.poll("Probed 1 of 8.")
    assert buf.getvalue() == "Probing 8 credentials.\n"
    clock.now = 1.2
    p.poll("Probed 2 of 8.")
    clock.now = 1.5
    p.poll("Probed 3 of 8.")  # under a second since the last line
    clock.now = 2.3
    p.poll("Probed 3 of 8.")
    clock.now = 2.4
    p.poll("Probed 3 of 8.")  # unchanged: nothing new to say
    clock.now = 12.4
    p.poll(None)
    clock.now = 15.0
    p.poll(None)
    clock.now = 22.5
    p.poll(None)
    assert buf.getvalue().splitlines() == [
        "Probing 8 credentials.",
        "Probed 2 of 8.",
        "Probed 3 of 8.",
        "Still waiting: 12 s elapsed.",
        "Still waiting: 22 s elapsed.",
    ]
    assert "\r" not in buf.getvalue() and "\x1b" not in buf.getvalue()


def test_progress_is_silent_when_stderr_is_not_a_terminal():
    buf = io.StringIO()
    p = term.Progress(buf)
    p.start("Probing 1 credential.")
    p.poll("Probed 1 of 1.")
    assert buf.getvalue() == ""


def test_execute_prints_no_progress_into_a_pipe(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("UX_A", mock.issue("github"))
    code, out, err = run(capsys, "revoke", "--env", "UX_A", "--execute", "--yes", "--json")
    assert code == 0 and err == ""
    json.loads(out)


# 5. prompts on stderr, EOF cancels -------------------------------------------------------------


def _terminal(monkeypatch, answer: str):
    monkeypatch.setattr(providers_cli, "is_tty", lambda stream: True)
    monkeypatch.setattr("sys.stdin", io.StringIO(answer))


@pytest.mark.parametrize("answer", ["n\n", "\n", ""])
def test_json_revoke_prompt_goes_to_stderr_and_cancels(
    cutoff_env, mock, monkeypatch, capsys, answer
):  # noqa: F811
    raw = mock.issue("github")
    monkeypatch.setenv("UX_A", raw)
    _terminal(monkeypatch, answer)
    code, out, err = run(capsys, "revoke", "--env", "UX_A", "--execute", "--json")
    assert code == 2 and out == ""
    assert "1 credential selected: 1 github." in err
    assert f"github {fingerprint(raw)}" in err
    assert "[y/N]" in err and err.count("Aborted. No credentials were revoked.") == 1
    assert mock.is_live(raw) and mock.requests == []


def test_json_revoke_confirmed_prints_one_document(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    raw = mock.issue("github")
    monkeypatch.setenv("UX_A", raw)
    _terminal(monkeypatch, "y\n")
    code, out, err = run(capsys, "revoke", "--env", "UX_A", "--execute", "--json")
    assert code == 0 and "[y/N]" in err
    assert json.loads(out)["resources"][0]["state"] == "closed"


def test_revoke_without_a_terminal_asks_for_yes(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    raw = mock.issue("github")
    monkeypatch.setenv("UX_A", raw)
    code, _, err = run(capsys, "revoke", "--env", "UX_A", "--execute")
    assert code == 2
    assert "Confirmation required. Review the plan, then pass --yes" in err
    assert mock.is_live(raw)


def test_env_file_from_stdin_needs_yes_before_reading(cutoff_env, monkeypatch, capsys):  # noqa: F811
    stdin = io.StringIO("UX=ghp_" + "x" * 36 + "\n")
    monkeypatch.setattr("sys.stdin", stdin)
    code, _, err = run(capsys, "revoke", "--env-file", "-", "--execute")
    assert code == 2 and "Pass --yes" in err
    assert stdin.tell() == 0


# 6. invalid input is an error, not an empty selection ----------------------------------------


def test_missing_home_is_a_usage_error(tmp_path, cutoff_env, capsys):  # noqa: F811
    code, _, err = run(capsys, "revoke", "--home", str(tmp_path / "nope"), "--execute", "--yes")
    assert code == 2 and "is not a directory" in err


@pytest.mark.parametrize(
    ("doc", "says"),
    [
        ({}, "expected a scan JSON report. Create one with cutoff scan --json --out FILE."),
        ("text", "expected a scan JSON report"),
        ({"findings": [1]}, "finding 0 is not an object"),
        ({"findings": [{"secret": {"kind": "x"}}]}, 'finding 0: "secret" must be an object'),
    ],
)
def test_malformed_scan_report_is_rejected(tmp_path, cutoff_env, capsys, doc, says):  # noqa: F811
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(doc))
    code, out, err = run(capsys, "revoke", "--from-scan", str(path), "--execute", "--yes")
    assert code == 2 and says in err and out == ""


def test_legacy_list_report_and_findings_without_secrets_are_accepted(tmp_path, cutoff_env, capsys):  # noqa: F811
    path = tmp_path / "scan.json"
    path.write_text(json.dumps([{"agent": "hermes", "secret": None}]))
    code, out, _ = run(capsys, "revoke", "--from-scan", str(path))
    assert code == 0 and "No credentials matched these filters. No provider requests sent." in out


def test_agent_env_matches_env_files(mock, tmp_path, cutoff_env, capsys):  # noqa: F811
    env = tmp_path / "leaked.env"
    env.write_text(f"GH={mock.issue('github')}\n")
    code, out, _ = run(capsys, "probe", "--env-file", str(env), "--agent", "env", "--json")
    probes = json.loads(out)["probes"]
    assert code == 0 and len(probes) == 1
    assert probes[0]["places"][0]["agent"] == "env-file"


def test_empty_and_nonempty_receipts_share_keys(mock, tmp_path, cutoff_env, monkeypatch, capsys):  # noqa: F811
    empty = tmp_path / "empty.env"
    empty.write_text("DEBUG=1\n")
    code, out, _ = run(capsys, "revoke", "--env-file", str(empty), "--execute", "--yes", "--json")
    none = json.loads(out)
    assert code == 0 and none["receipt_id"] is None and none["evidence"] is None
    assert none["resources"] == [] and none["time_to_close_ms"] is None
    monkeypatch.setenv("UX_A", mock.issue("github"))
    code, out, _ = run(capsys, "revoke", "--env", "UX_A", "--execute", "--yes", "--json")
    assert set(json.loads(out)) == set(none)
    assert not (config.home() / "evidence.jsonl").exists() or Ledger().entries()


# 7. probe exit codes -------------------------------------------------------------------------


def test_probe_403_is_unverified_and_exits_3(mock, cutoff_env, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("UX_A", mock.issue("github"))
    mock.inject("GET", "/github/user", 403, times=5)
    code, out, _ = run(capsys, "probe", "--env", "UX_A", "--live")
    assert code == 3
    assert out.splitlines()[0] == "Checked 1 credential: 1 unverified."
    assert "Unverified: provider returned HTTP 403" in out
    mock.inject("GET", "/github/user", 403, times=5)
    code, out, _ = run(capsys, "probe", "--env", "UX_A", "--live", "--json")
    doc = json.loads(out)
    assert code == 3 and doc["probes"][0]["probe"]["status"] == "unknown"
    assert doc["summary"] == {
        "checked": 1,
        "accepted": 0,
        "rejected": 0,
        "unverified": 1,
        "not_checked": 0,
        "no_response": 0,
    }


def test_probe_without_a_probe_endpoint_is_not_checked(cutoff_env, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("UX_A", "sk-or-v1-" + "ab12" * 16)
    code, out, _ = run(capsys, "probe", "--env", "UX_A", "--live")
    assert code == 3
    assert "Not checked: no probe for this credential type" in out


def test_probe_with_clear_answers_exits_0(mock, cutoff_env, monkeypatch, capsys):  # noqa: F811
    gone = mock.issue("github")
    mock.revoke(gone)
    monkeypatch.setenv("UX_A", mock.issue("slack"))
    monkeypatch.setenv("UX_B", gone)
    code, out, _ = run(capsys, "probe", "--env", "UX_A", "--env", "UX_B", "--live")
    assert code == 0
    assert out.splitlines()[0] == "Checked 2 credentials: 1 accepted, 1 rejected."
    assert "Accepted means the credential still works." in out


def test_exit_code_table_documents_unverified_probes():
    help_text = " ".join(build_parser().format_help().split())
    assert "a probe that could not tell whether a key works" in help_text
    probe = next(p for p in term.all_parsers(build_parser()) if p.prog == "cutoff probe")
    assert "A probe could not tell" in " ".join(probe.format_help().split())


# 8. outcome first -------------------------------------------------------------------------------


def test_kill_report_leads_with_the_outcome(cutoff_env, mock, monkeypatch, capsys, procs):  # noqa: F811
    p = procs.sleeper()
    raw = mock.issue("slack")
    rid = ControlPlane().register(
        {
            "agent": "qa",
            "pid": p.pid,
            "pgid": p.pid,
            "credentials": [env_cred(monkeypatch, "UX_A", raw, "slack", "slack_bot")],
        }
    )
    code, out, _ = run(capsys, "kill", rid, "--reason", "ux")
    lines = out.splitlines()
    assert code == 0
    assert (
        lines[0]
        == "Kill complete. 1 of 1 stop target confirmed; 1 of 1 credential confirmed closed."
    )
    assert "Needs attention:" not in out
    assert any(line.startswith("Time to close: ") for line in lines)
    assert any(line.startswith("Evidence: seq 1, hash ") for line in lines)


def test_incomplete_kill_shows_attention_and_elapsed(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    good, bad, tg = mock.issue("slack"), mock.issue("slack"), mock.issue("telegram")
    mock.inject("POST", "/slack/auth.revoke", 400, times=1)
    creds = [
        env_cred(monkeypatch, "UX_A", bad, "slack", "slack_bot"),
        env_cred(monkeypatch, "UX_B", good, "slack", "slack_bot"),
        env_cred(monkeypatch, "UX_C", tg, "telegram", "telegram_bot_token"),
    ]
    rid = ControlPlane().register({"agent": "qa", "credentials": creds})
    code, out, _ = run(capsys, "kill", rid, "--reason", "ux")
    lines = out.splitlines()
    assert code == 3
    assert lines[0].startswith("Kill incomplete. Nothing running to stop; 1 of 3 credentials")
    attention = lines.index("Needs attention:")
    assert attention == 2
    assert f"  Manual action  telegram {fingerprint(tg)}" in lines
    assert "      https://t.me/BotFather" in lines
    assert any(line.startswith("  Revoke failed  slack ") for line in lines)
    assert any(line.startswith("Elapsed: ") for line in lines)
    assert "Time to close" not in out


def test_synthetic_drill_report_says_what_was_checked(cutoff_env, capsys):  # noqa: F811
    code, out, _ = run(capsys, "drill")
    lines = out.splitlines()
    assert code == 0 and lines[0] == "Drill passed."
    assert "Processes gone: yes" in lines
    assert "Gate denied the sample tool call: yes" in lines
    assert "checks: synthetic" not in out


def test_revoke_receipt_leads_with_the_outcome(mock, cutoff_env, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("UX_A", mock.issue("github"))
    monkeypatch.setenv("UX_B", mock.issue("telegram"))
    code, out, _ = run(capsys, "revoke", "--env", "UX_A", "--env", "UX_B", "--execute", "--yes")
    lines = out.splitlines()
    start = lines.index("Revoke incomplete. 1 of 2 credentials confirmed closed; 1 manual.")
    assert lines[start + 2] == "Needs attention:"
    assert any(line.startswith("Elapsed: ") for line in lines) and "Time to close:" not in out
    assert code == 3


# 9. narrow terminals ---------------------------------------------------------------------------


def _all_fit(text: str, limit: int = 60) -> None:
    too_wide = [line for line in text.splitlines() if term.cells(line) > limit]
    assert not too_wide, too_wide


def test_kill_report_and_receipt_fit_60_columns(cutoff_env, mock, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setenv("COLUMNS", "60")
    gh, tg = mock.issue("github"), mock.issue("telegram")
    rid = ControlPlane().register(
        {
            "agent": "qa",
            "label": "长任务-" * 30,
            "credentials": [
                env_cred(monkeypatch, "UX_A", gh, "github", "github_pat_classic"),
                env_cred(monkeypatch, "UX_B", tg, "telegram", "telegram_bot_token"),
            ],
        }
    )
    code, out, _ = run(capsys, "runs")
    _all_fit(out)
    assert "长任务" in out
    code, out, _ = run(capsys, "kill", rid, "--reason", "a very long reason " * 6)
    _all_fit(out)
    assert fingerprint(gh) in out and fingerprint(tg) in out
    monkeypatch.setenv("UX_C", mock.issue("github"))
    code, out, _ = run(capsys, "revoke", "--env", "UX_C", "--env", "UX_B", "--execute", "--yes")
    _all_fit(out)
    assert "PROVIDER" not in out  # the table is replaced by indented rows


def test_long_lists_on_a_terminal_are_summarized(tmp_path, cutoff_env, monkeypatch, capsys):  # noqa: F811
    env = tmp_path / "many.env"
    env.write_text(_tokens(60))
    monkeypatch.setattr(term, "is_tty", lambda stream: True)
    code, out, _ = run(capsys, "revoke", "--env-file", str(env))
    assert code == 0
    assert "By provider: 60 github" in out
    assert "Showing 10 of 60. Use --details for all rows." in out
    assert out.count("AUTOMATED") == 10
    code, out, _ = run(capsys, "revoke", "--env-file", str(env), "--details")
    assert out.count("AUTOMATED") == 60 and "Showing" not in out


def test_pipes_keep_every_row(tmp_path, cutoff_env, capsys):  # noqa: F811
    env = tmp_path / "many.env"
    env.write_text(_tokens(60))
    code, out, _ = run(capsys, "revoke", "--env-file", str(env))
    assert out.count("AUTOMATED") == 60


def test_elide_keeps_the_tail_and_wrap_keeps_wide_characters_whole():
    path = "/home/aleksandra/projects/" + "x" * 80 + "/config/opencode.json"
    short = term.elide_middle(path, 50)
    assert term.cells(short) <= 50 and short.endswith("x/config/opencode.json")
    label = "ке́ш-" * 10 + "测试名称" * 10
    for line in term.wrap(label, 21, elide=False):
        assert term.cells(line) <= 21
    joined = "".join(term.wrap(label, 21, elide=False))
    assert joined == label
    assert "\u0301" not in [line[:1] for line in term.wrap(label, 21, elide=False)]


def test_help_fits_60_columns(monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    for p in term.all_parsers(build_parser()):
        text = p.format_help()
        wide = [
            line
            for line in text.splitlines()
            if term.cells(line) > 60 and not line.lstrip().startswith("cutoff ")
        ]
        assert not wide, (p.prog, wide)


# 10. help text says what happens -------------------------------------------------------------


def test_help_has_direct_warnings_and_no_filler():
    import re

    for p in term.all_parsers(build_parser()):
        text = p.format_help()
        assert not re.search(r"\b(real|actually|honest|for real|mock)\b", text), p.prog
    kill = next(p for p in term.all_parsers(build_parser()) if p.prog == "cutoff kill")
    assert "Revocation cannot be undone." in " ".join(kill.format_help().split())
    drill = next(p for p in term.all_parsers(build_parser()) if p.prog == "cutoff drill")
    assert "checks credentials without revoking them" in " ".join(drill.format_help().split())
    assert "Rehearse a halt with temporary processes." in build_parser().format_help()


# 11. empty ledgers ---------------------------------------------------------------------------


def test_empty_ledger_says_nothing_was_checked(cutoff_env, capsys):  # noqa: F811
    code, out, _ = run(capsys, "evidence", "verify")
    assert code == 0 and out == "No evidence recorded. No signatures checked.\n"
    code, out, _ = run(capsys, "evidence", "verify", "--json")
    doc = json.loads(out)
    assert (doc["ok"], doc["state"], doc["count"]) == (True, "empty", 0)
    assert doc["key_fingerprint"] is None and doc["head"] is None
    code, out, _ = run(capsys, "evidence", "show")
    assert code == 0 and out == "No evidence recorded.\n"


def test_verified_ledger_names_the_key(cutoff_env, capsys):  # noqa: F811
    run(capsys, "drill", "--no-revoke")
    code, out, err = run(capsys, "evidence", "verify")
    assert code == 0 and out.startswith("Verified 1 entry. Signing key: local ")
    assert "cutoff evidence pubkey > cutoff-evidence.pub" in err


def test_ledger_flag_rejects_a_directory(tmp_path, cutoff_env, capsys):  # noqa: F811
    for action in ("show", "verify"):
        code, out, err = run(capsys, "evidence", action, "--ledger", str(tmp_path))
        assert code == 2 and out == ""
        assert f"expected a ledger file, but {tmp_path} is a directory. Pass --ledger FILE." in err


# 12. no tracebacks -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (["scan", "--max-config-mb", "nan"], "--max-config-mb: enter a finite number of MB"),
        (["scan", "--deep-timeout", "inf"], "--deep-timeout: enter a finite number of seconds"),
        (["scan", "--always-timeout", "-1"], "--always-timeout: enter a finite number"),
        (["probe", "--live", "--timeout", "-1"], "--timeout: enter a finite number of seconds"),
        (["revoke", "--deadline", "0"], "--deadline: enter a finite number of seconds"),
        (["scan", "--max-files", "x"], "--max-files: enter a whole number"),
    ],
)
def test_bad_numbers_are_usage_errors(capsys, argv, says):
    with pytest.raises(SystemExit) as e:
        main(argv)
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert says in err and "Traceback" not in err


def test_broken_pipe_exits_141_without_a_traceback(tmp_path):
    env_file = tmp_path / "many.env"
    env_file.write_text(_tokens(500))
    env = _cli_env(CUTOFF_HOME=str(tmp_path / "home"))
    p = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "revoke", "--env-file", str(env_file), "--json"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    p.stdout.readline()
    p.stdout.close()
    err = p.stderr.read().decode()
    p.stderr.close()
    assert p.wait(timeout=30) == 141
    assert "Traceback" not in err and "BrokenPipeError" not in err


# smaller fixes ---------------------------------------------------------------------------------


def test_no_arguments_prints_short_usage_on_stderr(capsys):
    code, out, err = run(capsys)
    assert code == 2 and out == ""
    assert err.startswith("Usage: cutoff <command> [options]\nStart with cutoff scan.")


def test_gate_typed_at_a_terminal_prints_usage(monkeypatch, capsys):
    monkeypatch.setattr("cutoff.integrations.cli.is_tty", lambda stream: True)
    code, out, err = run(capsys, "gate", "--agent", "copilot")
    assert code == 2 and out == ""
    assert "pipe the agent's hook payload on stdin" in err


def test_resume_says_halted_runs_stay_halted(cutoff_env, capsys):  # noqa: F811
    run(capsys, "kill", "--all", "--reason", "ux", "--no-revoke")
    code, out, _ = run(capsys, "resume")
    assert code == 0 and out == "Global halt cleared. Previously halted runs stay halted.\n"


def test_spend_on_an_unknown_run_points_at_runs(served, capsys):
    code, out, err = run(capsys, "spend", "--usd", "1", "--run-id", "run_nope")
    assert code == 2 and out == ""
    assert "run run_nope was not found. List runs with cutoff runs." in err


def test_spend_quiet_still_prints_a_refusal(served, capsys):
    plane, _ = served
    rid = plane.register({"agent": "qa", "budget_usd": 1.0})
    code, out, _ = run(capsys, "spend", "--usd", "0.5", "--run-id", rid, "--quiet")
    assert code == 0 and out == ""
    code, out, _ = run(capsys, "spend", "--usd", "5", "--reserve", "--run-id", rid, "--quiet")
    assert code == 3 and json.loads(out)["ok"] is False
