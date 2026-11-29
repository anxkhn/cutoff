"""`cutoff revoke --execute` as revoke-and-prove, `--env-file` input, and the signed `revoke`
evidence entry. Canary tokens and the local mock provider only."""

from __future__ import annotations

import io
import json

import pytest

from cutoff import evidence
from cutoff.cli import main
from cutoff.control import killer
from cutoff.models import ProbeStatus, Secret
from cutoff.providers.base import ProviderContext
from cutoff.providers.cli import env_file_secrets
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only

KILL_RESOURCE_KEYS = {
    "provider",
    "kind",
    "fingerprint",
    "preview",
    "closed",
    "time_to_close_ms",
    "manual_required",
    "canary",
    "state",
}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    h = tmp_path / "cutoff-home"
    monkeypatch.setenv("CUTOFF_HOME", str(h))
    with local_only():
        yield h


def _mock(monkeypatch, **kw):
    m = MockProvider(**kw)
    m.start()
    for k, v in m.env().items():
        monkeypatch.setenv(k, v)
    return m


@pytest.fixture
def mock(monkeypatch):
    m = _mock(monkeypatch)
    yield m
    m.stop()


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def ledger(home):
    return evidence.Ledger(home / "evidence.jsonl").entries()


def receipt_rows(out):
    lines = out.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("PROVIDER "))
    rows = []
    for line in lines[start + 1 :]:
        if not line.strip() or line.startswith(("Time to close:", "Elapsed:")):
            break
        rows.append(line.split())
    return lines[start], rows


def write_env(tmp_path, lines):
    p = tmp_path / "leaked.env"
    p.write_text("\n".join(lines) + "\n")
    return p


# --env-file parsing -----------------------------------------------------------------------


def test_env_file_classifies_values_and_skips_the_rest(mock):
    gh, sl = mock.issue("github"), mock.issue("slack")
    akid, secret, _ = mock.issue_aws()
    text = "\n".join(
        [
            "# exported after the rotate-your-keys email",
            f"export GITHUB_TOKEN={gh}",
            f'SLACK_BOT_TOKEN="{sl}"',
            "DEBUG=true",
            "PORT=3000",
            f"AWS_SECRET_ACCESS_KEY='{secret}'",
            f"AWS_ACCESS_KEY_ID={akid}  # ci user",
        ]
    )
    found, skipped = env_file_secrets(text)
    assert skipped == ["DEBUG", "PORT"]
    assert [(k, line, s.kind) for k, line, s in found] == [
        ("GITHUB_TOKEN", 2, "github_pat_classic"),
        ("SLACK_BOT_TOKEN", 3, "slack_bot"),
        ("AWS_ACCESS_KEY_ID", 7, "aws_access_key_id"),
    ]
    aws = found[2][2]
    assert aws.fingerprint == Secret.from_raw(akid, "aws_access_key_id", "aws").fingerprint
    assert aws.value is not None and aws.value.reveal() == f"{akid}:{secret}"


def test_env_file_lone_aws_secret_is_still_a_credential(mock):
    _, secret, _ = mock.issue_aws()
    found, _ = env_file_secrets(f"AWS_SECRET_ACCESS_KEY={secret}\n")
    assert [s.kind for _, _, s in found] == ["aws_secret_access_key"]


def test_revoke_env_file_dry_run_sends_and_writes_nothing(mock, tmp_path, home, capsys):
    gh = mock.issue("github")
    path = write_env(tmp_path, [f"GH_TOKEN={gh}", "NODE_ENV=production"])
    code, out, err = run(capsys, "revoke", "--env-file", str(path))
    assert code == 0
    assert "Dry run: nothing was sent or written" in out
    assert f"{path}:1 GH_TOKEN" in out
    assert "skipped 1 value(s)" in err and "NODE_ENV" in err
    assert mock.requests == [] and mock.is_live(gh)
    assert not (home / "evidence.jsonl").exists()
    assert gh not in out + err


def test_env_file_from_stdin(mock, monkeypatch, capsys):
    sl = mock.issue("slack")
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(f"SLACK={sl}\n".encode())))
    code, out, err = run(capsys, "revoke", "--env-file", "-", "--execute", "--yes", "--json")
    assert code == 0, err
    receipt = json.loads(out)
    assert receipt["resources"][0]["closed"] is True
    assert receipt["credentials"][0]["places"] == [{"agent": "env-file", "path": "<stdin>:1 SLACK"}]
    assert not mock.is_live(sl) and sl not in out + err


def test_probe_env_file_live(mock, tmp_path, capsys):
    gh = mock.issue("github")
    mock.revoke(gh)
    path = write_env(tmp_path, [f"A={mock.issue('slack')}", f"B={gh}"])
    code, out, _ = run(capsys, "probe", "--env-file", str(path), "--live")
    assert code == 0
    assert "ACCEPTED    slack" in out and "REJECTED    github" in out


@pytest.mark.parametrize(
    "argv",
    [
        ["revoke", "--env-file", "/nonexistent/leaked.env"],
        ["revoke", "--env-file", "x.env", "--home", "/tmp"],
        ["probe", "--env-file", "x.env", "--from-scan", "scan.json"],
        ["revoke", "--env-file", "-", "--env-file", "-"],
    ],
)
def test_env_file_usage_errors(argv, capsys):
    try:
        code = main(argv)
    except SystemExit as e:
        code = e.code
    assert code == 2


def test_env_file_size_limit(tmp_path, capsys):
    big = tmp_path / "big.env"
    big.write_bytes(b"A=" + b"x" * (1 << 20) + b"\n")
    code, _, err = run(capsys, "revoke", "--env-file", str(big))
    assert code == 2 and "larger than" in err


def test_env_file_key_that_is_a_secret_is_not_printed(mock, tmp_path, capsys):
    gh = mock.issue("github")
    path = tmp_path / "odd.env"
    path.write_text(f"{gh}=1\n")
    code, out, err = run(capsys, "revoke", "--env-file", str(path))
    assert code == 0 and gh not in out + err and "<redacted>" in err


# revoke and prove ----------------------------------------------------------------------------


def test_execute_revokes_probes_and_signs_a_receipt(mock, tmp_path, home, capsys):
    gh, sl = mock.issue("github"), mock.issue("slack")
    path = write_env(tmp_path, [f"GITHUB_TOKEN={gh}", f"SLACK_BOT_TOKEN={sl}"])
    code, out, err = run(capsys, "revoke", "--env-file", str(path), "--execute", "--yes")
    assert code == 0, out + err
    assert not mock.is_live(gh) and not mock.is_live(sl)
    header, rows = receipt_rows(out)
    for col in ("FINGERPRINT", "KIND", "REVOKED", "CLOSED", "TIME TO CLOSE", "MANUAL STEPS"):
        assert col in header
    assert [(r[0], r[3], r[4], r[6]) for r in rows] == [
        ("github", "yes", "yes", "ms"),
        ("slack", "yes", "yes", "ms"),
    ]
    assert "Revoke complete. 2 of 2 credentials confirmed closed." in out
    assert "Evidence: seq 1" in out
    assert gh not in out + err and sl not in out + err

    (entry,) = ledger(home)
    assert entry["type"] == "revoke"
    p = entry["payload"]
    assert p["receipt_id"].startswith("rev_")
    assert [set(r) for r in p["resources"]] == [KILL_RESOURCE_KEYS] * 2
    assert all(r["closed"] and r["canary"] for r in p["resources"])
    assert all(isinstance(r["time_to_close_ms"], int) for r in p["resources"])
    assert [v["status"] for v in p["verification"]] == ["revoked", "revoked"]
    raw_ledger = (home / "evidence.jsonl").read_text()
    assert gh not in raw_ledger and sl not in raw_ledger
    assert evidence.verify(home / "evidence.jsonl").ok


def test_execute_json_returns_the_receipt(mock, monkeypatch, home, capsys):
    monkeypatch.setenv("CANARY", mock.issue("github"))
    code, out, _ = run(capsys, "revoke", "--env", "CANARY", "--execute", "--yes", "--json")
    assert code == 0
    receipt = json.loads(out)
    (entry,) = ledger(home)
    assert receipt["evidence"] == {"seq": entry["seq"], "hash": entry["hash"]}
    assert {k: v for k, v in receipt.items() if k != "evidence"} == entry["payload"]
    assert set(receipt["resources"][0]) == KILL_RESOURCE_KEYS


def test_probes_with_backoff_until_slow_revocation_closes(monkeypatch, capsys, home):
    m = _mock(monkeypatch, propagation={"slack": 0.6})
    try:
        monkeypatch.setenv("SLACK_BOT_TOKEN", m.issue("slack"))
        code, out, _ = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes")
        probes = [r for r in m.requests if r["path"].endswith("auth.test")]
    finally:
        m.stop()
    assert code == 0, out
    res = ledger(home)[0]["payload"]["resources"][0]
    assert res["closed"] is True and res["time_to_close_ms"] >= 600
    assert 3 <= len(probes) <= 20


def test_unproven_when_still_accepted_at_the_deadline(monkeypatch, capsys, home):
    m = _mock(monkeypatch, propagation={"slack": 30})
    try:
        raw = m.issue("slack")
        monkeypatch.setenv("SLACK_BOT_TOKEN", raw)
        code, out, _ = run(
            capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes", "--deadline", "0.5"
        )
    finally:
        m.stop()
    assert code == 3
    assert "NO, live" in out and "not confirmed rejected within 0.5 s" in out
    assert "; 1 unverified." in out
    res = ledger(home)[0]["payload"]["resources"][0]
    assert (res["closed"], res["time_to_close_ms"], res["manual_required"]) == (False, None, False)


def test_manual_steps_exit_3_and_are_listed(mock, monkeypatch, home, capsys):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", mock.issue("telegram"))
    code, out, _ = run(capsys, "revoke", "--env", "TELEGRAM_BOT_TOKEN", "--execute", "--yes")
    assert code == 3
    _, (row,) = receipt_rows(out)
    assert row[3] == "manual" and row[-1] == "1"
    assert "https://t.me/BotFather" in out and "; 1 manual." in out
    res = ledger(home)[0]["payload"]["resources"][0]
    assert res["manual_required"] is True and res["closed"] is False


def test_failed_revocation_exits_1(mock, monkeypatch, home, capsys):
    raw = mock.issue("slack")
    monkeypatch.setenv("SLACK_BOT_TOKEN", raw)
    mock.inject("POST", "/slack/auth.revoke", 400)
    code, out, _ = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes")
    assert code == 1
    assert "FAILED" in out and "Revoke failed  slack" in out and "; 1 failed." in out
    assert mock.is_live(raw)
    assert ledger(home)[0]["type"] == "revoke"


def test_transient_failures_are_retried_by_the_kill_path(mock, monkeypatch, home, capsys):
    raw = mock.issue("slack")
    monkeypatch.setenv("SLACK_BOT_TOKEN", raw)
    mock.inject("POST", "/slack/auth.revoke", 503, times=2)
    code, out, _ = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes")
    assert code == 0, out
    assert not mock.is_live(raw)


def test_ledger_write_failure_exits_3(mock, monkeypatch, home, capsys):
    home.mkdir(parents=True)
    (home / "evidence.jsonl").mkdir()
    monkeypatch.setenv("CANARY", mock.issue("github"))
    code, out, _ = run(capsys, "revoke", "--env", "CANARY", "--execute", "--yes")
    assert code == 3 and "Evidence not written" in out


def test_no_credentials_execute_writes_nothing(tmp_path, home, capsys):
    path = write_env(tmp_path, ["DEBUG=1"])
    code, out, _ = run(capsys, "revoke", "--env-file", str(path), "--execute", "--yes")
    assert code == 0 and "No credentials matched these filters" in out
    assert not (home / "evidence.jsonl").exists()


def test_killer_revoke_and_prove_shares_the_kill_path(mock):
    gh = mock.issue("github")
    secrets = [
        Secret.from_raw(gh, "github_pat_classic", "github"),
        Secret.from_raw(mock.issue("github"), "github_pat_classic", "github"),
    ]
    ctx = ProviderContext(base_urls=mock.base_urls, timeout=2)
    out = killer.revoke_and_prove(secrets, ctx=ctx, probe_timeout=2)
    assert [r["closed"] for r in out["resources"]] == [True, True]
    assert [v["status"] for v in out["verification"]] == [ProbeStatus.REVOKED.value] * 2
    batch = [r for r in mock.requests if r["path"].endswith("credentials/revoke")]
    assert len(batch) == 1  # GitHub's batch endpoint, as in a kill
    assert gh not in json.dumps(out)


# evidence show / verify ----------------------------------------------------------------------


def test_evidence_show_and_verify_cover_revoke_entries(mock, monkeypatch, home, capsys):
    monkeypatch.setenv("GH", mock.issue("github"))
    monkeypatch.setenv("TG", mock.issue("telegram"))
    run(capsys, "revoke", "--env", "GH", "--env", "TG", "--execute", "--yes")
    code, out, _ = run(capsys, "evidence", "show")
    assert code == 0
    lines = out.splitlines()
    assert " revoke " in lines[0] and "closed=1/2" in lines[0] and "manual=1" in lines[0]
    assert lines[1].split()[:2] == ["closed", "github"] and " in " in lines[1]
    assert lines[2].split()[:2] == ["manual", "telegram"]
    code, out, _ = run(capsys, "evidence", "verify")
    assert code == 0 and out.startswith("Verified 1 entry.")

    path = home / "evidence.jsonl"
    entry = json.loads(path.read_text())
    entry["payload"]["resources"][1]["closed"] = True
    path.write_text(json.dumps(entry) + "\n")
    code, out, _ = run(capsys, "evidence", "verify")
    assert code == 1 and "hash mismatch" in out
