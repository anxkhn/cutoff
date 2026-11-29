"""Install/first-run QA: docs claims checked against behavior, CLI error paths and exit codes.

Every test runs in a temp HOME and CUTOFF_HOME with the control plane URL pointed at a dead
port. Each test is a regression for an install or first-run finding.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from cutoff.integrations import emulate, hooks, payloads
from cutoff.models import Secret
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    e = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("CUTOFF_", "OPENCODE_", "GH_", "GITHUB_"))
    }
    e.update(
        HOME=str(home),
        CUTOFF_HOME=str(tmp_path / "cutoff"),
        CUTOFF_URL="http://127.0.0.1:9",
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_DATA_HOME=str(home / ".local/share"),
        HERMES_HOME=str(home / ".hermes"),
        COPILOT_HOME=str(home / ".copilot"),
    )
    for k in list(os.environ):
        if k.startswith("CUTOFF_"):
            monkeypatch.delenv(k)
    for k in ("HOME", "CUTOFF_HOME", "CUTOFF_URL"):
        monkeypatch.setenv(k, e[k])
    return e


def cli(env, *args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "cutoff.cli", *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        input=stdin,
    )


# --- things that hold up -------------------------------------------------------------------


def test_packaged_plugin_asset_matches_repo_copy():
    assert hooks.asset("cutoff.js") == (REPO / "integrations/opencode/cutoff.js").read_text()


def test_readme_known_limits_on_probe_and_revoke():
    """README "Known limits": which kinds have no probe and which need an admin key."""
    no_probe = {"github_refresh", "google_oauth_refresh", "anthropic_oauth"}
    needs_admin = {"openai_project_key", "anthropic_api_key", "google_api_key", "anthropic_oauth"}
    kinds = [
        ("github", "github_pat_classic"),
        ("github", "github_refresh"),
        ("google", "google_api_key"),
        ("google", "google_oauth_refresh"),
        ("anthropic", "anthropic_oauth"),
        ("anthropic", "anthropic_api_key"),
        ("openai", "openai_project_key"),
        ("slack", "slack_bot"),
    ]
    from cutoff.providers import resolve
    from cutoff.providers.base import ProviderContext

    with local_only(), MockProvider() as m:
        ctx = ProviderContext(base_urls=m.base_urls, timeout=3)
        for provider, kind in kinds:
            s = Secret.from_raw(m.issue(provider, kind), kind, provider)
            adapter = resolve(s)
            status = adapter.probe(s, ctx).status.value
            assert (status != "live") == (kind in no_probe), kind
            plan = adapter.plan(s, ProviderContext(dry_run=True, base_urls=m.base_urls))
            assert any(x.automated for x in plan) == (kind not in needs_admin), kind


def test_kill_without_target_and_unknown_run_are_usage_errors(env):
    assert cli(env, "kill", "--reason", "x").returncode == 2
    r = cli(env, "kill", "run_nope", "--reason", "x")
    assert r.returncode == 2 and "not found" in r.stderr


def test_hooks_install_refuses_real_home_without_yes(env):
    r = cli(env, "hooks", "install", "--agent", "opencode", "--home", env["HOME"])
    assert r.returncode == 2 and "--yes" in r.stderr


# --- findings ------------------------------------------------------------------------------


def test_evidence_verify_detects_wiped_ledger(env):
    assert cli(env, "drill").returncode == 0
    assert cli(env, "drill").returncode == 0
    ledger = Path(env["CUTOFF_HOME"]) / "evidence.jsonl"
    assert cli(env, "evidence", "verify").returncode == 0
    ledger.write_text("")
    assert cli(env, "evidence", "verify").returncode != 0


def test_evidence_verify_missing_ledger_is_an_error(env, tmp_path):
    r = cli(env, "evidence", "verify", "--ledger", str(tmp_path / "typo.jsonl"))
    assert r.returncode != 0


def test_halt_holds_when_gate_interpreter_is_missing(env, tmp_path):
    hooks_home = tmp_path / "hooks-home"
    gone = [str(tmp_path / "deleted-venv/bin/python"), "-m", "cutoff.cli"]
    hooks.apply(hooks.plan_install("claude-code", hooks_home, gone))
    assert cli(env, "kill", "--all", "--reason", "qa", "--no-revoke").returncode == 0
    verdict = emulate.invoke(
        "claude-code", hooks_home, payloads.sample_payload("claude-code", "ls"), env=env
    )
    assert verdict.decision != "allow"


def test_scan_out_is_0600_even_if_file_exists(env, tmp_path):
    out = tmp_path / "report.txt"
    out.write_text("")
    out.chmod(0o644)
    assert cli(env, "scan", "--out", str(out)).returncode == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_scan_of_other_home_ignores_process_env(env, tmp_path):
    with MockProvider() as m:
        token = m.issue("github", "github_pat_classic")
    e = {**env, "QA_INSTALL_GITHUB_TOKEN": token}
    other = tmp_path / "other-home"
    other.mkdir()
    r = cli(e, "scan", "--home", str(other), "--json")
    rep = json.loads(r.stdout)
    assert not [f for f in rep["findings"] if f["source_path"].startswith("env:")]


def test_run_attaches_credentials_from_hermes_home(env, tmp_path, monkeypatch):
    from cutoff.integrations import runner
    from cutoff.scan import scan

    with MockProvider() as m:
        token = m.issue("github", "github_pat_classic")
    hermes_home = tmp_path / "srv-hermes"
    hermes_home.mkdir()
    (hermes_home / ".env").write_text(f"GITHUB_TOKEN={token}\n")
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    found = [f for f in scan(agents=["hermes"]).findings if f.secret]
    assert found, "cutoff scan finds the token through HERMES_HOME"
    creds = runner.collect_credentials("hermes", None, None, False)
    assert {c.fingerprint for c in creds} >= {f.secret.fingerprint for f in found}


def test_scan_reports_skipped_session_files(env, monkeypatch, tmp_path):
    from cutoff.scan import scan
    from cutoff.scan.context import ScanContext

    real_files = ScanContext.files

    def small(self, root, pattern="**/*", limit=5000):
        return real_files(self, root, pattern, min(limit, 20))

    monkeypatch.setattr(ScanContext, "files", small)
    home = tmp_path / "busy-home"
    for i in range(30):
        d = home / ".copilot" / "session-state" / f"s{i:03d}"
        d.mkdir(parents=True)
        (d / "events.jsonl").write_text("{}\n")
    report = scan(home=str(home), agents=["copilot"])
    text = " ".join(f"{f.title} {f.detail or ''}" for f in report.findings).lower()
    assert "skipped" in text or "not scanned" in text or "limit" in text


def test_deep_scan_ignores_presigned_url_key_ids(env, tmp_path):
    from cutoff.scan import scan

    with MockProvider() as m:
        akid = m.issue("aws", "aws_access_key_id")
    home = tmp_path / "h"
    data = home / ".local/share/opencode"
    data.mkdir(parents=True)
    url = (
        "https://objects.example-cdn.com/release.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        f"&X-Amz-Credential={akid}%2F20261128%2Fus-east-1%2Fs3%2Faws4_request"
        "&X-Amz-Date=20261128T000000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host"
    )
    (data / "opencode.db").write_bytes(b"\x00" * 64 + url.encode() + b"\x00" * 64)
    report = scan(home=str(home), agents=["opencode"], deep=True, deep_timeout=5)
    assert not [f for f in report.findings if f.secret and f.secret.kind == "aws_access_key_id"]


@pytest.mark.parametrize(
    "args",
    [
        ("scan", "--out", "/nonexistent-dir/x.txt"),
        ("evidence", "verify", "--pubkey", "/nonexistent.pem"),
        ("run", "--agent", "opencode", "--from-scan", "/nonexistent.json", "--", "true"),
        ("serve", "--port", "70000"),
        ("hooks", "install", "--agent", "copilot", "--print", "--gate-cmd", "'unterminated"),
    ],
)
def test_bad_input_gives_message_not_traceback(env, args):
    r = cli(env, *args)
    assert "Traceback" not in r.stderr and r.returncode == 2


def test_hooks_install_with_invalid_settings_json(env, tmp_path):
    h = tmp_path / "h"
    (h / ".claude").mkdir(parents=True)
    (h / ".claude/settings.json").write_text('{"hooks": ')
    r = cli(env, "hooks", "install", "--agent", "claude-code", "--home", str(h))
    assert "Traceback" not in r.stderr and r.returncode != 0


def test_revoke_rejects_unknown_agent(env, tmp_path):
    scan_json = tmp_path / "scan.json"
    scan_json.write_text(json.dumps({"findings": []}))
    r = cli(env, "revoke", "--from-scan", str(scan_json), "--agent", "hermez")
    assert r.returncode == 2


def test_evidence_show_negative_last(env):
    cli(env, "drill")
    cli(env, "drill")
    r = cli(env, "evidence", "show", "--last", "-1")
    assert r.returncode == 2 or r.stdout.count(" drill ") == 2


@pytest.mark.parametrize("cmd", ["kill", "drill"])
def test_kill_and_drill_help_document_revocation_and_exit_codes(env, cmd):
    out = cli(env, cmd, "--help").stdout.lower()
    assert "exit codes" in out and "revoke" in out and "cannot be undone" in out


def test_evidence_help_matches_actions(env):
    out = cli(env, "--help").stdout
    assert "export" not in out
