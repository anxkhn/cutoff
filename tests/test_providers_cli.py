import json

import pytest

from cutoff.cli import main
from cutoff.models import Category, Finding, ScanReport, Secret, SecretRef, Severity, to_dict
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only

pytest.importorskip("cutoff.secrets")


@pytest.fixture(autouse=True)
def _offline(tmp_path, monkeypatch):
    monkeypatch.setenv("CUTOFF_HOME", str(tmp_path / "cutoff-home"))
    with local_only():
        yield


@pytest.fixture
def mock(monkeypatch):
    with MockProvider() as m:
        for k, v in m.env().items():
            monkeypatch.setenv(k, v)
        yield m


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def test_help_works(capsys):
    for cmd in ("probe", "revoke"):
        with pytest.raises(SystemExit) as e:
            main([cmd, "--help"])
        assert e.value.code == 0
        assert "--from-scan" in capsys.readouterr().out


def test_probe_is_offline_without_live(mock, monkeypatch, capsys):
    raw = mock.issue("github")
    monkeypatch.setenv("CANARY", raw)
    code, out = run(capsys, "probe", "--env", "CANARY")
    assert code == 0 and "NOT SENT" in out and "--live" in out
    assert mock.requests == []
    assert raw not in out

    code, out = run(capsys, "probe", "--env", "CANARY", "--live")
    assert code == 0 and "\nACCEPTED    github" in out and "github_pat_classic" in out
    assert raw not in out


def test_revoke_dry_run_then_confirm_then_execute(mock, monkeypatch, capsys):
    raw = mock.issue("slack")
    monkeypatch.setenv("SLACK_BOT_TOKEN", raw)

    code, out = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN")
    assert code == 0 and "Dry run" in out and "auth.revoke" in out
    assert mock.requests == [] and mock.is_live(raw)

    code, out = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute")
    assert code == 2 and "--yes" in out
    assert mock.is_live(raw)

    code, out = run(capsys, "revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes")
    assert code == 0 and "1 of 1 credential confirmed closed" in out
    assert not mock.is_live(raw)
    assert raw not in out

    code, out = run(capsys, "probe", "--env", "SLACK_BOT_TOKEN", "--live")
    assert out.startswith("Checked 1 credential: 1 rejected.")


def test_manual_provider_exit_code_and_url(mock, monkeypatch, capsys):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", mock.issue("telegram"))
    code, out = run(capsys, "revoke", "--env", "TELEGRAM_BOT_TOKEN", "--execute", "--yes")
    assert code == 3
    assert "; 1 manual." in out and "https://t.me/BotFather" in out


def test_unset_env_is_usage_error(capsys, monkeypatch):
    monkeypatch.delenv("CUTOFF_NOT_SET", raising=False)
    code, out = run(capsys, "probe", "--env", "CUTOFF_NOT_SET")
    assert code == 2 and "CUTOFF_NOT_SET" in out


def scan_file(tmp_path, entries):
    """entries: (agent, env file name, var, raw, kind, provider)"""
    findings = []
    for agent, fname, var, raw, kind, provider in entries:
        env = tmp_path / fname
        with env.open("a") as fh:
            fh.write(f"{var}={raw}\n")
        findings.append(
            Finding(
                agent=agent,
                category=Category.CREDENTIAL,
                severity=Severity.HIGH,
                title=var,
                source_path=str(env),
                locator=var,
                secret=Secret.from_raw(raw, kind, provider),
                secret_ref=SecretRef("file_env", str(env), var),
            )
        )
    report = ScanReport(host="test", generated_at=0, agents={}, findings=findings)
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(to_dict(report)))
    assert all(e[3] not in path.read_text() for e in entries)
    return path


def test_from_scan_resolves_dedupes_and_filters(mock, tmp_path, capsys):
    gh = mock.issue("github", "github_oauth")
    oa = mock.issue("openai")
    path = scan_file(
        tmp_path,
        [
            ("opencode", "a.env", "GH_TOKEN", gh, "github_oauth", "github"),
            ("copilot", "b.env", "GITHUB_TOKEN", gh, "github_oauth", "github"),
            ("hermes", "c.env", "OPENAI_API_KEY", oa, "openai_project_key", "openai"),
        ],
    )
    code, out = run(
        capsys, "revoke", "--from-scan", str(path), "--provider", "github", "--execute", "--yes",
        "--json",
    )  # fmt: skip
    assert code == 0
    data = json.loads(out)
    assert len(data["resources"]) == 1 and data["resources"][0]["closed"] is True
    (cred,) = data["credentials"]
    assert {p["agent"] for p in cred["places"]} == {"opencode", "copilot"}
    assert data["revokes"][0]["ok"] is True
    assert not mock.is_live(gh) and mock.is_live(oa)
    assert gh not in out and oa not in out

    code, out = run(capsys, "probe", "--from-scan", str(path), "--agent", "hermes", "--live")
    assert "\nACCEPTED    openai" in out and "github" not in out


def test_from_scan_ignores_changed_secret(mock, tmp_path, capsys):
    gh = mock.issue("github")
    path = scan_file(
        tmp_path, [("opencode", "a.env", "GH_TOKEN", gh, "github_pat_classic", "github")]
    )
    (tmp_path / "a.env").write_text(f"GH_TOKEN={mock.issue('github')}\n")
    code, out = run(capsys, "revoke", "--from-scan", str(path), "--execute", "--yes")
    assert code == 1 and "secret value not available" in out
    assert mock.is_live(gh)


def test_finding_selector(mock, tmp_path, capsys):
    a, b = mock.issue("zai"), mock.issue("zai")
    path = scan_file(
        tmp_path,
        [
            ("hermes", "a.env", "ZAI_API_KEY", a, "zai_api_key", "zai"),
            ("hermes", "b.env", "GLM_API_KEY", b, "zai_api_key", "zai"),
        ],
    )
    fid = json.loads(path.read_text())["findings"][1]["id"]
    code, out = run(capsys, "probe", "--from-scan", str(path), "--finding", fid[:8], "--json")
    probes = json.loads(out)["probes"]
    assert len(probes) == 1 and probes[0]["finding_ids"] == [fid]
    assert probes[0]["probe"]["status"] == "skipped"


def test_scans_fixture_home_when_no_source_given(tmp_path, capsys):
    pytest.importorskip("cutoff.scan.engine")
    code, out = run(capsys, "revoke", "--home", str(tmp_path))
    assert code == 0 and "No credentials matched these filters" in out
