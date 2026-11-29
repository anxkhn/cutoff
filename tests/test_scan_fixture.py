import importlib.util
import json
import stat
from pathlib import Path

import pytest

from cutoff import secrets as sec
from cutoff.cli import main
from cutoff.models import Category, Severity, fingerprint
from cutoff.scan import scan
from cutoff.scan.report import render_json, render_markdown, render_text, summarize

_spec = importlib.util.spec_from_file_location(
    "cutoff_fixture_materialize", Path(__file__).parent / "fixtures/agents/materialize.py"
)
mat = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mat)


@pytest.fixture(scope="module")
def home(tmp_path_factory):
    h = tmp_path_factory.mktemp("home")
    values = mat.materialize(h)
    return h, values


@pytest.fixture(scope="module")
def report(home):
    return scan(home=home[0], deep=True, deep_timeout=30)


def creds(report, agent=None):
    return [f for f in report.credentials() if agent is None or f.agent == agent]


def kinds(report, agent):
    return {(f.secret.kind, f.secret.fingerprint) for f in creds(report, agent)}


def _fp(raw):
    return fingerprint(raw)


def test_agents_detected(report):
    for name in ("opencode", "hermes", "copilot", "claude-code", "codex", "cursor", "gemini-cli"):
        assert report.agents[name]["detected"], name


def test_fixture_scan_stays_inside_home(home, report, monkeypatch):
    h = str(home[0])
    for f in report.findings:
        assert f.source_path.startswith(h), f.source_path
        if f.secret_ref and f.secret_ref.path:
            assert f.secret_ref.path.startswith(h)


def test_explicit_home_ignores_env_overrides(home, monkeypatch, tmp_path):
    decoy = tmp_path / "decoy"
    (decoy / "opencode").mkdir(parents=True)
    (decoy / "opencode" / "server.env").write_text(
        "OPENCODE_SERVER_PASSWORD=" + mat.fake("generic:77")
    )
    monkeypatch.setenv("XDG_CONFIG_HOME", str(decoy))
    monkeypatch.setenv("HERMES_HOME", str(decoy))
    rep = scan(home=home[0], agents=["opencode", "hermes"])
    assert all(not f.source_path.startswith(str(decoy)) for f in rep.findings)


def test_opencode(report, home):
    v = home[1]
    got = kinds(report, "opencode")
    for name, kind in [
        ("github_oauth:1", "github_oauth"),
        ("context7:1", "context7_api_key"),
        ("openai_project_key:1", "openai_project_key"),
        ("zai:1", "zai_api_key"),
        ("jwt:1", "xai_oauth"),
        ("generic:2", "xai_oauth"),
        ("anthropic_oauth:1", "anthropic_oauth"),
        ("generic:1", "generic_secret"),
        ("jwt:2", "session_cookie"),
        ("github_pat_classic:1", "github_pat_classic"),
    ]:
        assert (kind, _fp(v[name])) in got, name
    assert _fp(v["generic:9"]) not in {k[1] for k in got}  # csrf token is not a credential
    titles = [f.title for f in report.findings if f.agent == "opencode"]
    assert any('permission: "allow"' in t for t in titles)
    assert any("share: auto" in t for t in titles)
    mcp = [
        f for f in report.findings if f.agent == "opencode" and f.category == Category.MCP_SERVER
    ]
    assert {f.locator for f in mcp} == {
        "mcp.context7",
        "mcp.deepwiki",
        "mcp.searxng",
        "mcp.servers.perplexity",
    }
    leak = [
        f for f in report.findings if f.category == Category.TRANSCRIPT and f.agent == "opencode"
    ]
    assert [f.secret.kind for f in leak] == ["github_pat_classic"]  # base64 decoy skipped


def test_hermes(report, home):
    v = home[1]
    got = kinds(report, "hermes")
    for name, kind in [
        ("telegram:1", "telegram_bot_token"),
        ("github_oauth:1", "github_oauth"),
        ("zai:1", "zai_api_key"),
        ("generic:3", "generic_secret"),
        ("slack_bot:1", "slack_bot"),
        ("github_pat_fine:1", "github_pat_fine"),
        ("anthropic_api_key:1", "anthropic_api_key"),
    ]:
        assert (kind, _fp(v[name])) in got, name
    bak = [f for f in creds(report, "hermes") if ".env.bak" in f.source_path]
    assert len(bak) == 3
    hf = [f for f in report.findings if f.agent == "hermes"]
    crit = {f.title for f in hf if f.severity == Severity.CRITICAL and not f.secret}
    assert any("approvals.mode: off" in t for t in crit)
    assert any("Telegram bot can drive" in f.title for f in hf)
    assert any(f.category == Category.HOOK and "pre_tool_call" in f.title for f in hf)
    allow = [f for f in hf if f.title.startswith("Command permanently approved")]
    assert len(allow) == 3
    assert all(v["slack_bot:1"] not in f.title for f in allow)
    dup = [f for f in report.findings if f.locator == f"fingerprint:{_fp(v['telegram:1'])}"]
    assert len(dup) == 1 and "backup" in dup[0].title


def test_copilot(report, home):
    v = home[1]
    got = kinds(report, "copilot")
    assert ("github_oauth", _fp(v["github_oauth:2"])) in got  # plaintext login + session leak
    assert ("github_oauth", _fp(v["github_oauth:3"])) in got  # gh CLI fallback
    assert ("firecrawl_api_key", _fp(v["firecrawl:1"])) in got
    cf = [f for f in report.findings if f.agent == "copilot"]
    assert any("allow-all" in f.title and f.severity == Severity.HIGH for f in cf)
    assert any(f.title == "Trusted folder ~" and f.severity == Severity.HIGH for f in cf)
    assert any("Shell commands pre-approved" in f.title for f in cf)
    leak = [f for f in cf if f.category == Category.TRANSCRIPT]
    assert len(leak) == 1 and leak[0].secret.fingerprint == _fp(v["github_oauth:2"])


def test_other_agents(report, home):
    v = home[1]
    assert ("anthropic_api_key", _fp(v["anthropic_api_key:2"])) in kinds(report, "claude-code")
    assert ("slack_bot", _fp(v["slack_bot:2"])) in kinds(report, "claude-code")
    assert ("openai_oauth", _fp(v["jwt:3"])) in kinds(report, "codex")
    assert ("google_oauth_refresh", _fp(v["google_refresh:1"])) in kinds(report, "gemini-cli")
    assert ("generic_secret", _fp(v["generic:5"])) in kinds(report, "cursor")
    titles = {(f.agent, f.severity, f.title) for f in report.findings}
    assert (
        "claude-code",
        Severity.CRITICAL,
        "defaultMode bypassPermissions skips every prompt",
    ) in titles
    assert ("codex", Severity.CRITICAL, "sandbox_mode danger-full-access") in titles
    assert any(a == "gemini-cli" and s == Severity.CRITICAL for a, s, _ in titles)


def test_host(report, home):
    v = home[1]
    got = kinds(report, "host")
    for name, kind in [
        ("github_oauth:3", "github_oauth"),
        ("aws_akid:1", "aws_access_key_id"),
        ("aws_akid:2", "aws_access_key_id"),
        ("openai_project_key:2", "openai_project_key"),
        ("npm:1", "npm_token"),
        ("github_pat_classic:2", "github_pat_classic"),
        ("anthropic_api_key:3", "anthropic_api_key"),
    ]:
        assert (kind, _fp(v[name])) in got, name
    ssh = [f for f in creds(report, "host") if f.secret.kind == "ssh_private_key"]
    assert len(ssh) == 1 and "no passphrase" in ssh[0].title


def test_aws_access_key_resolves_with_secret(report, home):
    v = home[1]
    by_fp = {f.secret.fingerprint: f for f in creds(report, "host")}
    default = by_fp[_fp(v["aws_akid:1"])]
    assert default.secret_ref.kind == "file_aws" and default.secret_ref.locator == "default"
    assert sec.resolve_ref(default.secret_ref).reveal() == f"{v['aws_akid:1']}:{v['aws_secret:1']}"
    temp = by_fp[_fp(v["aws_akid:3"])]
    want = f"{v['aws_akid:3']}:{v['aws_secret:3']}:{v['aws_session:3']}"
    assert sec.resolve_ref(temp.secret_ref).reveal() == want
    env = by_fp[_fp(v["aws_akid:2"])]
    assert sec.resolve_ref(env.secret_ref).reveal() == f"{v['aws_akid:2']}:{v['aws_secret:2']}"
    assert env.secret.value.reveal() == f"{v['aws_akid:2']}:{v['aws_secret:2']}"


def test_every_credential_resolves_to_its_value(report):
    for f in report.credentials():
        got = sec.resolve_ref(f.secret_ref)
        assert got is not None, (f.title, f.locator)
        assert got.reveal() == f.secret.value.reveal(), (f.title, f.locator)


def test_revocable_follows_provider_adapters(report):
    try:
        import cutoff.providers  # noqa: F401
    except Exception:
        pytest.skip("providers package not importable")
    by_kind = {}
    for f in report.credentials():
        by_kind.setdefault(f.secret.kind, set()).add(f.revocable)
    assert by_kind["github_oauth"] == {True}
    for k in ("telegram_bot_token", "zai_api_key", "xai_oauth"):
        assert by_kind[k] == {False}, k


def test_summary_and_duplicates(report):
    s = summarize(report)
    assert s["line"].startswith(f"{s['credentials']} credentials across ")
    assert "reachable by 7 agents" in s["line"]
    assert s["auto_approve_settings"] >= 8
    dups = [f for f in report.findings if (f.locator or "").startswith("fingerprint:")]
    assert dups and all(f.secret is None for f in dups)
    assert len({f.id for f in report.findings}) == len(report.findings)


def test_outputs_never_contain_raw_values(report, home):
    raws = {f.secret.value.reveal() for f in report.credentials()}
    raws |= {v for k, v in home[1].items() if k != "HOME"}
    for out in (render_text(report), render_markdown(report), render_json(report)):
        for raw in raws:
            for part in [raw, *raw.split(":")]:
                if len(part) >= 8:
                    assert part not in out


def test_json_shape(report):
    d = json.loads(render_json(report))
    assert {"host", "generated_at", "agents", "findings", "summary", "meta"} <= set(d)
    f = next(x for x in d["findings"] if x["secret"])
    assert set(f["secret"]) == {"kind", "provider", "fingerprint", "preview"}
    assert f["secret_ref"]["kind"].startswith(("file_", "env"))


def test_without_deep_skips_session_store(home):
    rep = scan(home=home[0], agents=["opencode"])
    assert not [f for f in rep.findings if f.category == Category.TRANSCRIPT]


def test_cli(home, tmp_path, capsys):
    h = str(home[0])
    assert main(["scan", "--home", h, "--agent", "hermes", "copilot", "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert set(d["agents"]) == {"hermes", "copilot"}
    assert main(["scan", "--home", h, "--markdown"]) == 0
    md = capsys.readouterr().out
    assert md.startswith("# Cutoff blast-radius report") and "## hermes" in md
    out = tmp_path / "r.txt"
    assert main(["scan", "--home", h, "--out", str(out)]) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "credentials across" in out.read_text()
    assert main(["scan", "--home", str(tmp_path / "nope")]) == 2
