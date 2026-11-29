"""Scan caps, environment handling and walking: nothing is skipped silently."""

from __future__ import annotations

import importlib.util
import json
import os
import time
from pathlib import Path

from cutoff.models import fingerprint
from cutoff.scan import ScanLimits, scan
from cutoff.scan.context import ScanContext
from cutoff.scan.report import render_markdown, render_text
from cutoff.secrets import resolve_ref

_spec = importlib.util.spec_from_file_location(
    "cutoff_fixture_materialize", Path(__file__).parent / "fixtures/agents/materialize.py"
)
mat = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mat)
fake = mat.fake


def _fps(report) -> set[str]:
    return {f.secret.fingerprint for f in report.findings if f.secret}


def _notes(report) -> list[str]:
    return [f.title for f in report.findings if (f.locator or "").startswith("skipped:")]


def test_env_is_only_honored_when_passed(tmp_path):
    home, alt = tmp_path / "home", tmp_path / "srv-hermes"
    home.mkdir()
    alt.mkdir()
    tok = fake("github_pat_classic:env")
    (alt / ".env").write_text(f"GITHUB_TOKEN={tok}\n")
    env = {"HERMES_HOME": str(alt)}
    assert fingerprint(tok) not in _fps(scan(home=home, agents=["hermes"]))
    report = scan(home=home, agents=["hermes"], env=env)
    assert fingerprint(tok) in _fps(report)
    assert report.meta["env"] is True
    other = {"QA_SCAN_GITHUB_TOKEN": fake("github_pat_classic:env2")}
    assert not [f for f in scan(home=home).findings if f.source_path.startswith("env:")]
    found = scan(home=home, agents=["host"], env=other).findings
    assert [f for f in found if f.source_path == "env:QA_SCAN_GITHUB_TOKEN"]


def test_claude_config_dir_and_xdg_state(tmp_path):
    home, cdir = tmp_path / "home", tmp_path / "claude-work"
    (home / ".local/state/opencode").mkdir(parents=True)
    cdir.mkdir()
    tok = fake("anthropic_api_key:cfg")
    (cdir / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_API_KEY": tok}}))
    r = scan(home=home, agents=["claude-code"], env={"CLAUDE_CONFIG_DIR": str(cdir)})
    assert fingerprint(tok) in _fps(r)
    assert fingerprint(tok) not in _fps(scan(home=home, agents=["claude-code"]))
    reg = home / ".local/state/opencode/service.json"
    reg.write_text(json.dumps({"url": "http://127.0.0.1:4096", "password": fake("generic:svc")}))
    r = scan(home=home, agents=["opencode"])
    (cred,) = [f for f in r.findings if f.secret and f.source_path == str(reg)]
    assert cred.secret.provider == "opencode"
    assert resolve_ref(cred.secret_ref).reveal() == cred.secret.value.reveal()


def test_file_limit_keeps_newest_and_says_so(tmp_path):
    home = tmp_path / "home"
    toks = []
    for i in range(5):
        d = home / ".copilot/session-state" / f"s{i}"
        d.mkdir(parents=True)
        tok = fake(f"github_pat_classic:lim{i}")
        toks.append(tok)
        p = d / "events.jsonl"
        p.write_text(json.dumps({"content": tok}) + "\n")
        os.utime(p, (1_000_000 + i, 1_000_000 + i))
    r = scan(home=home, agents=["copilot"], limits=ScanLimits(max_files=3))
    assert _fps(r) == {fingerprint(t) for t in toks[2:]}
    assert _notes(r) == ["2 files under ~/.copilot/session-state not scanned (limit 3)"]
    assert r.meta["skipped"] and "Not scanned" in render_text(r)
    assert "Not scanned" in render_markdown(r)


def test_time_budget_and_size_caps_are_reported(tmp_path):
    home = tmp_path / "home"
    d = home / ".copilot/session-state/s1"
    d.mkdir(parents=True)
    (d / "events.jsonl").write_text(json.dumps({"content": fake("github_oauth:t")}) + "\n")
    r = scan(home=home, agents=["copilot"], limits=ScanLimits(always_seconds=0))
    assert not _fps(r)
    assert any("time budget reached" in t for t in _notes(r))
    r = scan(home=home, agents=["copilot"], limits=ScanLimits(always_file_bytes=10))
    assert any("over 1 KB not scanned" in t for t in _notes(r))


def test_oversized_config_is_reported_and_token_scanned(tmp_path):
    home = tmp_path / "home"
    (home / ".config/opencode").mkdir(parents=True)
    tok = fake("github_pat_classic:big")
    cfg = home / ".config/opencode/opencode.json"
    cfg.write_text(json.dumps({"pad": "x " * 600_000, "env": {"GITHUB_TOKEN": tok}}))
    r = scan(home=home, agents=["opencode"], limits=ScanLimits(max_config_bytes=1 << 20))
    assert any(t.startswith("Skipped opencode.json") for t in _notes(r))
    (cred,) = [f for f in r.findings if f.secret]
    assert cred.secret.fingerprint == fingerprint(tok)
    assert resolve_ref(cred.secret_ref).reveal() == tok


def test_plain_scan_does_not_list_deep_only_dirs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for d in (
        ".hermes/logs",
        ".local/share/opencode/storage/part",
        ".local/share/opencode/log",
        ".claude/projects/p",
        ".codex/sessions",
        ".gemini/tmp",
        ".copilot/command-history-state",
    ):
        (home / d).mkdir(parents=True)
        (home / d / "x.jsonl").write_text("{}\n")
    listed: list[str] = []
    real = ScanContext.files

    def spy(self, root, pattern="**/*", limit=None):
        listed.append(str(root))
        return real(self, root, pattern, limit)

    monkeypatch.setattr(ScanContext, "files", spy)
    scan(home=home)
    deep_only = (
        ".hermes/logs",
        "opencode/storage",
        "opencode/log",
        ".claude/projects",
        ".codex/sessions",
        ".gemini/tmp",
        "command-history-state",
    )
    assert not [p for p in listed if p.endswith(deep_only)], listed
    listed.clear()
    scan(home=home, deep=True, deep_timeout=5)
    assert len([p for p in listed if p.endswith(deep_only)]) == len(deep_only)


def test_presigned_key_ids_are_an_info_note(tmp_path):
    akid = fake("aws_akid:presigned")
    home = tmp_path / "home"
    d = home / ".copilot/session-state/s1"
    d.mkdir(parents=True)
    url = f"https://x.s3.amazonaws.com/a?X-Amz-Credential={akid}%2F20261128%2Fus-east-1"
    (d / "events.jsonl").write_text(json.dumps({"content": url}) + "\n")
    r = scan(home=home, agents=["copilot"])
    assert not r.credentials()
    (note,) = [f for f in r.findings if f.locator == "presigned-urls"]
    assert note.severity == "info" and not note.revocable and akid not in render_text(r)


def test_ten_thousand_file_home_scans_fast(tmp_path):
    home = tmp_path / "home"
    line = json.dumps({"type": "tool.result", "data": {"output": "x" * 1500}}) + "\n"
    for i in range(4000):
        d = home / ".copilot/session-state" / f"{i:08d}"
        d.mkdir(parents=True)
        (d / "events.jsonl").write_text(line * 3)
    for i in range(3000):
        d = home / ".local/share/opencode/storage/part" / f"ses_{i // 100:04d}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"prt_{i:06d}.json").write_text(line)
    for i in range(3000):
        d = home / "src/app/node_modules" / f"pkg{i // 50}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"f{i}.js").write_text("module.exports = 1\n")
    t0 = time.monotonic()
    r = scan(home=home)
    assert time.monotonic() - t0 < 5.0
    assert not _notes(r)
