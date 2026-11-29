"""Scan the real home read-only and check that no raw value it found reaches any output.
Assertions only touch kinds, counts and fingerprints."""

import os
from pathlib import Path

import pytest

from cutoff.scan import scan
from cutoff.scan.report import render_json, render_markdown, render_text

REAL = Path(os.path.expanduser("~"))
AGENT_DIRS = [".config/opencode", ".local/share/opencode", ".hermes", ".copilot", ".config/gh"]

pytestmark = pytest.mark.skipif(
    not any((REAL / d).is_dir() for d in AGENT_DIRS), reason="no agent config in this home"
)


def _assert_no_raw(report):
    raws = set()
    for f in report.credentials():
        raw = f.secret.value.reveal()
        raws.add(raw)
        raws.update(p for p in raw.split(":") if len(p) >= 12)
    outputs = [render_text(report), render_markdown(report), render_json(report)]
    leaked = sum(1 for o in outputs for r in raws if len(r) >= 6 and r in o)
    assert leaked == 0


def test_real_home_scan_never_prints_raw_values():
    report = scan()
    _assert_no_raw(report)
    for f in report.credentials():
        assert f.secret.fingerprint and "…" in f.secret.preview


def test_real_home_deep_scan_respects_time_cap():
    report = scan(agents=["opencode"], deep=True, deep_timeout=2.0)
    _assert_no_raw(report)
    stats = report.meta["deep_stats"]
    assert sum(s.get("seconds", 0) for s in stats) < 15
