"""Opt-in: `cutoff scan` on the real home, checked key path by key path against the real agent
config files. Read-only; asserts and failure messages carry key names only, never values.
Needs CUTOFF_LIVE_AGENT_TESTS=1.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from cutoff.scan import scan
from cutoff.secrets import classify
from cutoff.testing.netguard import local_only

pytestmark = pytest.mark.skipif(
    os.environ.get("CUTOFF_LIVE_AGENT_TESTS") != "1",
    reason="live agent test: set CUTOFF_LIVE_AGENT_TESTS=1 (reads the real home, read-only)",
)

HOME = Path.home()


@pytest.fixture(scope="module")
def report():
    with local_only():
        return scan(home=HOME)


def _located(report) -> set[tuple[str, str]]:
    return {(f.source_path, f.locator or "") for f in report.findings if f.secret}


def _env_keys(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(errors="replace").splitlines():
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("'\"")
    return out


def test_opencode_auth_json_fully_covered(report):
    path = HOME / ".local" / "share" / "opencode" / "auth.json"
    if not path.exists():
        pytest.skip("no OpenCode auth.json")
    data = json.loads(path.read_text())
    located = _located(report)
    expected = {
        f"{prov}.{field}"
        for prov, entry in data.items()
        if isinstance(entry, dict)
        for field, value in entry.items()
        if field in ("key", "access", "refresh") and isinstance(value, str) and len(value) > 15
    }
    missing = sorted(k for k in expected if (str(path), k) not in located)
    assert not missing, f"auth.json keys not reported: {missing}"


@pytest.mark.parametrize(
    "name", [".env", *sorted(p.name for p in (HOME / ".hermes").glob(".env.bak*"))]
)
def test_hermes_env_secrets_covered(report, name):
    path = HOME / ".hermes" / name
    if not path.exists():
        pytest.skip(f"no ~/.hermes/{name}")
    located = _located(report)
    expected = {k for k, v in _env_keys(path).items() if v and classify(v, key_hint=k)}
    missing = sorted(k for k in expected if (str(path), k) not in located)
    assert not missing, f"{name} keys not reported: {missing}"


def test_opencode_service_registration_reported(report):
    path = HOME / ".local" / "state" / "opencode" / "service.json"
    if not path.exists():
        pytest.xfail("no shared OpenCode service registered on this machine")
    assert any(f.source_path == str(path) for f in report.findings)
