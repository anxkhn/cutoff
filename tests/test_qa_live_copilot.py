"""Opt-in: GitHub Copilot CLI (`npx @github/copilot`, temp npm cache, temp COPILOT_HOME)
under `cutoff run` with Cutoff's preToolUse hook.

Authenticates with `gh auth token`, passed only through COPILOT_GITHUB_TOKEN in the child env;
uses a few premium requests. Needs CUTOFF_LIVE_AGENT_TESTS=1, npx and a logged-in gh.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("CUTOFF_LIVE_AGENT_TESTS") != "1"
    or shutil.which("npx") is None
    or shutil.which("gh") is None,
    reason="live agent test: set CUTOFF_LIVE_AGENT_TESTS=1 (needs npx and gh)",
)

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tests" / "live" / "copilot_live.py"


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    tag = "pytest-" + uuid.uuid4().hex[:6]
    out = tmp_path_factory.mktemp("live-copilot")
    summary = out / "copilot" / "summary.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO,
        env=dict(os.environ, CUTOFF_LIVE_TAG=tag, CUTOFF_LIVE_OUT=str(out)),
        capture_output=True,
        text=True,
        timeout=1500,
    )
    if proc.returncode == 2:
        pytest.skip("Copilot CLI could not authenticate (no gh token)")
    if not summary.exists():
        pytest.fail(f"driver produced no summary (rc={proc.returncode}): {proc.stderr[-1500:]}")
    data = json.loads(summary.read_text())
    assert data["tag"] == tag
    assert data["leftovers_at_exit"] == []
    return {r["scenario"]: r for r in data["results"]}


@pytest.mark.parametrize("name", ["allow", "halt_file", "kill_mid_call", "destructive_rel"])
def test_copilot_pretooluse_gate(results, name):
    if name not in results:
        pytest.skip(f"{name} did not run (baseline failed?)")
    r = results[name]
    assert r["pass"], json.dumps(r, default=str)[:2000]
