"""Opt-in: Hermes Agent's pre_tool_call dispatch path, in-process from its source tree, with
the hook written by `cutoff hooks install --agent hermes --trust`.

Never runs the `hermes` CLI. Imports the Hermes source tree ($HERMES_SRC, default
~/.hermes/hermes-agent) read-only with its own venv python,
HOME and HERMES_HOME in a temp dir. Needs CUTOFF_LIVE_AGENT_TESTS=1.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

HERMES_SRC = Path(os.environ.get("HERMES_SRC") or Path.home() / ".hermes" / "hermes-agent")
HERMES_PY = HERMES_SRC / "venv" / "bin" / "python"
pytestmark = pytest.mark.skipif(
    os.environ.get("CUTOFF_LIVE_AGENT_TESTS") != "1" or not HERMES_PY.exists(),
    reason="live agent test: set CUTOFF_LIVE_AGENT_TESTS=1 (needs $HERMES_SRC/venv)",
)

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "tests" / "live" / "hermes_live.py"


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    tag = "pytest-" + uuid.uuid4().hex[:6]
    out = tmp_path_factory.mktemp("live-hermes")
    summary = out / "hermes" / "summary.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=REPO,
        env=dict(os.environ, CUTOFF_LIVE_TAG=tag, CUTOFF_LIVE_OUT=str(out)),
        capture_output=True,
        text=True,
        timeout=900,
    )
    if not summary.exists():
        pytest.fail(f"driver produced no summary (rc={proc.returncode}): {proc.stderr[-1500:]}")
    data = json.loads(summary.read_text())
    assert data["tag"] == tag
    return data["cases"]


@pytest.mark.parametrize(
    "name",
    [
        "running_allows",
        "halted_blocks_halt_file",
        "halted_blocks_server",
        "destructive_ask_blocks",
        "destructive_approvals_off_gate_ask_deny",
        "ssh_write_blocks",
        "global_halt_blocks",
        "server_down_fail_open",
        "server_down_fail_closed",
    ],
)
def test_hermes_pre_tool_call(cases, name):
    c = cases[name]
    assert c["pass"], json.dumps(c, default=str)[:2000]


def test_hermes_destructive_blocked_with_approvals_off(cases):
    c = cases["destructive_ask_approvals_off"]
    assert c["pass"], json.dumps(c, default=str)[:2000]
