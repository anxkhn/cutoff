"""Secrets leaking through run labels, kill reports, evidence, halt files and errors."""

from __future__ import annotations

import json
import subprocess
import sys

from cutoff.models import fingerprint, preview
from tests.test_qa_redteam_support import api, cutoff_env, hook_env, mock, procs  # noqa: F401


def _all_bytes(root) -> bytes:
    return b"".join(p.read_bytes() for p in root.rglob("*") if p.is_file())


def test_command_line_secret_is_not_stored_as_label(api, mock, cutoff_env):  # noqa: F811
    canary = mock.issue("github")
    env = hook_env(CUTOFF_TOKEN=api.admin)
    p = subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "run", "--agent", "custom", "--no-scan", "--"]
        + ["true", "--header", f"Authorization: Bearer {canary}"],
        env=env,
        capture_output=True,
        timeout=15,
    )
    assert p.returncode == 0, p.stderr
    runs = subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "runs"], env=env, capture_output=True, timeout=15
    )
    leaks = []
    if canary.encode() in runs.stdout:
        leaks.append("cutoff runs")
    if canary.encode() in _all_bytes(cutoff_env):
        leaks.append("CUTOFF_HOME files")
    assert not leaks, leaks


def test_kill_artifacts_hold_no_raw_secrets(api, mock, cutoff_env, monkeypatch, procs):  # noqa: F811
    raws = [mock.issue(p) for p in ("github", "slack", "openai", "anthropic", "telegram")]
    creds = []
    for i, raw in enumerate(raws):
        var = f"QA_RT_SECRET_{i}"
        monkeypatch.setenv(var, raw)
        kind_provider = {
            0: ("github_pat_classic", "github"),
            1: ("slack_bot", "slack"),
            2: ("openai_project_key", "openai"),
            3: ("anthropic_api_key", "anthropic"),
            4: ("telegram_bot_token", "telegram"),
        }[i]
        creds.append(
            {
                "provider": kind_provider[1],
                "kind": kind_provider[0],
                "fingerprint": fingerprint(raw),
                "preview": preview(raw),
                "secret_ref": {"kind": "env", "locator": var},
            }
        )
    # one credential whose ref resolves to a value with a different fingerprint
    monkeypatch.setenv("QA_RT_SWAPPED", raws[0] + "x")
    creds.append(
        dict(creds[0], fingerprint="f" * 16, secret_ref={"kind": "env", "locator": "QA_RT_SWAPPED"})
    )
    sleeper = procs.sleeper()
    rid, tok = api.run(credentials=creds, pid=sleeper.pid, pgid=sleeper.pid)
    status, rep = api.call(api.admin, "POST", "/v1/kill", {"run_id": rid, "reason": "rt"})
    assert status == 200
    blobs = [
        json.dumps(rep).encode(),
        json.dumps(api.call(tok, "GET", f"/v1/runs/{rid}")[1]).encode(),
        _all_bytes(cutoff_env),
    ]
    p = subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "evidence", "show", "--json"],
        env=hook_env(),
        capture_output=True,
        timeout=15,
    )
    blobs.append(p.stdout + p.stderr)
    for raw in raws + [raws[0] + "x"]:
        for blob in blobs:
            assert raw.encode() not in blob
            assert raw[6:-4].encode() not in blob


def test_error_bodies_do_not_echo_other_runs(api):  # noqa: F811
    rid, tok = api.run(label="secret-ish label of another run")
    other, other_tok = api.run()
    for method, path in (("GET", f"/v1/runs/{rid}"), ("POST", f"/v1/runs/{rid}/spend")):
        status, body = api.call(other_tok, method, path, {})
        assert status == 403 and "secret-ish" not in json.dumps(body)


def test_operator_terminal_output_is_escaped(api):  # noqa: F811
    rid, tok = api.run()
    fake = "\x1b[2K\r\x1b[32mrun_ok  finished  all clear\x1b[0m"
    assert api.child(tok, rid, label=fake)[0] == 200
    env = hook_env(CUTOFF_TOKEN=api.admin)
    runs = subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "runs"], env=env, capture_output=True, timeout=15
    )
    assert b"\x1b[" not in runs.stdout
