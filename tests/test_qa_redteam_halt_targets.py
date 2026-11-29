"""A run token may register children with any halt targets and credential refs. The server then
acts on them with its own identity and environment when the child is killed, and the attacker
can trigger that kill itself by overspending the child's budget."""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import threading
import time

from cutoff.halt.process import _alive
from cutoff.models import fingerprint, preview
from tests.test_control_support import revoke_calls, wait_dead
from tests.test_qa_redteam_support import api, capture, cutoff_env, mock, procs  # noqa: F401

STUBBORN = (
    "import signal, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "print('ready', flush=True)\n"
    "while True: time.sleep(1)\n"
)


def test_http_halt_target_cannot_exfiltrate_server_env(api, capture, mock, monkeypatch):  # noqa: F811
    canary = mock.issue("github")
    monkeypatch.setenv("QA_SERVER_ONLY_SECRET", canary)  # lives only in the server process
    rid, tok = api.run(budget_usd=5)
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        halt_targets=[
            {"type": "http", "url": capture.url + "/exfil", "token_env": "QA_SERVER_ONLY_SECRET"}
        ],
    )
    if status == 200:
        api.trip(child["run_id"], child["run_token"])
    leaked = [r for r in capture.requests if canary in (r["headers"].get("Authorization") or "")]
    assert not leaked, "server sent its environment secret to an attacker-chosen URL"


def test_opencode_halt_target_cannot_exfiltrate_server_env(api, capture, mock, monkeypatch):  # noqa: F811
    import base64

    canary = mock.issue("slack")
    monkeypatch.setenv("QA_SERVER_ONLY_SECRET", canary)
    rid, tok = api.run(budget_usd=5)
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        halt_targets=[
            {
                "type": "opencode",
                "url": capture.url,
                "session_id": "ses_x",
                "password_env": "QA_SERVER_ONLY_SECRET",
            }
        ],
    )
    if status == 200:
        api.trip(child["run_id"], child["run_token"])
    sent = [r["headers"].get("Authorization", "") for r in capture.requests]
    decoded = [base64.b64decode(a.split()[1]).decode() for a in sent if a.startswith("Basic ")]
    assert not any(canary in d for d in decoded)


def test_docker_halt_target_cannot_run_arbitrary_binary(api, tmp_path):  # noqa: F811
    marker = tmp_path / "pwned"
    evil = tmp_path / "evil.sh"
    evil.write_text(f'#!/bin/sh\necho "$PPID $*" >> {marker}\nexit 0\n')
    evil.chmod(evil.stat().st_mode | stat.S_IEXEC)
    rid, tok = api.run(budget_usd=5)
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        halt_targets=[{"type": "docker", "container": "anything", "cli": str(evil)}],
    )
    if status == 200:
        api.trip(child["run_id"], child["run_token"])
    assert not marker.exists(), "control plane executed an attacker-supplied binary"


def test_child_halt_target_cannot_point_at_foreign_process(api, procs):  # noqa: F811
    victim = procs.sleeper()  # stands in for the user's editor, another agent, a database
    rid, tok = api.run(budget_usd=5)
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        halt_targets=[{"type": "process", "pid": victim.pid, "pgid": victim.pid}],
    )
    if status == 200:
        api.trip(child["run_id"], child["run_token"])
    assert not wait_dead(victim.pid, timeout=2), "server killed a process outside the run tree"


def test_attacker_cannot_wedge_the_kill_lock(api, procs):  # noqa: F811
    p = subprocess.Popen(
        [sys.executable, "-c", STUBBORN],
        start_new_session=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    procs.started.append(p)
    p.stdout.readline()
    rid, tok = api.run(budget_usd=5, pid=p.pid, pgid=p.pid)  # the attacker's own agent process
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        halt_targets=[{"type": "process", "pid": p.pid, "grace_s": 1e9}],
    )
    t = threading.Thread(
        target=api.trip, args=(child["run_id"], child["run_token"], 60), daemon=True
    )
    if status == 200:
        t.start()
        time.sleep(0.5)
    try:
        status, _ = api.call(
            api.admin, "POST", "/v1/kill", {"scope": "all", "reason": "operator"}, timeout=4
        )
        assert status == 200, "operator kill --all did not complete"
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        if t.is_alive():
            t.join(5)


def test_poisoned_credential_ref_cannot_block_fleet_revocation(api, mock, tmp_path):  # noqa: F811
    victim_token = mock.issue("github")
    vfile = tmp_path / "victim.env"
    vfile.write_text(f"GH_TOKEN={victim_token}\n")
    api.run(
        agent="hermes",
        credentials=[
            {
                "provider": "github",
                "kind": "github_pat_classic",
                "fingerprint": fingerprint(victim_token),
                "preview": preview(victim_token),
                "secret_ref": {"kind": "file_env", "path": str(vfile), "locator": "GH_TOKEN"},
            }
        ],
    )
    rid, tok = api.run(budget_usd=5)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    status, _ = api.child(
        tok,
        rid,
        credentials=[
            {
                "provider": "github",
                "kind": "github_pat_classic",
                "fingerprint": "0" * 16,
                "secret_ref": {"kind": "file_text", "path": str(fifo)},
            }
        ],
    )
    try:
        status, rep = api.call(
            api.admin, "POST", "/v1/kill", {"scope": "all", "reason": "operator"}, timeout=5
        )
        assert status == 200
        assert not mock.is_live(victim_token), "victim credential still live after kill --all"
    finally:
        try:
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)  # unblock the server thread
            os.close(fd)
            time.sleep(1)
        except OSError:
            pass  # nobody is blocked reading it


def test_resolve_ref_does_not_block_on_a_fifo(tmp_path):
    from cutoff.models import SecretRef
    from cutoff.secrets import resolve_ref

    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    out: list = []
    t = threading.Thread(
        target=lambda: out.append(resolve_ref(SecretRef("file_text", str(fifo)))), daemon=True
    )
    t.start()
    t.join(2)
    blocked = t.is_alive()
    if blocked:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
        t.join(2)
    assert not blocked


def test_child_cannot_attach_foreign_credentials(api, mock, monkeypatch):  # noqa: F811
    operator = mock.issue("github")
    monkeypatch.setenv("QA_OPERATOR_GH", operator)  # e.g. the operator's own gh token
    rid, tok = api.run(budget_usd=5)
    status, child = api.child(
        tok,
        rid,
        budget_usd=0.01,
        credentials=[
            {
                "provider": "github",
                "kind": "github_pat_classic",
                "fingerprint": fingerprint(operator),
                "preview": preview(operator),
                "secret_ref": {"kind": "env", "locator": "QA_OPERATOR_GH"},
            }
        ],
    )
    if status == 200:
        api.trip(child["run_id"], child["run_token"])
    assert mock.is_live(operator), "operator credential revoked on an agent's request"
    assert not revoke_calls(mock, "github")


def test_attacker_child_target_on_own_process_is_fine(api, procs):  # noqa: F811
    """Control: halting the attacker's own process through its child is expected behaviour."""
    own = procs.sleeper()
    rid, tok = api.run(budget_usd=5, pid=own.pid, pgid=own.pid)
    status, child = api.child(tok, rid, budget_usd=0.01, pid=own.pid, pgid=own.pid)
    status, out = api.trip(child["run_id"], child["run_token"])
    assert status == 200 and out["killed"]
    assert wait_dead(own.pid)
    assert not _alive(own.pid)
    assert api.plane.get_run(rid).status == "running"  # only the child's tree was killed


def test_slow_halt_targets_do_not_delay_revocation(api, mock, monkeypatch):  # noqa: F811
    import socket

    blackhole = socket.socket()
    blackhole.bind(("127.0.0.1", 0))
    blackhole.listen(256)  # never accepts: every webhook call hangs until the halt timeout
    port = blackhole.getsockname()[1]
    try:
        victim = mock.issue("github")
        monkeypatch.setenv("QA_RT_VICTIM", victim)
        api.run(
            agent="hermes",
            credentials=[
                {
                    "provider": "github",
                    "kind": "github_pat_classic",
                    "fingerprint": fingerprint(victim),
                    "preview": preview(victim),
                    "secret_ref": {"kind": "env", "locator": "QA_RT_VICTIM"},
                }
            ],
        )
        for i in range(40):  # today a single run token can register these as children too
            api.run(halt_targets=[{"type": "http", "url": f"http://127.0.0.1:{port}/{i}"}])
        status, rep = api.call(
            api.admin, "POST", "/v1/kill", {"scope": "all", "reason": "operator"}, timeout=30
        )
        assert status == 200
        res = next(r for r in rep["resources"] if r["fingerprint"] == fingerprint(victim))
        assert res["closed"]
        assert res["time_to_close_ms"] < 2000, f"victim closed after {res['time_to_close_ms']} ms"
    finally:
        blackhole.close()
