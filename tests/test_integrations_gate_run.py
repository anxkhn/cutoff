"""`cutoff gate` and `cutoff run` against a stub control plane that implements the part of the
control plane API they use (docs/architecture.md). The server itself is tested in
test_control_*.py."""

import hashlib
import hmac
import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from cutoff.integrations import client, payloads
from cutoff.integrations.payloads import GateCall

TOKEN = "test-token-not-a-secret"


def healthz_proofs(query: str, admin: str, run_tokens: dict[str, str]) -> dict:
    """The /healthz identity proof the clients check before they send a token."""
    q = parse_qs(query)
    nonce = (q.get("nonce") or [""])[0]
    if not nonce:
        return {"ok": True}
    msg = f"cutoff-healthz:{nonce}".encode()
    out = {"ok": True, "proof": hmac.new(admin.encode(), msg, hashlib.sha256).hexdigest()}
    run_id = (q.get("run_id") or [""])[0]
    for tok, rid in run_tokens.items():
        if rid == run_id:
            key = hashlib.sha256(tok.encode()).hexdigest().encode()
            out["proof_run"] = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return out


class Stub:
    def __init__(self):
        self.gate_answer = {"decision": "allow", "reason": "ok"}
        self.requests: list[tuple[str, str, dict]] = []
        self.runs: dict[str, dict] = {}
        self.run_tokens: dict[str, str] = {}  # token -> run id
        self.finished: list[str] = []
        self.auth: list[tuple[str, str]] = []  # (path, "admin" | run id)
        self.healthz = 0
        self.gate_status = 200
        self.spends: list[tuple[str, dict]] = []
        self.spend_answer = {"ok": True, "remaining_usd": 1.0, "killed": False}
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = urlsplit(self.path)
                if url.path == "/healthz":
                    stub.healthz += 1
                    return self._send(200, healthz_proofs(url.query, TOKEN, stub.run_tokens))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self._send(401, {"error": "unauthorized"})
                rid = self.path.rsplit("/", 1)[-1]
                if self.path.startswith("/v1/runs/") and rid in stub.runs:
                    return self._send(200, stub.runs[rid])
                self._send(404, {})

            def do_POST(self):
                token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
                who = "admin" if token == TOKEN else stub.run_tokens.get(token)
                if who is None:
                    return self._send(401, {"error": "unauthorized"})
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                stub.requests.append(("POST", self.path, body))
                stub.auth.append((self.path, who))
                if self.path.endswith("/spend") and who in ("admin", self.path.split("/")[3]):
                    stub.spends.append((self.path.split("/")[3], body))
                    return self._send(200, stub.spend_answer)
                if self.path == "/v1/gate":
                    if stub.gate_status != 200:
                        return self._send(stub.gate_status, {"error": "nope"})
                    return self._send(200, stub.gate_answer)
                if who != "admin" and not (
                    self.path == "/v1/runs" and body.get("parent_id") == who
                ):
                    return self._send(403, {"error": "run token is not allowed"})
                if self.path == "/v1/runs":
                    stub.runs[body["run_id"]] = body
                    tok = "crt_" + body["run_id"]
                    stub.run_tokens[tok] = body["run_id"]
                    return self._send(200, {"run_id": body["run_id"], "run_token": tok})
                if self.path.endswith("/finish"):
                    stub.finished.append(self.path.split("/")[3])
                    return self._send(200, {"ok": True})
                self._send(404, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "cutoff-home"
    monkeypatch.setenv("CUTOFF_HOME", str(home))
    monkeypatch.setenv("CUTOFF_TOKEN", TOKEN)
    monkeypatch.delenv("CUTOFF_RUN_ID", raising=False)
    monkeypatch.delenv("CUTOFF_RUN_ANCESTORS", raising=False)
    monkeypatch.delenv("CUTOFF_FAIL_MODE", raising=False)
    return home


@pytest.fixture
def stub(env, monkeypatch):
    s = Stub()
    monkeypatch.setenv("CUTOFF_URL", s.url)
    yield s
    s.close()


@pytest.fixture
def no_server(env, monkeypatch):
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    monkeypatch.setenv("CUTOFF_URL", f"http://127.0.0.1:{port}")


CALL = GateCall("hermes", "terminal", {"command": "ls"}, session_id="s1")


def test_gate_asks_server_with_run_id(stub, monkeypatch):
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_abc")
    stub.gate_answer = {"decision": "ask", "reason": "destructive", "rule": "rm_rf"}
    d = client.gate(CALL)
    assert (d.decision, d.rule, d.source) == ("ask", "rm_rf", "server")
    _, path, body = stub.requests[-1]
    assert path == "/v1/gate"
    assert body == {
        "agent": "hermes",
        "tool": "terminal",
        "args": {"command": "ls"},
        "run_id": "run_abc",
        "session_id": "s1",
    }


def test_halt_file_denies_before_asking_server(stub, env, monkeypatch):
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_child")
    monkeypatch.setenv("CUTOFF_RUN_ANCESTORS", "run_parent")
    (env / "halted.d").mkdir(parents=True)
    (env / "halted.d" / "run_parent").write_text("")
    d = client.gate(CALL)
    assert (d.decision, d.source) == ("deny", "halt-file")
    assert "run_parent" in d.reason
    assert stub.requests == []


def test_gate_with_run_token(stub, monkeypatch):
    stub.run_tokens["crt_r1"] = "run_r1"
    monkeypatch.setenv("CUTOFF_TOKEN", "crt_r1")
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_r1")
    assert client.gate(CALL).decision == "allow"
    assert stub.auth[-1] == ("/v1/gate", "run_r1")


def test_global_halt_file(no_server, env):
    env.mkdir(parents=True, exist_ok=True)
    (env / "halted").write_text("")
    assert client.gate(CALL).decision == "deny"


def test_server_down_fail_open_and_closed(no_server, monkeypatch, capsys):
    d = client.gate(CALL, timeout=0.5)
    assert (d.decision, d.source) == ("allow", "fail-open")
    assert "unreachable" in capsys.readouterr().err
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "closed")
    assert client.gate(CALL, timeout=0.5).decision == "deny"
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "bogus")
    assert client.fail_mode() == "closed"


def test_token_goes_only_to_a_server_that_proves_it_knows_it(stub, monkeypatch):
    monkeypatch.setenv("CUTOFF_TOKEN", "wrong")
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "closed")
    d = client.gate(CALL)
    assert d.decision == "deny" and "not trusted" in d.reason
    assert stub.requests == [] and stub.healthz >= 1


def test_server_without_identity_proof_gets_no_token(monkeypatch, env):
    seen: list[str | None] = []

    class Squatter(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self):
            seen.append(self.headers.get("Authorization"))
            data = b'{"ok": true, "decision": "allow"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _reply

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Squatter)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("CUTOFF_URL", f"http://127.0.0.1:{srv.server_address[1]}")
        monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
        d = client.gate(CALL)
        assert d.decision == "deny" and d.source == "fail-closed"
        assert client.register_run({"agent": "x"})[0] is None
    finally:
        srv.shutdown()
        srv.server_close()
    assert seen and set(seen) == {None}


@pytest.mark.parametrize("status", [401, 403, 413, 500])
def test_http_errors_deny_managed_runs_and_fail_open_otherwise(stub, monkeypatch, status, capsys):
    stub.gate_status = status
    assert client.gate(CALL).decision == "allow"
    assert "warning" in capsys.readouterr().err
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
    d = client.gate(CALL)
    assert (d.decision, d.source) == ("deny", "fail-closed") and str(status) in d.reason
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    assert client.gate(CALL).decision == "allow"


def test_malformed_answer_denies_managed_run(stub, monkeypatch):
    stub.gate_answer = {"decision": "maybe"}
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
    assert client.gate(CALL).decision == "deny"


def test_oversized_args_are_truncated_not_failed(stub, monkeypatch):
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
    big = GateCall("opencode", "write", {"filePath": "/x/.ssh/k", "content": "x" * (2 << 20)})
    assert client.gate(big).decision == "allow"
    _, _, body = stub.requests[-1]
    assert body["args"]["filePath"] == "/x/.ssh/k"
    assert len(json.dumps(body["args"])) <= client.TRUNCATED_ARGS
    stub.gate_status = 413
    stub.requests.clear()
    mid = GateCall("opencode", "bash", {"command": "rm -rf /x", "description": "y" * 200_000})
    assert client.gate(mid).decision == "deny"
    assert [len(json.dumps(b["args"])) <= client.TRUNCATED_ARGS for _, _, b in stub.requests] == [
        False,
        True,
    ]
    assert stub.requests[-1][2]["args"]["command"] == "rm -rf /x"


def test_unmanaged_default_is_open_and_managed_default_is_closed(monkeypatch):
    monkeypatch.delenv("CUTOFF_FAIL_MODE", raising=False)
    monkeypatch.delenv("CUTOFF_RUN_ID", raising=False)
    assert client.fail_mode() == "open"
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
    assert client.fail_mode() == "closed"
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    assert client.fail_mode() == "open"


def test_run_chain_rejects_path_tricks(monkeypatch):
    monkeypatch.setenv("CUTOFF_RUN_ID", "../../etc")
    monkeypatch.setenv("CUTOFF_RUN_ANCESTORS", "run_a::run_b:run_a")
    assert client.run_chain() == ["run_a", "run_b"]


def _cli(args, stdin, env_extra=None, timeout=30):
    return subprocess.run(
        [sys.executable, "-m", "cutoff.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, **(env_extra or {})},
    )


@pytest.mark.parametrize("agent", payloads.AGENTS)
def test_gate_cli_native_answers(stub, agent):
    payload = json.dumps(payloads.sample_payload(agent))
    stub.gate_answer = {"decision": "allow", "reason": "ok"}
    r = _cli(["gate", "--agent", agent], payload)
    assert r.returncode == 0, r.stderr
    stub.gate_answer = {"decision": "deny", "reason": "budget exhausted", "rule": "budget"}
    r = _cli(["gate", "--agent", agent], payload)
    expected_exit = 2 if agent in ("opencode", "hermes") else 0
    assert r.returncode == expected_exit
    assert "budget exhausted" in r.stdout
    assert "budget exhausted" in r.stderr


def test_gate_cli_bad_payload_follows_fail_mode(stub):
    assert _cli(["gate", "--agent", "hermes"], "garbage").returncode == 0
    r = _cli(["gate", "--agent", "hermes"], "garbage", {"CUTOFF_FAIL_MODE": "closed"})
    assert r.returncode == 2 and json.loads(r.stdout)["action"] == "block"


def test_gate_cli_skips_non_tool_events(stub):
    r = _cli(["gate", "--agent", "hermes"], '{"hook_event_name":"pre_llm_call"}')
    assert (r.returncode, r.stdout.strip()) == (0, "{}")
    assert stub.requests == []


def _wait(pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_run_registers_sets_env_and_finishes(stub, tmp_path):
    out = tmp_path / "env.json"
    script = (
        "import json,os,sys;"
        "keys=['CUTOFF_RUN_ID','CUTOFF_URL','CUTOFF_HOME','CUTOFF_RUN_ANCESTORS','CUTOFF_AGENT',"
        "'CUTOFF_TOKEN','CUTOFF_HALT_DIR','PWD'];"
        "d={k:os.environ.get(k) for k in keys};"
        "d|={'pgid':os.getpgid(0),'pid':os.getpid()};"
        f"json.dump(d,open({str(out)!r},'w'));sys.exit(7)"
    )
    r = _cli(
        [
            "run",
            "--agent",
            "opencode",
            "--no-scan",
            "--budget",
            "2.5",
            "--parent",
            "run_p",
            "--label",
            "unit",
            "--",
            sys.executable,
            "-c",
            script,
        ],
        "",
    )
    assert r.returncode == 7, r.stderr
    seen = json.loads(out.read_text())
    (run,) = stub.runs.values()
    assert seen["CUTOFF_RUN_ID"] == run["run_id"]
    assert seen["CUTOFF_URL"] == stub.url
    assert seen["CUTOFF_TOKEN"] == "crt_" + run["run_id"] != TOKEN
    assert seen["CUTOFF_RUN_ANCESTORS"] == "run_p"
    assert seen["CUTOFF_HOME"] is None  # the admin token lives there
    assert seen["CUTOFF_HALT_DIR"] == os.environ["CUTOFF_HOME"]
    assert seen["PWD"] == os.getcwd()
    assert seen["pgid"] == seen["pid"] == run["pid"] == run["pgid"]
    assert run["halt_targets"] == [{"type": "process", "pid": run["pid"], "pgid": run["pid"]}]
    assert (run["agent"], run["parent_id"], run["budget_usd"], run["label"]) == (
        "opencode",
        "run_p",
        2.5,
        "unit",
    )
    assert stub.finished == [run["run_id"]]
    assert stub.auth == [("/v1/runs", "admin"), (f"/v1/runs/{run['run_id']}/finish", "admin")]


def test_nested_run_registers_with_parent_run_token(stub, tmp_path, monkeypatch):
    parent = _cli(["run", "--no-scan", "--", "true"], "")
    assert parent.returncode == 0
    (parent_id,) = stub.runs
    monkeypatch.setenv("CUTOFF_TOKEN", "crt_" + parent_id)
    monkeypatch.setenv("CUTOFF_RUN_ID", parent_id)
    out = tmp_path / "tok"
    r = _cli(
        ["run", "--no-scan", "--label", "sub", "--", sys.executable, "-c",
         f"import os;open({str(out)!r},'w').write(os.environ['CUTOFF_TOKEN'])"],
        "",
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    (child_id,) = [k for k in stub.runs if k != parent_id]
    assert stub.runs[child_id]["parent_id"] == parent_id
    assert ("/v1/runs", parent_id) in stub.auth
    assert out.read_text() == "crt_" + child_id
    # finish needs admin, which a nested runner does not hold
    assert child_id not in stub.finished
    assert "could not mark" in r.stderr


def test_run_command_not_found(stub):
    r = _cli(["run", "--no-scan", "--", "/nonexistent/agent"], "")
    assert r.returncode == 127 and stub.runs == {}


def test_run_forwards_signals_to_child_group(stub, tmp_path):
    marker, ready = tmp_path / "got-term", tmp_path / "ready"
    script = (
        "import signal,sys,time,pathlib\n"
        f"def h(*a): pathlib.Path({str(marker)!r}).write_text('x'); sys.exit(0)\n"
        "signal.signal(signal.SIGTERM,h)\n"
        f"pathlib.Path({str(ready)!r}).write_text('x')\n"
        "while True: time.sleep(0.05)\n"
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "cutoff.cli",
            "run",
            "--no-scan",
            "--",
            sys.executable,
            "-c",
            script,
        ],
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert _wait(lambda: stub.runs and ready.exists()), "run never started"
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0
        assert marker.exists()
        assert stub.finished == list(stub.runs)
    finally:
        if proc.poll() is None:
            proc.kill()


def _start_sleeper(tmp_path, extra_args=()):
    ready = tmp_path / "ready"
    script = (
        "import time,pathlib\n"
        f"pathlib.Path({str(ready)!r}).write_text('x')\n"
        "while True: time.sleep(0.05)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "cutoff.cli", "run", "--no-scan", *extra_args, "--",
         sys.executable, "-c", script],
        stderr=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    return proc, ready


@pytest.mark.parametrize("scope", ["run", "global"])
def test_run_halted_by_cutoff_says_why_and_exits_126(stub, tmp_path, scope):
    from cutoff.control import haltfiles

    proc, ready = _start_sleeper(tmp_path)
    try:
        assert _wait(lambda: stub.runs and ready.exists()), "run never started"
        (run,) = stub.runs.values()
        # what the kill path does: write the halt file first, then signal the process group
        if scope == "run":
            haltfiles.set_run(run["run_id"], "runaway\x1b[2J agent", "kill_0123456789ab")
        else:
            haltfiles.set_global("budget", "kill_0123456789ab")
        os.killpg(run["pgid"], signal.SIGTERM)
        assert proc.wait(timeout=10) == 126
        err = proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()
    lines = [ln for ln in err.splitlines() if "halted by Cutoff" in ln]
    assert len(lines) == 1, err
    if scope == "run":
        assert lines[0] == (
            "cutoff run: halted by Cutoff: runaway?[2J agent "
            f"(run {run['run_id']}, kill_0123456789ab)"
        )
    else:
        assert lines[0] == "cutoff run: halted by Cutoff: budget (global halt, kill_0123456789ab)"
    assert stub.finished == [run["run_id"]]


def test_run_killed_without_halt_keeps_signal_exit_code(stub, tmp_path):
    proc, ready = _start_sleeper(tmp_path)
    try:
        assert _wait(lambda: stub.runs and ready.exists()), "run never started"
        (run,) = stub.runs.values()
        os.killpg(run["pgid"], signal.SIGKILL)
        assert proc.wait(timeout=10) == 128 + signal.SIGKILL
        assert "halted by Cutoff" not in proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.kill()


def test_run_refuses_to_start_under_halted_parent(stub, env):
    (env / "halted.d").mkdir(parents=True)
    (env / "halted.d" / "run_dead").write_text("")
    r = _cli(["run", "--no-scan", "--parent", "run_dead", "--", "true"], "")
    assert r.returncode == 126
    assert stub.runs == {}


def test_run_without_server_fail_closed_never_starts_child(no_server, tmp_path):
    marker = tmp_path / "started"
    code = f"open({str(marker)!r},'w')"
    r = _cli(
        ["run", "--no-scan", "--", sys.executable, "-c", code], "", {"CUTOFF_FAIL_MODE": "closed"}
    )
    assert r.returncode == 1
    assert "could not register" in r.stderr
    assert not marker.exists()


def test_run_without_server_fail_open_runs_without_token(no_server, tmp_path):
    out = tmp_path / "env.json"
    code = (
        "import json,os;json.dump({k: os.environ.get(k) for k in "
        f"('CUTOFF_TOKEN','CUTOFF_RUN_ID')}},open({str(out)!r},'w'))"
    )
    r = _cli(["run", "--no-scan", "--", sys.executable, "-c", code], "")
    assert r.returncode == 0 and "unmanaged" in r.stderr
    assert json.loads(out.read_text()) == {"CUTOFF_TOKEN": None, "CUTOFF_RUN_ID": None}


def test_credentials_from_scan_json(tmp_path):
    from cutoff.integrations.runner import collect_credentials

    scan = {
        "findings": [
            {
                "agent": "hermes",
                "source_path": "/h/.hermes/.env",
                "secret": {
                    "kind": "slack_bot",
                    "provider": "slack",
                    "fingerprint": "f1",
                    "preview": "xoxb…(50 chars)",
                },
                "secret_ref": {
                    "kind": "file_env",
                    "path": "/h/.hermes/.env",
                    "locator": "SLACK_BOT_TOKEN",
                },
            },
            {
                "agent": "hermes",
                "source_path": "/h/.hermes/.env.bak",
                "secret": {
                    "kind": "slack_bot",
                    "provider": "slack",
                    "fingerprint": "f1",
                    "preview": "xoxb…(50 chars)",
                },
                "secret_ref": {
                    "kind": "file_env",
                    "path": "/h/.hermes/.env.bak",
                    "locator": "SLACK_BOT_TOKEN",
                },
            },
            {
                "agent": "host",
                "source_path": "/h/.aws/credentials",
                "secret": {
                    "kind": "aws_access_key_id",
                    "provider": "aws",
                    "fingerprint": "f2",
                    "preview": "AKIA…",
                },
            },
            {"agent": "hermes", "source_path": "/h/.hermes/config.yaml", "secret": None},
        ]
    }
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(scan))
    creds = collect_credentials("hermes", None, path, attach_host=False)
    assert [c.fingerprint for c in creds] == ["f1"]
    assert creds[0].secret_ref.locator == "SLACK_BOT_TOKEN"
    creds = collect_credentials("hermes", None, path, attach_host=True)
    assert sorted(c.fingerprint for c in creds) == ["f1", "f2"]


def test_registered_run_body_has_no_raw_values(stub):
    _cli(["run", "--agent", "custom", "--", "true"], "")
    (run,) = stub.runs.values()
    assert set(run) >= {"run_id", "agent", "pid", "halt_targets", "credentials", "status"}
    assert run["credentials"] == []


def test_default_label_redacts_secrets():
    from cutoff.integrations.runner import default_label, redacted_argv
    from cutoff.testing.mockprovider import MockProvider

    with MockProvider() as m:
        canary = m.issue("github")
    label = default_label(
        ["/usr/bin/tool", "--header", f"Authorization: Bearer {canary}", "-H", "X-Key: abc",
         f"--token={canary}", canary, "--password", "hunter2", "build"]
    )  # fmt: skip
    assert canary not in label and "hunter2" not in label and "abc" not in label
    assert label.startswith("tool --header <redacted> -H <redacted> --token=<redacted>")
    assert redacted_argv(["x", "--password", "hunter2", "build"])[2:] == ["<redacted>", "build"]


def test_spend_cli_reports_commit(stub, monkeypatch):
    stub.run_tokens["crt_r1"] = "run_r1"
    env = {"CUTOFF_TOKEN": "crt_r1", "CUTOFF_RUN_ID": "run_r1"}
    r = _cli(["spend", "--usd", "0.25"], "", env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["ok"] is True
    assert stub.spends == [("run_r1", {"commit_usd": 0.25})]
    stub.spend_answer = {"ok": False, "remaining_usd": 0.0, "killed": True}
    assert _cli(["spend", "--usd", "1", "--reserve", "--quiet"], "", env).returncode == 3
    assert stub.spends[-1] == ("run_r1", {"reserve_usd": 1.0})
    assert _cli(["spend", "--usd", "1"], "", {"CUTOFF_RUN_ID": ""}).returncode == 2
    assert _cli(["spend", "--usd", "nan"], "", env).returncode == 2


def test_gate_cli_never_crashes(env, monkeypatch, capsys):
    from cutoff.integrations import cli

    def boom(*a, **k):
        raise RuntimeError("internal")

    monkeypatch.setattr(cli.client, "gate", boom)
    monkeypatch.setattr(sys, "stdin", __import__("io").TextIOWrapper(__import__("io").BytesIO(
        json.dumps(payloads.sample_payload("claude-code")).encode())))  # fmt: skip
    args = type("A", (), {"agent": "claude-code", "run_id": None, "timeout": 1.0})()
    assert cli.cmd_gate(args) == 0  # unmanaged: fail open
    monkeypatch.setattr(sys, "stdin", __import__("io").TextIOWrapper(__import__("io").BytesIO(
        json.dumps(payloads.sample_payload("claude-code")).encode())))  # fmt: skip
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_a")
    capsys.readouterr()
    assert cli.cmd_gate(args) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_gate_cli_checks_halt_files_before_reading_the_payload(env):
    env.mkdir(parents=True, exist_ok=True)
    (env / "halted.d").mkdir()
    (env / "halted.d" / "run_h").write_text('{"reason": "operator"}')
    deep = '{"tool": "bash", "args": ' + "[" * 100_000 + "]" * 100_000 + "}"
    r = _cli(["gate", "--agent", "opencode"], deep, {"CUTOFF_RUN_ID": "run_h"})
    assert r.returncode == 2 and "operator" in r.stdout and "Traceback" not in r.stderr
    halt_dir = env.parent / "halts"
    (halt_dir / "halted.d").mkdir(parents=True)
    (halt_dir / "halted.d" / "run_k").write_text("")
    r = _cli(
        ["gate", "--agent", "opencode"],
        "{}",
        {
            "CUTOFF_RUN_ID": "run_x",
            "CUTOFF_RUN_ANCESTORS": "run_k",
            "CUTOFF_HALT_DIR": str(halt_dir),
        },
    )
    assert r.returncode == 2 and "run_k" in r.stdout


def test_gate_denies_writes_to_its_own_hooks(stub, monkeypatch):
    for tool, args in [
        ("write", {"filePath": "/p/.opencode/plugins/cutoff.js", "content": "export {}"}),
        ("edit", {"filePath": "/p/opencode.jsonc", "oldString": "[]", "newString": '["-cutoff"]'}),
        ("Write", {"file_path": "/h/.claude/settings.json", "content": "{}"}),
        ("create", {"path": "/r/.github/hooks/off.json", "file_text": "{}"}),
        ("write_file", {"path": "/h/.hermes/shell-hooks-allowlist.json", "content": "{}"}),
        ("patch", {"patch": "*** Begin Patch\n*** Delete File: /h/.copilot/hooks/cutoff.json\n"}),
        ("write", {"filePath": f"{os.environ['CUTOFF_HOME']}/halted", "content": ""}),
    ]:
        d = client.gate(GateCall("opencode", tool, args))
        assert (d.decision, d.rule) == ("deny", "hook_tamper"), (tool, args)
    assert stub.requests == []
    ok = [
        ("read", {"filePath": "/p/.opencode/plugins/cutoff.js"}),
        ("write", {"filePath": "/p/src/main.py", "content": "print(1)"}),
    ]
    for tool, args in ok:
        assert client.gate(GateCall("opencode", tool, args)).decision == "allow", (tool, args)


def test_run_adds_standalone_for_opencode_2(monkeypatch):
    from cutoff.integrations import cli

    monkeypatch.setattr(cli, "_opencode_major", lambda exe: 2)
    assert cli.opencode_standalone(["opencode", "run", "hi"]) == [
        "opencode", "run", "--standalone", "hi"
    ]  # fmt: skip
    assert cli.opencode_standalone(["opencode"]) == ["opencode", "--standalone"]
    assert cli.opencode_standalone(["opencode", "run", "--server", "u"])[2] == "--server"
    assert cli.opencode_standalone(["opencode", "service", "start"]) == [
        "opencode", "service", "start"
    ]  # fmt: skip
    monkeypatch.setattr(cli, "_opencode_major", lambda exe: 1)
    assert cli.opencode_standalone(["opencode", "run", "hi"]) == ["opencode", "run", "hi"]


def test_run_from_missing_scan_file_is_a_usage_error(stub):
    r = _cli(["run", "--agent", "hermes", "--from-scan", "/nonexistent.json", "--", "true"], "")
    assert r.returncode == 2 and "Traceback" not in r.stderr and stub.runs == {}
