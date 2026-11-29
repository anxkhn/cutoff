from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cutoff.halt.base import get
from tests.test_control_support import free_port


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        self.server.calls.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        status, payload = self.server.reply(self.path)
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    srv.calls = []
    srv.reply = lambda path: (200, True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _url(srv) -> str:
    return f"http://127.0.0.1:{srv.server_address[1]}"


def test_opencode_abort_route(fake_server, monkeypatch):
    monkeypatch.setenv("CUTOFF_HALT_TEST_OC_PASSWORD", "pw-123")
    target = {
        "type": "opencode",
        "url": _url(fake_server),
        "session_id": "ses_abc",
        "directory": "/work/my project",
        "password_env": "CUTOFF_HALT_TEST_OC_PASSWORD",
    }
    res = get("opencode").halt(target)
    assert res.ok and res.detail == "session aborted"
    path, headers, _ = fake_server.calls[0]
    assert path == "/session/ses_abc/abort"
    assert headers["x-opencode-directory"] == "%2Fwork%2Fmy%20project"
    assert headers["authorization"] == "Basic " + base64.b64encode(b"opencode:pw-123").decode()
    assert "pw-123" not in json.dumps(res.target)


def test_opencode_idempotent(fake_server):
    target = {"type": "opencode", "url": _url(fake_server), "session_id": "ses_x"}
    fake_server.reply = lambda path: (200, False)
    assert get("opencode").halt(target).ok
    fake_server.reply = lambda path: (404, {"error": "not found"})
    assert get("opencode").halt(target).ok
    fake_server.reply = lambda path: (500, {"error": "boom"})
    assert not get("opencode").halt(target).ok


def test_opencode_unreachable():
    target = {"type": "opencode", "url": f"http://127.0.0.1:{free_port()}", "session_id": "s"}
    res = get("opencode").halt(target, timeout=2)
    assert not res.ok and "unreachable" in res.detail


def test_http_webhook(fake_server, monkeypatch):
    monkeypatch.setenv("CUTOFF_HALT_TEST_HOOK_TOKEN", "tok-xyz")
    target = {
        "type": "http",
        "url": _url(fake_server) + "/stop",
        "token_env": "CUTOFF_HALT_TEST_HOOK_TOKEN",
    }
    res = get("http").halt(target)
    assert res.ok
    path, headers, body = fake_server.calls[0]
    assert path == "/stop"
    assert headers["authorization"] == "Bearer tok-xyz"
    assert json.loads(body)["action"] == "halt"
    fake_server.reply = lambda path: (503, {})
    assert not get("http").halt(target).ok
    assert not get("http").halt({"type": "http", "url": "file:///etc/passwd"}).ok


@pytest.mark.parametrize("kind,key", [("http", "token_env"), ("opencode", "password_env")])
def test_secret_env_must_be_a_cutoff_halt_variable(fake_server, monkeypatch, kind, key):
    monkeypatch.setenv("SOME_ADMIN_KEY", "server-only-secret")
    target = {"type": kind, "url": _url(fake_server), "session_id": "s", key: "SOME_ADMIN_KEY"}
    res = get(kind).halt(target)
    assert not res.ok and "CUTOFF_HALT_" in res.detail
    assert not fake_server.calls
