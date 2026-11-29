"""Shared helpers for the red-team QA tests (no tests here).

The attacker model: an agent started under `cutoff run` that holds only its run token, its own
environment and filesystem, as the same OS user."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from cutoff import config, http
from cutoff.control.plane import ControlPlane
from cutoff.control.server import make_server, start_in_thread
from tests.test_control_support import cutoff_env, mock, procs  # noqa: F401


class Api:
    def __init__(self, srv):
        self.srv = srv
        self.url = srv.url
        self.plane: ControlPlane = srv.plane
        self.admin = config.api_token()

    def call(
        self,
        token: str | None,
        method: str,
        path: str,
        body: Any = None,
        *,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, Any]:
        h = dict(headers or {})
        if token is not None:
            h.setdefault("Authorization", f"Bearer {token}")
        if raw is not None:
            h.setdefault("Content-Type", "application/json")
            r = http.request(method, self.url + path, headers=h, data=raw, timeout=timeout)
        else:
            r = http.request(method, self.url + path, headers=h, json_body=body, timeout=timeout)
        return r.status, r.json()

    def run(self, **fields: Any) -> tuple[str, str]:
        """Register a top-level run as the operator. Returns (run_id, run_token)."""
        status, body = self.call(self.admin, "POST", "/v1/runs", {"agent": "opencode", **fields})
        assert status == 200, body
        return body["run_id"], body["run_token"]

    def child(self, token: str, parent: str, **fields: Any) -> tuple[int, Any]:
        """Register a child as the attacker holding ``token``."""
        return self.call(
            token, "POST", "/v1/runs", {"agent": "opencode", "parent_id": parent, **fields}
        )

    def trip(self, child_id: str, child_token: str, timeout: float = 10.0) -> tuple[int, Any]:
        """Make the server kill ``child_id``'s tree by overspending its tiny budget."""
        return self.call(
            child_token, "POST", f"/v1/runs/{child_id}/spend", {"reserve_usd": 1.0}, timeout=timeout
        )


@pytest.fixture
def api(cutoff_env, mock, monkeypatch):  # noqa: F811
    srv = make_server(port=0, plane=ControlPlane(probe_timeout=1, halt_timeout=3))
    start_in_thread(srv)
    monkeypatch.setenv("CUTOFF_URL", srv.url)
    yield Api(srv)
    srv.shutdown()
    srv.server_close()


class Capture:
    """Loopback HTTP server that records every request (method, path, headers, body)."""

    def __init__(self):
        self.requests: list[dict[str, Any]] = []
        cap = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                cap.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": body,
                    }
                )
                data = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = _any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def capture():
    c = Capture()
    yield c
    c.close()


def gate_cli(agent: str, payload: Any, env: dict[str, str], timeout: float = 15.0):
    """Run `cutoff gate --agent AGENT` the way a hook does: payload on stdin."""
    data = payload if isinstance(payload, (bytes, str)) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, "-m", "cutoff.cli", "gate", "--agent", agent],
        input=data if isinstance(data, bytes) else data.encode(),
        capture_output=True,
        env=env,
        timeout=timeout,
    )


def hook_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CUTOFF_")}
    env["CUTOFF_HOME"] = os.environ["CUTOFF_HOME"]
    env["CUTOFF_URL"] = os.environ["CUTOFF_URL"]
    env.update(extra)
    return env
