"""Shared helpers for the robustness QA tests (no tests here)."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from cutoff.testing.mockprovider import MockProvider, _Handler

REPO = Path(__file__).resolve().parents[1]


class _FaultyHandler(_Handler):
    def _dispatch(self, method: str) -> None:
        action = self.mock.next_fault(method, self.path)
        if action is None:
            return super()._dispatch(method)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if action.startswith("sleep:"):
            time.sleep(float(action.split(":", 1)[1]))
            return self._json(504, {"error": "slow"})
        if action == "429":
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Type", "application/json")
            body = b'{"message": "rate limited"}'
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None
        return self._json(int(action), {"error": "injected"})


class FaultyMock(MockProvider):
    """MockProvider that answers selected requests with injected failures.

    ``fail(method, path_part, actions)`` queues actions ("500", "429", "503",
    "sleep:<seconds>") for requests whose path contains ``path_part``; each request
    consumes one action, then requests behave normally again. ``always=True`` repeats
    the last action forever."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self._faults: list[tuple[str, str, list[str], bool]] = []
        self._flock = threading.Lock()

    def fail(self, method: str, path_part: str, actions: list[str], always: bool = False):
        with self._flock:
            self._faults.append((method, path_part, list(actions), always))

    def next_fault(self, method: str, path: str) -> str | None:
        with self._flock:
            for m, part, actions, always in self._faults:
                if m == method and part in path and actions:
                    return actions[0] if always and len(actions) == 1 else actions.pop(0)
        return None

    def start(self) -> None:
        from http.server import ThreadingHTTPServer

        handler = type("Handler", (_FaultyHandler,), {"mock": self})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()


def run_py(code: str, timeout: float, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a Python snippet in a fresh interpreter with this repo's src on the path.
    Raises subprocess.TimeoutExpired (the child is killed) when it does not finish."""
    full_env = {**os.environ, "PYTHONPATH": str(REPO / "src"), **(env or {})}
    return subprocess.run(
        [sys.executable, "-c", code],
        env=full_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
