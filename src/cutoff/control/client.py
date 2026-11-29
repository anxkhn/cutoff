"""Client for the control plane API, with an in-process fallback when the server is down.

Before the first call that carries a token, the client checks that the server knows that
token (``GET /healthz?nonce=N`` must return an HMAC of the nonce keyed by it), so a process
that grabbed the port first never receives the admin token.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sys
import threading
from typing import Any
from urllib.parse import quote

from cutoff import config, http
from cutoff.control import haltfiles


class ServerError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class UnverifiedServer(ServerError):
    """The server at the URL could not prove it holds our token."""


_verified: set[tuple[str, str]] = set()
_verified_lock = threading.Lock()


def _proof(key: bytes, nonce: str) -> str:
    return hmac.new(key, ("cutoff-healthz:" + nonce).encode(), hashlib.sha256).hexdigest()


def verify_server(url: str, token: str, run_id: str | None = None, timeout: float = 2.0) -> bool:
    """True when the server at ``url`` proves it knows ``token``: for the admin token,
    ``proof == HMAC(token, "cutoff-healthz:" + nonce)``; for a run token (``crt_...``),
    ``proof_run == HMAC(hex(sha256(token)), ...)`` for ``run_id`` (default
    ``$CUTOFF_RUN_ID``). The answer is cached for the life of the process."""
    url = url.rstrip("/")
    key = (url, hashlib.sha256(token.encode()).hexdigest())
    with _verified_lock:
        if key in _verified:
            return True
    nonce = secrets.token_hex(16)
    run_token = token.startswith("crt_")
    path = f"/healthz?nonce={nonce}"
    if run_token:
        run_id = run_id or os.environ.get("CUTOFF_RUN_ID") or ""
        if not run_id:
            return False
        path += f"&run_id={quote(run_id, safe='')}"
    r = http.request("GET", url + path, timeout=timeout)
    data = r.json() if r.status == 200 else None
    if not isinstance(data, dict):
        return False
    if run_token:
        got, want = data.get("proof_run"), _proof(key[1].encode(), nonce)
    else:
        got, want = data.get("proof"), _proof(token.encode(), nonce)
    if not isinstance(got, str) or not hmac.compare_digest(got, want):
        return False
    with _verified_lock:
        _verified.add(key)
    return True


class Client:
    def __init__(self, url: str | None = None, token: str | None = None, timeout: float = 10.0):
        self.url = (url or config.server_url()).rstrip("/")
        self._token = token
        self.timeout = timeout

    @property
    def token(self) -> str:
        if self._token is None:
            self._token = config.api_token()
        return self._token

    def up(self, timeout: float = 1.0) -> bool:
        """True when a server answers on the URL and proves it holds our token. When something
        answers but cannot prove it, warn and report the server as down."""
        r = http.request("GET", f"{self.url}/healthz", timeout=timeout)
        if r.status != 200 or not isinstance(r.json(), dict) or r.json().get("ok") is not True:
            return False
        if verify_server(self.url, self.token, timeout=max(timeout, 2.0)):
            return True
        print(
            f"cutoff: warning: the server at {self.url} did not prove it holds this token "
            "(wrong token, or another process on the port); not sending it",
            file=sys.stderr,
        )
        return False

    def call(self, method: str, path: str, body: Any = None, timeout: float | None = None) -> Any:
        if not verify_server(self.url, self.token):
            r = http.request("GET", f"{self.url}/healthz", timeout=2.0)
            if r.status == 0:
                raise ConnectionError(r.error or "server unreachable")
            raise UnverifiedServer(
                401,
                f"the server at {self.url} did not prove it holds this token (wrong token, or "
                "another process on the port); the token was not sent",
            )
        r = http.request(
            method,
            f"{self.url}{path}",
            headers={"Authorization": f"Bearer {self.token}"},
            json_body=body if method == "POST" else None,
            timeout=timeout or self.timeout,
        )
        if r.status == 0:
            raise ConnectionError(r.error or "server unreachable")
        data = r.json()
        if r.status != 200:
            msg = data.get("error") if isinstance(data, dict) else r.text[:200]
            raise ServerError(r.status, msg or f"HTTP {r.status}")
        return data

    def _obj(self, data: Any, *keys: str) -> dict[str, Any]:
        if not isinstance(data, dict) or any(k not in data for k in keys):
            raise ServerError(502, "unexpected response from the control plane")
        return data

    def register(self, run: dict[str, Any]) -> str:
        return self.create_run(run)["run_id"]

    def create_run(self, run: dict[str, Any]) -> dict[str, str]:
        """``{"run_id", "run_token"}``. Hand the run token, not the admin token, to the agent."""
        return self.call("POST", "/v1/runs", run)

    def runs(self, status: str | None = None) -> list[dict[str, Any]]:
        data = self.call("GET", "/v1/runs" + (f"?status={status}" if status else ""))
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise ServerError(502, "unexpected response from the control plane")
        return data

    def run(self, run_id: str) -> dict[str, Any]:
        return self.call("GET", f"/v1/runs/{run_id}")

    def finish(self, run_id: str) -> dict[str, Any]:
        return self.call("POST", f"/v1/runs/{run_id}/finish", {})

    def gate(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.call("POST", "/v1/gate", payload, timeout=5.0)

    def spend(self, run_id: str, **amounts: float) -> dict[str, Any]:
        return self.call("POST", f"/v1/runs/{run_id}/spend", amounts, timeout=120.0)

    def kill(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._obj(self.call("POST", "/v1/kill", body, timeout=300.0), "kill_id")

    def kill_report(self, kill_id: str) -> dict[str, Any]:
        return self.call("GET", f"/v1/kills/{kill_id}")

    def drill(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._obj(self.call("POST", "/v1/drills", body, timeout=300.0), "kill_id")

    def resume(self) -> dict[str, Any]:
        return self._obj(self.call("POST", "/v1/resume", {}), "cleared")

    def status(self) -> dict[str, Any]:
        return self._obj(self.call("GET", "/v1/status"), "runs", "global_halt")


def gate_with_fallback(payload: dict[str, Any], client: Client | None = None) -> dict[str, Any]:
    """Ask the server; when it is unreachable, deny if a matching halt file exists, otherwise
    follow CUTOFF_FAIL_MODE (open by default, with a warning on stderr)."""
    client = client or Client()
    try:
        return client.gate(payload)
    except (ConnectionError, ServerError) as e:
        err = str(e)
    reason = haltfiles.check(payload.get("run_id"))
    if reason:
        return {"decision": "deny", "reason": f"{reason} (server unreachable)", "rule": "halt"}
    if os.environ.get("CUTOFF_FAIL_MODE", "open").lower() == "closed":
        return {
            "decision": "deny",
            "reason": f"control plane unreachable ({err}); fail closed",
            "rule": "fail_closed",
        }
    print(f"cutoff: control plane unreachable ({err}); failing open", file=sys.stderr)
    return {
        "decision": "allow",
        "reason": "control plane unreachable; fail open",
        "rule": "fail_open",
    }
