"""Local HTTP API for the control plane (stdlib ThreadingHTTPServer, bearer auth).

``GET /healthz?nonce=N`` lets a client check it is talking to the real control plane before it
sends a token: the answer carries ``proof = hex(HMAC-SHA256(admin_token, "cutoff-healthz:" +
N))``, and with ``&run_id=R`` also ``proof_run``, keyed by the hex sha256 of R's run token.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cutoff import config
from cutoff.control.plane import (
    BadRequest,
    Conflict,
    ControlPlane,
    Forbidden,
    NotFound,
    run_dict,
)
from cutoff.models import json_depth_exceeds

MAX_BODY = 1 << 20
MAX_JSON_DEPTH = 128
ADMIN = "admin"
HEALTHZ_PREFIX = "cutoff-healthz:"
MAX_NONCE = 256


def healthz_proof(key: str | bytes, nonce: str) -> str:
    k = key.encode() if isinstance(key, str) else key
    return hmac.new(k, (HEALTHZ_PREFIX + nonce).encode(), hashlib.sha256).hexdigest()


ROUTES: list[tuple[str, re.Pattern[str], str]] = [
    ("GET", re.compile(r"^/healthz$"), "healthz"),
    ("POST", re.compile(r"^/v1/runs$"), "create_run"),
    ("GET", re.compile(r"^/v1/runs$"), "list_runs"),
    ("GET", re.compile(r"^/v1/runs/(?P<id>[^/]+)$"), "get_run"),
    ("POST", re.compile(r"^/v1/runs/(?P<id>[^/]+)/finish$"), "finish_run"),
    ("POST", re.compile(r"^/v1/runs/(?P<id>[^/]+)/spend$"), "spend"),
    ("POST", re.compile(r"^/v1/gate$"), "gate"),
    ("POST", re.compile(r"^/v1/kill$"), "kill"),
    ("GET", re.compile(r"^/v1/kills/(?P<id>[^/]+)$"), "get_kill"),
    ("POST", re.compile(r"^/v1/drills$"), "drill"),
    ("POST", re.compile(r"^/v1/resume$"), "resume"),
    ("GET", re.compile(r"^/v1/status$"), "status"),
]


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def route(method: str, path: str) -> tuple[str, dict[str, str]]:
    for m, pat, name in ROUTES:
        match = pat.match(path)
        if match and m == method:
            return name, match.groupdict()
    if any(p.match(path) for _, p, _ in ROUTES):
        raise ApiError(405, "method not allowed")
    raise ApiError(404, "not found")


class Handler(BaseHTTPRequestHandler):
    server: CutoffServer
    protocol_version = "HTTP/1.1"
    server_version = "cutoff"
    sys_version = ""
    timeout = 30  # idle or slow clients cannot pin a thread forever

    def log_message(self, format: str, *args: Any) -> None:
        if self.server.verbose:
            sys.stderr.write(f"cutoff serve: {self.command} {urlsplit(self.path).path}\n")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _send(self, status: int, payload: Any) -> None:
        data = json.dumps(payload).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:  # the client went away (timeout, reset); nothing left to tell it
            self.close_connection = True

    def _body(self) -> dict[str, Any]:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError as e:
            raise ApiError(400, "bad Content-Length") from e
        if n < 0:
            raise ApiError(400, "bad Content-Length")
        if n > MAX_BODY:
            raise ApiError(413, "body too large")
        raw = self.rfile.read(n) if n else b""
        if not raw.strip():
            return {}
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError) as e:
            raise ApiError(400, "body is not valid JSON") from e
        if not isinstance(body, dict):
            raise ApiError(400, "body must be a JSON object")
        if json_depth_exceeds(body, MAX_JSON_DEPTH):
            raise ApiError(400, f"body nests deeper than {MAX_JSON_DEPTH} levels")
        return body

    def _principal(self) -> str | None:
        """ "admin" for the admin token, the run id for a run token, else None."""
        got = self.headers.get("Authorization") or ""
        if not got.startswith("Bearer "):
            return None
        token = got[len("Bearer ") :].strip()
        if hmac.compare_digest(token.encode(), self.server.token.encode()):
            return ADMIN
        return self.plane.run_for_token(token)

    def _check_run_scope(self, run_id: str, name: str, params: dict, body: dict) -> None:
        """A run token may gate, spend on and read its own run, register children, and
        finish runs strictly below it once their processes have exited."""
        if name == "gate":
            return
        if name in ("spend", "get_run") and params.get("id") == run_id:
            return
        if name == "create_run" and body.get("parent_id") == run_id:
            return
        if name == "finish_run" and params.get("id") != run_id:
            target = params.get("id", "")
            if run_id in self.plane.store.ancestors(target):
                if self.plane.processes_running(target):
                    raise ApiError(409, "run still has live processes; it cannot be finished")
                return
        raise ApiError(403, "run token is not allowed to call this route")

    def _dispatch(self, method: str) -> None:
        url = urlsplit(self.path)
        try:
            name, params = route(method, url.path)
            principal = None
            if name != "healthz":
                principal = self._principal()
                if principal is None:
                    raise ApiError(401, "missing or invalid bearer token")
            body = self._body() if method == "POST" else {}
            if principal not in (None, ADMIN):
                self._check_run_scope(principal, name, params, body)
            self.principal = principal
            query = {k: v[-1] for k, v in parse_qs(url.query).items()}
            result = getattr(self, "h_" + name)(params, body, query)
            self._send(200, result)
        except ApiError as e:
            self._send(e.status, {"error": str(e)})
        except NotFound as e:
            self._send(404, {"error": str(e)})
        except Forbidden as e:
            self._send(403, {"error": str(e)})
        except Conflict as e:
            self._send(409, {"error": str(e)})
        except (BadRequest, ValueError) as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            sys.stderr.write(f"cutoff serve: internal error {type(e).__name__}\n")
            self._send(500, {"error": f"internal error ({type(e).__name__})"})

    @property
    def plane(self) -> ControlPlane:
        return self.server.plane

    def h_healthz(self, p, b, q):
        nonce = q.get("nonce")
        if not nonce:
            return {"ok": True}
        if len(nonce) > MAX_NONCE:
            raise ApiError(400, "nonce too long")
        out = {"ok": True, "proof": healthz_proof(self.server.token, nonce)}
        run_id = q.get("run_id")
        if run_id:
            th = self.plane.store.token_hash_for(run_id)
            if th:
                out["proof_run"] = healthz_proof(th, nonce)
        return out

    def h_create_run(self, p, b, q):
        caller = None if self.principal == ADMIN else self.principal
        run_id, token = self.plane.register_with_token(b, caller=caller)
        return {"run_id": run_id, "run_token": token}

    def h_list_runs(self, p, b, q):
        return [run_dict(r) for r in self.plane.list_runs(q.get("status"))]

    def h_get_run(self, p, b, q):
        return run_dict(self.plane.get_run(p["id"]))

    def h_finish_run(self, p, b, q):
        self.plane.finish(p["id"])
        return {"ok": True}

    def h_spend(self, p, b, q):
        return self.plane.spend(p["id"], b)

    def h_gate(self, p, b, q):
        scope = None if self.principal == ADMIN else self.principal
        return self.plane.gate(b, scope_run=scope)

    def h_kill(self, p, b, q):
        return self.plane.kill(b)

    def h_get_kill(self, p, b, q):
        return self.plane.get_kill(p["id"])

    def h_drill(self, p, b, q):
        return self.plane.drill(b)

    def h_resume(self, p, b, q):
        return self.plane.resume()

    def h_status(self, p, b, q):
        return self.plane.status()


class CutoffServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 1024  # bursts of hook calls must queue, not get ECONNRESET

    def __init__(
        self, addr: tuple[str, int], plane: ControlPlane, token: str, verbose: bool = False
    ):
        super().__init__(addr, Handler)
        self.plane = plane
        self.token = token
        self.verbose = verbose

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


def make_server(
    port: int = config.DEFAULT_PORT,
    host: str = "127.0.0.1",
    plane: ControlPlane | None = None,
    token: str | None = None,
    verbose: bool = False,
) -> CutoffServer:
    return CutoffServer((host, port), plane or ControlPlane(), token or config.api_token(), verbose)


def start_in_thread(server: CutoffServer) -> threading.Thread:
    t = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.1},
        name="cutoff-server",
        daemon=True,
    )
    t.start()
    return t


def serve(port: int = config.DEFAULT_PORT, host: str = "127.0.0.1", verbose: bool = False) -> int:
    server = make_server(port, host, verbose=verbose)

    def stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(f"cutoff control plane listening on {server.url} (home {config.home()})", flush=True)
    print(f"token file: {config.home() / 'token'}", flush=True)
    if server.url.rstrip("/") != config.server_url().rstrip("/"):
        print(
            f"clients look for {config.server_url()}; in each shell that runs cutoff or an "
            f"agent, export CUTOFF_URL={server.url}",
            flush=True,
        )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0
