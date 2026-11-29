"""Client side of the control plane API used by hooks, `cutoff run` and `cutoff spend`.

The gate checks halt files first (``$CUTOFF_HALT_DIR/halted`` and
``$CUTOFF_HALT_DIR/halted.d/<run_id>`` for the run and each ancestor; the directory defaults to
``$CUTOFF_HOME``), then asks the server. A token is only sent to a server that proved it knows
that token (``verify_server``). When the server cannot answer, the gate follows
``CUTOFF_FAIL_MODE``: ``closed`` by default for managed runs (``CUTOFF_RUN_ID`` set), ``open``
with a warning on stderr otherwise.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any

from cutoff import config, http
from cutoff.integrations.payloads import Decision, GateCall
from cutoff.integrations.tamper import tamper_reason

ENV_RUN_ID = "CUTOFF_RUN_ID"
ENV_ANCESTORS = "CUTOFF_RUN_ANCESTORS"
ENV_FAIL_MODE = "CUTOFF_FAIL_MODE"
ENV_HALT_DIR = "CUTOFF_HALT_DIR"
DECISIONS = ("allow", "deny", "ask")
MAX_GATE_BODY = (1 << 20) - 4096
TRUNCATED_ARGS = 64 * 1024
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_IDENTITY = "identity check failed"
_verified: set[tuple[str, str]] = set()


def halt_dir() -> Path:
    """Where the control plane mirrors halt state. Never created here: hooks only read it."""
    d = os.environ.get(ENV_HALT_DIR) or os.environ.get("CUTOFF_HOME")
    return Path(d).expanduser() if d else Path.home() / ".cutoff"


def run_chain(run_id: str | None = None) -> list[str]:
    """The run id and its ancestors, from the arguments and the environment `cutoff run` set."""
    chain: list[str] = []
    for rid in [run_id or os.environ.get(ENV_RUN_ID, "")] + os.environ.get(ENV_ANCESTORS, "").split(
        ":"
    ):
        if rid and _RUN_ID_RE.match(rid) and rid not in (".", "..") and rid not in chain:
            chain.append(rid)
    return chain


def _halt_file(path: Path) -> dict[str, Any] | None:
    """The halt record at ``path``, or None when there is none. A file that exists but cannot be
    read still counts as a halt; a directory we may not search tells us nothing."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return {"reason": "halted"}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            data = json.loads(fh.read(4096) or b"null")
    except (OSError, ValueError):
        return {"reason": "halted (halt file unreadable)"}
    return data if isinstance(data, dict) else {"reason": "halted"}


def halt_record(chain: list[str]) -> dict[str, Any] | None:
    """The halt file record (``reason``, ``kill_id``, ``ts``) for a global halt or a halt on
    the run or any ancestor, plus ``scope`` ("global" or the run id). None when not halted."""
    d = halt_dir()
    g = _halt_file(d / "halted")
    if g is not None:
        return {**g, "scope": "global"}
    for rid in chain:
        r = _halt_file(d / "halted.d" / rid)
        if r is not None:
            return {**r, "scope": rid}
    return None


def halt_file_reason(chain: list[str]) -> str | None:
    """Global halt or a halt on the run or any ancestor, from the control plane's halt files."""
    rec = halt_record(chain)
    if rec is None:
        return None
    if rec["scope"] == "global":
        return f"global halt: {rec.get('reason') or 'halted'}"
    return f"run {rec['scope']} halted: {rec.get('reason') or 'halted'}"


def fail_mode(managed: bool | None = None) -> str:
    """``CUTOFF_FAIL_MODE`` when set (an unknown value means closed). Unset: closed for a
    managed run (a run id is known), open otherwise."""
    raw = os.environ.get(ENV_FAIL_MODE, "").strip().lower()
    if not raw:
        if managed is None:
            managed = bool(run_chain())
        return "closed" if managed else "open"
    return raw if raw in ("open", "closed") else "closed"


def _fail(detail: str, managed: bool) -> Decision:
    if fail_mode(managed) == "closed":
        return Decision("deny", detail, source="fail-closed")
    print(f"cutoff: warning: {detail}; allowing because {ENV_FAIL_MODE}=open", file=sys.stderr)
    return Decision("allow", "control plane unavailable, fail open", source="fail-open")


def _problem(r: http.Response) -> str:
    if r.status == 0:
        err = r.error or "no answer"
        if err.startswith(_IDENTITY):
            return f"control plane not trusted ({err})"
        return f"control plane unreachable ({err})"
    return f"control plane refused the call (HTTP {r.status})"


def _proofs(token: str, nonce: str) -> tuple[str, str]:
    msg = f"cutoff-healthz:{nonce}".encode()
    admin = hmac.new(token.encode(), msg, hashlib.sha256).hexdigest()
    run_key = hashlib.sha256(token.encode()).hexdigest().encode()
    return admin, hmac.new(run_key, msg, hashlib.sha256).hexdigest()


def _verify_local(url: str, token: str, timeout: float) -> bool:
    """Same contract as ``cutoff.control.client.verify_server``, for when it is unavailable."""
    nonce = secrets.token_hex(16)
    query = f"nonce={nonce}"
    if token.startswith("crt_"):
        run_id = os.environ.get(ENV_RUN_ID, "")
        if not _RUN_ID_RE.match(run_id):
            return False
        query += f"&run_id={run_id}"
    r = http.request("GET", f"{url}/healthz?{query}", timeout=timeout)
    data = r.json() if r.status == 200 else None
    if not isinstance(data, dict):
        return False
    admin, run = _proofs(token, nonce)
    got, want = (
        (data.get("proof_run"), run) if token.startswith("crt_") else (data.get("proof"), admin)
    )
    return isinstance(got, str) and hmac.compare_digest(got.encode(), want.encode())


def verify(url: str, token: str, timeout: float = 3.0) -> tuple[bool, str]:
    """Check that the server at ``url`` knows ``token`` (``GET /healthz?nonce=``, HMAC proof)
    before the token is sent to it. Returns ``(ok, error)``; successes are cached."""
    if (url, token) in _verified:
        return True, ""
    try:
        from cutoff.control.client import verify_server
    except ImportError:
        verify_server = None
    try:
        if verify_server is None:
            ok = _verify_local(url, token, timeout)
        else:
            ok = bool(verify_server(url, token, timeout=timeout))
    except Exception:
        ok = False
    if ok:
        _verified.add((url, token))
        return True, ""
    r = http.request("GET", f"{url}/healthz", timeout=timeout)
    if r.status == 0:
        return False, r.error or "no answer"
    return False, f"{_IDENTITY}: the server at {url} did not prove it knows the token"


def api(method: str, path: str, body: Any = None, timeout: float = 5.0) -> http.Response:
    url = config.server_url().rstrip("/")
    token = config.api_token()
    ok, err = verify(url, token, min(timeout, 3.0))
    if not ok:
        return http.Response(0, b"", {}, error=err)
    headers = {"Authorization": f"Bearer {token}"}
    return http.request(method, url + path, headers=headers, json_body=body, timeout=timeout)


def server_up(timeout: float = 1.0) -> bool:
    r = http.request("GET", config.server_url().rstrip("/") + "/healthz", timeout=timeout)
    return r.status == 200


def _cut(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, dict):
        return {k: _cut(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_cut(v, limit) for v in value]
    return value


def truncate_args(args: dict[str, Any], limit: int = TRUNCATED_ARGS) -> dict[str, Any]:
    """At most ``limit`` bytes of arguments: long strings are cut first so keys such as
    ``command`` and ``filePath`` survive; as a last resort, the first ``limit`` bytes of the
    encoded arguments."""
    raw = json.dumps(args)
    if len(raw) <= limit:
        return args
    per = limit
    while per >= 64:
        cut = _cut(args, per)
        if len(json.dumps(cut)) <= limit:
            return cut
        per //= 2
    return {"raw": raw[:limit]}


def _final(error: str) -> bool:
    """Errors not worth one retry: a failed identity check or a timeout."""
    return error.startswith(_IDENTITY) or "timed out" in error.lower()


def gate(call: GateCall, run_id: str | None = None, timeout: float = 3.0) -> Decision:
    chain = run_chain(run_id)
    managed = bool(chain)
    halted = halt_file_reason(chain)
    if halted:
        return Decision("deny", halted, rule="halt", source="halt-file")
    tampering = tamper_reason(call)
    if tampering:
        return Decision("deny", tampering, rule="hook_tamper", source="local")
    try:
        body = call.body(chain[0] if chain else None)
        if len(json.dumps(body)) > MAX_GATE_BODY:
            body["args"] = truncate_args(body["args"])
    except (TypeError, ValueError, RecursionError, MemoryError) as e:
        return _fail(f"cannot encode the tool call ({type(e).__name__})", managed)
    r = api("POST", "/v1/gate", body, timeout=timeout)
    if r.status == 0 and not _final(r.error or ""):
        r = api("POST", "/v1/gate", body, timeout=timeout)
    if r.status == 413:
        body["args"] = truncate_args(body["args"])
        r = api("POST", "/v1/gate", body, timeout=timeout)
    if r.status == 200:
        data = r.json()
        if isinstance(data, dict) and data.get("decision") in DECISIONS:
            return Decision(
                data["decision"], str(data.get("reason") or ""), data.get("rule"), "server"
            )
        return _fail("malformed gate response from the control plane", managed)
    return _fail(_problem(r), managed)


def _error(r: http.Response) -> str:
    return r.error or f"HTTP {r.status}: {r.text[:200]}"


def register_run(run: dict[str, Any], timeout: float = 5.0) -> tuple[str | None, str]:
    """Register with the token this process holds (admin for a top-level run, the parent's run
    token for a nested one). Returns ``(run_token, error)``."""
    r = api("POST", "/v1/runs", run, timeout=timeout)
    data = r.json() if r.status in (200, 201) else None
    if isinstance(data, dict) and isinstance(data.get("run_token"), str) and data["run_token"]:
        return data["run_token"], ""
    if data is not None:
        return None, "server did not issue a run token"
    return None, _error(r)


def finish_run(run_id: str, timeout: float = 5.0) -> tuple[bool, str]:
    r = api("POST", f"/v1/runs/{run_id}/finish", {}, timeout=timeout)
    return r.status == 200, "" if r.status == 200 else _error(r)


def get_run(run_id: str, timeout: float = 5.0) -> dict[str, Any] | None:
    r = api("GET", f"/v1/runs/{run_id}", timeout=timeout)
    data = r.json() if r.status == 200 else None
    return data if isinstance(data, dict) else None


def spend(run_id: str, amounts: dict[str, float], timeout: float = 30.0) -> tuple[dict | None, str]:
    """``POST /v1/runs/{id}/spend``. Returns ``(answer, error)``."""
    r = api("POST", f"/v1/runs/{run_id}/spend", amounts, timeout=timeout)
    data = r.json() if r.status == 200 else None
    if isinstance(data, dict):
        return data, ""
    return None, _error(r)
