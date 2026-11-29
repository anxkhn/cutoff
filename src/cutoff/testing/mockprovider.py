"""Local stand-in for every provider's probe and revoke endpoints.

``MockProvider`` runs a ``ThreadingHTTPServer`` on 127.0.0.1 and a random port. Each
provider lives under ``/<provider>/...`` with the same paths and response shapes as the real
API, so adapters run unchanged once their base URL points here::

    with MockProvider() as mock:
        token = mock.issue("github", "github_pat_classic")
        ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)

Tokens are random canaries in the provider's real format. The mock tracks which are live
and which are revoked, can delay responses per provider (``latency``) and can delay when a
revocation takes effect (``propagation``) to simulate slow providers.

``inject(method, path_part, status, times=1, retry_after=None)`` makes the next matching
requests fail with ``status`` (and a ``Retry-After`` header when given), to test retries.

Admin credentials for adapters that need one: ``issue("openai", "openai_admin_key")``,
``issue("anthropic", "anthropic_admin_key")``, ``issue("google", "google_admin_token")`` and
``issue_aws("aws_admin")``.
"""

from __future__ import annotations

import calendar
import json
import re
import secrets
import socket
import string
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cutoff.models import fingerprint

PROVIDERS = ("github", "slack", "google", "openai", "anthropic", "telegram", "aws", "xai", "zai")
DEFAULT_KIND = {
    "github": "github_pat_classic",
    "slack": "slack_bot",
    "google": "google_api_key",
    "openai": "openai_project_key",
    "anthropic": "anthropic_api_key",
    "telegram": "telegram_bot_token",
    "aws": "aws_access_key_id",
    "xai": "xai_api_key",
    "zai": "zai_api_key",
}
ADMIN_KINDS = {"openai_admin_key", "anthropic_admin_key", "google_admin_token", "aws_admin"}
ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + "-_"
HEX = "0123456789abcdef"
AWS_ACCOUNT = "000000000000"
GOOGLE_PROJECT = "projects/canary-project"
OPENAI_PROJECT = "proj_canary"


def _r(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _digits(n: int) -> str:
    return secrets.choice("123456789") + _r(n - 1, string.digits)


def _make(kind: str) -> str:
    gh = {
        "github_pat_classic": "ghp_",
        "github_oauth": "gho_",
        "github_user_to_server": "ghu_",
        "github_installation": "ghs_",
    }
    if kind in gh:
        return gh[kind] + _r(36)
    makers = {
        "github_refresh": lambda: "ghr_" + _r(76),
        "github_pat_fine": lambda: f"github_pat_{_r(22)}_{_r(59)}",
        "slack_bot": lambda: f"xoxb-{_digits(12)}-{_digits(13)}-{_r(24)}",
        "slack_user": lambda: f"xoxp-{_digits(12)}-{_digits(12)}-{_digits(13)}-{_r(32, HEX)}",
        "slack_app": lambda: (
            f"xapp-1-A{_r(10, string.ascii_uppercase + string.digits)}-{_digits(13)}-{_r(64, HEX)}"
        ),
        "slack_other": lambda: f"xoxe.xoxp-1-{_r(140)}",
        "google_api_key": lambda: "AIza" + _r(35, URLSAFE),
        "google_oauth_access": lambda: "ya29." + _r(120, URLSAFE),
        "google_admin_token": lambda: "ya29." + _r(120, URLSAFE),
        "google_oauth_refresh": lambda: "1//0" + _r(96, URLSAFE),
        "openai_project_key": lambda: "sk-proj-" + _r(156, URLSAFE),
        "openai_service_account_key": lambda: "sk-svcacct-" + _r(156, URLSAFE),
        "openai_admin_key": lambda: "sk-admin-" + _r(100, URLSAFE),
        "openai_api_key": lambda: "sk-" + _r(48),
        "anthropic_api_key": lambda: "sk-ant-api03-" + _r(93, URLSAFE) + "AA",
        "anthropic_admin_key": lambda: "sk-ant-admin01-" + _r(93, URLSAFE) + "AA",
        "anthropic_oauth": lambda: "sk-ant-oat01-" + _r(93, URLSAFE) + "AA",
        "telegram_bot_token": lambda: f"{_digits(10)}:{_r(35, URLSAFE)}",
        "aws_access_key_id": lambda: "AKIA" + _r(16, string.ascii_uppercase + "234567"),
        "aws_session": lambda: "ASIA" + _r(16, string.ascii_uppercase + "234567"),
        "aws_admin": lambda: "AKIA" + _r(16, string.ascii_uppercase + "234567"),
        "xai_api_key": lambda: "xai-" + _r(80),
        "zai_api_key": lambda: _r(32, HEX) + "." + _r(16),
    }
    if kind not in makers:
        raise ValueError(f"mock provider cannot issue kind {kind!r}")
    return makers[kind]()


@dataclass
class Canary:
    value: str
    provider: str
    kind: str
    id: str
    dead_at: float | None = None
    status: str = "active"  # provider-side status for APIs that expose one
    meta: dict[str, Any] = field(default_factory=dict)

    def live(self) -> bool:
        return self.dead_at is None or time.time() < self.dead_at


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = socket.SOMAXCONN  # the default of 5 resets bursts of clients


@dataclass
class _Fault:
    method: str
    path_part: str
    status: int
    times: int
    retry_after: float | None


class MockProvider:
    def __init__(
        self,
        latency: dict[str, float] | None = None,
        propagation: dict[str, float] | None = None,
    ):
        self.latency = dict(latency or {})
        self.propagation = dict(propagation or {})
        self.requests: list[dict[str, str]] = []
        self._tokens: dict[str, Canary] = {}
        self._lock = threading.RLock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._injected: list[_Fault] = []

    def __enter__(self) -> MockProvider:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def start(self) -> None:
        handler = type("Handler", (_Handler,), {"mock": self})
        self._server = _Server(("127.0.0.1", 0), handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    @property
    def url(self) -> str:
        assert self._server, "mock provider is not running"
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    @property
    def base_urls(self) -> dict[str, str]:
        return {p: f"{self.url}/{p}" for p in PROVIDERS}

    def env(self) -> dict[str, str]:
        """``CUTOFF_<PROVIDER>_BASE_URL`` variables for subprocesses."""
        return {f"CUTOFF_{p.upper()}_BASE_URL": u for p, u in self.base_urls.items()}

    def issue(self, provider: str, kind: str | None = None) -> str:
        """Issue a live canary token. For AWS this returns the access key id only; see
        ``issue_aws`` and ``aws_secret``."""
        kind = kind or DEFAULT_KIND[provider]
        value = _make(kind)
        canary = Canary(value, provider, kind, id=f"key_{secrets.token_hex(6)}")
        if kind.startswith("aws_"):
            canary.meta["secret"] = _r(40, ALNUM + "/+")
            if kind == "aws_session":
                canary.meta["token"] = _r(200, ALNUM + "/+=")
                canary.meta["issued_at"] = time.time()
        with self._lock:
            self._tokens[value] = canary
        return value

    def issue_aws(self, kind: str = "aws_access_key_id") -> tuple[str, str, str | None]:
        """Issue AWS credentials: ``(access_key_id, secret_access_key, session_token)``.
        Kinds: aws_access_key_id (AKIA user key), aws_session (ASIA role session),
        aws_admin (AKIA key allowed to call IAM)."""
        akid = self.issue("aws", kind)
        c = self._tokens[akid]
        return akid, c.meta["secret"], c.meta.get("token")

    def aws_secret(self, access_key_id: str) -> str:
        return self._tokens[access_key_id].meta["secret"]

    def inject(
        self,
        method: str,
        path_part: str,
        status: int,
        times: int = 1,
        retry_after: float | None = None,
    ) -> None:
        """Answer the next ``times`` requests whose path contains ``path_part`` with
        ``status`` (plus ``Retry-After`` when given) instead of handling them."""
        with self._lock:
            self._injected.append(_Fault(method.upper(), path_part, status, times, retry_after))

    def _take_fault(self, method: str, path: str) -> _Fault | None:
        with self._lock:
            for f in self._injected:
                if f.method == method and f.path_part in path and f.times > 0:
                    f.times -= 1
                    return f
        return None

    def revoke(self, token: str) -> None:
        """Revoke a token directly, the way a person would on the provider's website."""
        self._kill(self._tokens[token], delay=0)

    def is_live(self, token: str) -> bool:
        c = self._tokens.get(token)
        return bool(c and c.live())

    def status(self, token: str) -> str:
        c = self._tokens.get(token)
        return "unknown" if not c else "live" if c.live() else "revoked"

    def fingerprints(self) -> dict[str, str]:
        """fingerprint -> live/revoked for every issued token (safe to print)."""
        return {fingerprint(v): self.status(v) for v in list(self._tokens)}

    def _kill(self, c: Canary, delay: float | None = None) -> None:
        with self._lock:
            if c.dead_at is None:
                d = self.propagation.get(c.provider, 0.0) if delay is None else delay
                c.dead_at = time.time() + d

    def _find(self, value: str | None, provider: str) -> Canary | None:
        c = self._tokens.get(value or "")
        return c if c and c.provider == provider else None

    def _live(self, value: str | None, provider: str, kinds: tuple[str, ...] = ()) -> Canary | None:
        c = self._find(value, provider)
        if c and c.live() and (not kinds or c.kind in kinds):
            return c
        return None


class _Handler(BaseHTTPRequestHandler):
    mock: MockProvider
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(length) if length else b""
        self.query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        provider, _, rest = parts.path.lstrip("/").partition("/")
        safe_path = re.sub(r"/bot[^/]+/", "/bot<token>/", parts.path)
        with self.mock._lock:
            self.mock.requests.append({"method": method, "provider": provider, "path": safe_path})
        delay = self.mock.latency.get(provider, 0.0)
        if delay:
            time.sleep(delay)
        fault = self.mock._take_fault(method, parts.path)
        if fault is not None:
            return self._fault(fault)
        if provider == "healthz":
            return self._json(200, {"ok": True})
        fn = getattr(self, f"_{provider}", None)
        if provider not in PROVIDERS or fn is None:
            return self._json(404, {"error": "not_found"})
        fn(method, "/" + rest)

    def _json(
        self, status: int, body: Any = None, raw: bytes | None = None, ctype: str = ""
    ) -> None:
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        self.send_response(status)
        self.send_header("Content-Type", ctype or "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _fault(self, fault: _Fault) -> None:
        data = json.dumps({"error": "injected", "message": f"HTTP {fault.status}"}).encode()
        self.send_response(fault.status)
        if fault.retry_after is not None:
            self.send_header("Retry-After", f"{fault.retry_after:g}")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _bearer(self) -> str | None:
        auth = self.headers.get("Authorization") or ""
        return auth[7:].strip() if auth.lower().startswith("bearer ") else None

    def _form(self) -> dict[str, str]:
        return {k: v[0] for k, v in parse_qs(self.body.decode()).items()}

    def _jbody(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None

    # GitHub -------------------------------------------------------------------------------
    def _github(self, method: str, path: str) -> None:
        m = self.mock
        user_kinds = (
            "github_pat_classic",
            "github_pat_fine",
            "github_oauth",
            "github_user_to_server",
        )
        if method == "GET" and path == "/user":
            if m._live(self._bearer(), "github", user_kinds):
                return self._json(200, {"login": "canary-user", "id": 1})
            return self._json(401, {"message": "Bad credentials"})
        if method == "GET" and path == "/installation/repositories":
            if m._live(self._bearer(), "github", ("github_installation",)):
                return self._json(200, {"total_count": 0, "repositories": []})
            return self._json(401, {"message": "Bad credentials"})
        if method == "POST" and path == "/credentials/revoke":
            if self.headers.get("Authorization"):
                return self._json(403, {"message": "Must not be authenticated"})
            creds = (self._jbody() or {}).get("credentials")
            if not isinstance(creds, list) or not creds or len(creds) > 1000:
                return self._json(422, {"message": "Validation Failed"})
            for v in creds:
                c = m._find(v, "github")
                if c and c.kind != "github_installation":
                    m._kill(c)
            return self._json(202, {})
        if method == "DELETE" and path == "/installation/token":
            c = m._live(self._bearer(), "github", ("github_installation",))
            if not c:
                return self._json(401, {"message": "Bad credentials"})
            m._kill(c)
            return self._json(204)
        self._json(404, {"message": "Not Found"})

    # Slack --------------------------------------------------------------------------------
    def _slack(self, method: str, path: str) -> None:
        m = self.mock
        form = self._form()
        token = self._bearer() or form.get("token")
        c = m._find(token, "slack")
        if path not in ("/auth.test", "/auth.revoke"):
            return self._json(200, {"ok": False, "error": "unknown_method"})
        if not c:
            return self._json(200, {"ok": False, "error": "invalid_auth"})
        if not c.live():
            return self._json(200, {"ok": False, "error": "token_revoked"})
        if path == "/auth.test":
            return self._json(200, {"ok": True, "team": "canary", "user": "canary-bot"})
        if form.get("test") not in ("1", "true"):
            m._kill(c)
        return self._json(200, {"ok": True, "revoked": True})

    # Google -------------------------------------------------------------------------------
    def _google(self, method: str, path: str) -> None:
        m = self.mock
        oauth = ("google_oauth_access", "google_oauth_refresh", "google_admin_token")
        if method == "GET" and path == "/oauth2/tokeninfo":
            if m._live(self.query.get("access_token"), "google", oauth):
                return self._json(200, {"expires_in": 3599, "scope": "openid"})
            return self._json(400, {"error": "invalid_token"})
        if method == "POST" and path == "/oauth2/revoke":
            token = self._form().get("token") or self.query.get("token")
            c = m._live(token, "google", oauth)
            if not c:
                return self._json(400, {"error": "invalid_token"})
            m._kill(c)
            return self._json(200, {})
        if method == "GET" and path == "/generativelanguage/v1beta/models":
            key = self.headers.get("x-goog-api-key") or self.query.get("key")
            if m._live(key, "google", ("google_api_key",)):
                return self._json(200, {"models": []})
            err = {
                "code": 400,
                "status": "INVALID_ARGUMENT",
                "details": [{"reason": "API_KEY_INVALID"}],
            }
            return self._json(400, {"error": err})
        admin = m._live(self._bearer(), "google", ("google_admin_token",))
        if path.startswith("/apikeys/") and not admin:
            return self._json(401, {"error": {"code": 401, "status": "UNAUTHENTICATED"}})
        if method == "GET" and path == "/apikeys/v2/keys:lookupKey":
            c = m._find(self.query.get("keyString"), "google")
            if not c or c.kind != "google_api_key" or c.status == "deleted":
                return self._json(404, {"error": {"code": 404, "status": "NOT_FOUND"}})
            return self._json(200, {"parent": GOOGLE_PROJECT, "name": self._gname(c)})
        if method == "DELETE" and path.startswith("/apikeys/v2/projects/"):
            name = path[len("/apikeys/v2/") :]
            for c in list(m._tokens.values()):
                if c.kind == "google_api_key" and self._gname(c) == name and c.status != "deleted":
                    c.status = "deleted"
                    m._kill(c)
                    return self._json(200, {"name": "operations/canary", "done": True})
            return self._json(404, {"error": {"code": 404, "status": "NOT_FOUND"}})
        self._json(404, {"error": {"code": 404}})

    @staticmethod
    def _gname(c: Canary) -> str:
        return f"{GOOGLE_PROJECT}/locations/global/keys/{c.id}"

    # OpenAI -------------------------------------------------------------------------------
    def _openai(self, method: str, path: str) -> None:
        m = self.mock
        if method == "GET" and path == "/models":
            if m._live(self._bearer(), "openai"):
                return self._json(200, {"object": "list", "data": []})
            return self._json(401, {"error": {"code": "invalid_api_key"}})
        if not m._live(self._bearer(), "openai", ("openai_admin_key",)):
            return self._json(401, {"error": {"code": "invalid_api_key"}})
        keys = [c for c in m._tokens.values() if c.provider == "openai" and c.status != "deleted"]
        admin_keys = [c for c in keys if c.kind == "openai_admin_key"]
        project_keys = [c for c in keys if c.kind != "openai_admin_key"]
        project_path = f"/organization/projects/{OPENAI_PROJECT}/api_keys"
        if method == "GET" and path == "/organization/projects":
            return self._list([{"id": OPENAI_PROJECT, "object": "organization.project"}])
        if method == "GET" and path == "/organization/admin_api_keys":
            return self._list([self._oai_key(c, "organization.admin_api_key") for c in admin_keys])
        if method == "GET" and path == project_path:
            return self._list(
                [self._oai_key(c, "organization.project.api_key") for c in project_keys]
            )
        for prefix, pool, obj in (
            ("/organization/admin_api_keys/", admin_keys, "organization.admin_api_key.deleted"),
            (project_path + "/", project_keys, "organization.project.api_key.deleted"),
        ):
            if method == "DELETE" and path.startswith(prefix):
                kid = path[len(prefix) :]
                for c in pool:
                    if c.id == kid:
                        c.status = "deleted"
                        m._kill(c)
                        return self._json(200, {"object": obj, "id": kid, "deleted": True})
                return self._json(404, {"error": {"code": "not_found"}})
        self._json(404, {"error": {"code": "not_found"}})

    @staticmethod
    def _oai_key(c: Canary, obj: str) -> dict[str, Any]:
        return {
            "object": obj,
            "id": c.id,
            "name": "canary",
            "redacted_value": f"{c.value[:8]}...{c.value[-4:]}",
        }

    def _list(self, data: list[dict[str, Any]]) -> None:
        last = data[-1]["id"] if data else None
        first = data[0]["id"] if data else None
        body = {
            "object": "list",
            "data": data,
            "has_more": False,
            "first_id": first,
            "last_id": last,
        }
        self._json(200, body)

    # Anthropic ----------------------------------------------------------------------------
    def _anthropic(self, method: str, path: str) -> None:
        m = self.mock
        key = self.headers.get("x-api-key")
        if method == "GET" and path == "/v1/models":
            if m._live(key, "anthropic", ("anthropic_api_key",)):
                return self._json(200, {"data": [], "has_more": False})
            return self._json(401, {"type": "error", "error": {"type": "authentication_error"}})
        if not m._live(key, "anthropic", ("anthropic_admin_key",)):
            return self._json(401, {"type": "error", "error": {"type": "authentication_error"}})
        keys = [c for c in m._tokens.values() if c.kind == "anthropic_api_key"]
        if method == "GET" and path == "/v1/organizations/api_keys":
            data = [self._ant_key(c) for c in keys]
            last = data[-1]["id"] if data else None
            return self._json(200, {"data": data, "has_more": False, "last_id": last})
        if method == "POST" and path.startswith("/v1/organizations/api_keys/"):
            kid = path.rsplit("/", 1)[-1]
            status = (self._jbody() or {}).get("status")
            for c in keys:
                if c.id == kid:
                    if status in ("inactive", "archived"):
                        c.status = status
                        m._kill(c)
                    elif status == "active" and c.status == "inactive":
                        c.status, c.dead_at = "active", None
                    return self._json(200, self._ant_key(c))
            return self._json(404, {"type": "error", "error": {"type": "not_found_error"}})
        self._json(404, {"type": "error", "error": {"type": "not_found_error"}})

    @staticmethod
    def _ant_key(c: Canary) -> dict[str, Any]:
        return {
            "type": "api_key",
            "id": c.id,
            "name": "canary",
            "partial_key_hint": f"{c.value[:16]}...{c.value[-4:]}",
            "status": c.status,
        }

    # Telegram -----------------------------------------------------------------------------
    def _telegram(self, method: str, path: str) -> None:
        match = re.fullmatch(r"/bot([^/]+)/getMe", path)
        if match and self.mock._live(match.group(1), "telegram"):
            return self._json(200, {"ok": True, "result": {"id": 1, "is_bot": True}})
        if match:
            return self._json(401, {"ok": False, "error_code": 401, "description": "Unauthorized"})
        self._json(404, {"ok": False, "error_code": 404, "description": "Not Found"})

    # xAI / Z.ai ---------------------------------------------------------------------------
    def _xai(self, method: str, path: str) -> None:
        if method == "GET" and path == "/v1/api-key":
            c = self.mock._live(self._bearer(), "xai")
            if c:
                return self._json(
                    200,
                    {
                        "api_key_id": c.id,
                        "api_key_blocked": False,
                        "api_key_disabled": False,
                        "team_blocked": False,
                        "redacted_api_key": f"{c.value[:6]}...{c.value[-4:]}",
                    },
                )
            return self._json(
                400,
                {
                    "code": "Client specified an invalid argument",
                    "error": "Incorrect API key provided",
                },
            )
        self._json(404, {"error": "not found"})

    def _zai(self, method: str, path: str) -> None:
        if method == "GET" and path == "/api/paas/v4/models":
            if self.mock._live(self._bearer(), "zai"):
                return self._json(200, {"object": "list", "data": []})
            return self._json(401, {"error": {"code": "1000", "message": "Authentication failed"}})
        self._json(404, {"error": "not found"})

    # AWS ----------------------------------------------------------------------------------
    def _aws(self, method: str, path: str) -> None:
        from cutoff.providers.aws import sign

        m = self.mock
        service = path.strip("/")
        auth = self.headers.get("Authorization") or ""
        match = re.match(
            r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request, "
            r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$",
            auth,
        )
        if method != "POST" or service not in ("sts", "iam") or not match:
            return self._aws_error(400, "MissingAuthenticationToken")
        akid, _, region, svc, signed, sig = match.groups()
        caller = m._find(akid, "aws")
        if not caller or not caller.live():
            return self._aws_error(403, "InvalidClientTokenId")
        skip = {"host", "x-amz-date", "x-amz-security-token"}
        expected = sign(
            method,
            f"http://{self.headers.get('Host')}{self.path}",
            service=svc,
            access_key_id=akid,
            secret_access_key=caller.meta["secret"],
            session_token=self.headers.get("X-Amz-Security-Token"),
            region=region,
            body=self.body,
            headers={h: self.headers.get(h, "") for h in signed.split(";") if h not in skip},
            amz_date=self.headers.get("X-Amz-Date"),
        )["Authorization"]
        if svc != service or not expected.endswith(f"Signature={sig}"):
            return self._aws_error(403, "SignatureDoesNotMatch")
        if caller.kind == "aws_session" and caller.meta.get("token") != self.headers.get(
            "X-Amz-Security-Token"
        ):
            return self._aws_error(403, "InvalidClientTokenId")
        params = self._form()
        action = params.get("Action", "")
        handler = getattr(self, f"_aws_{action}", None)
        if not handler or (service == "sts") != (action == "GetCallerIdentity"):
            return self._aws_error(400, "InvalidAction")
        handler(caller, params)

    def _aws_error(self, status: int, code: str) -> None:
        body = (
            f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
            f"<Message>{code}</Message></Error></ErrorResponse>"
        )
        self._json(status, raw=body.encode(), ctype="text/xml")

    def _aws_ok(self, action: str, inner: str = "") -> None:
        body = f"<{action}Response><{action}Result>{inner}</{action}Result></{action}Response>"
        self._json(200, raw=body.encode(), ctype="text/xml")

    def _aws_GetCallerIdentity(self, caller: Canary, params: dict[str, str]) -> None:
        if caller.kind == "aws_session":
            arn = f"arn:aws:sts::{AWS_ACCOUNT}:assumed-role/canary-role/canary-session"
        else:
            arn = f"arn:aws:iam::{AWS_ACCOUNT}:user/canary-user"
        self._aws_ok("GetCallerIdentity", f"<Arn>{arn}</Arn><Account>{AWS_ACCOUNT}</Account>")

    def _aws_target(self, params: dict[str, str]) -> Canary | None:
        c = self.mock._find(params.get("AccessKeyId"), "aws")
        return c if c and c.kind != "aws_session" else None

    def _aws_GetAccessKeyLastUsed(self, caller: Canary, params: dict[str, str]) -> None:
        if caller.kind != "aws_admin":
            return self._aws_error(403, "AccessDenied")
        if not self._aws_target(params):
            return self._aws_error(404, "NoSuchEntity")
        self._aws_ok("GetAccessKeyLastUsed", "<UserName>canary-user</UserName>")

    def _aws_UpdateAccessKey(self, caller: Canary, params: dict[str, str]) -> None:
        target = self._aws_target(params)
        if not target:
            return self._aws_error(404, "NoSuchEntity")
        if caller.kind != "aws_admin" and caller is not target:
            return self._aws_error(403, "AccessDenied")
        if params.get("Status") == "Inactive":
            target.status = "Inactive"
            self.mock._kill(target)
        self._aws_ok("UpdateAccessKey")

    def _aws_PutRolePolicy(self, caller: Canary, params: dict[str, str]) -> None:
        if caller.kind != "aws_admin":
            return self._aws_error(403, "AccessDenied")
        try:
            policy = json.loads(params.get("PolicyDocument", ""))
            stmt = policy["Statement"]
            stmt = stmt[0] if isinstance(stmt, list) else stmt
            stamp = stmt["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
            cutoff = calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, KeyError, TypeError, IndexError):
            return self._aws_error(400, "MalformedPolicyDocument")
        if stmt.get("Effect") == "Deny" and params.get("RoleName") == "canary-role":
            for c in list(self.mock._tokens.values()):
                if c.kind == "aws_session" and c.meta.get("issued_at", 0) < cutoff:
                    self.mock._kill(c)
        self._aws_ok("PutRolePolicy")

    _aws_PutUserPolicy = _aws_PutRolePolicy
