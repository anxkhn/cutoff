"""Core data model shared by the scanner, providers, control plane and integrations.

Raw secret values never appear in these dataclasses' serialized form. A raw value only
lives inside :class:`SecretValue`, whose ``repr``/``str`` are redacted and which is
skipped by :func:`to_dict`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(StrEnum):
    CREDENTIAL = "credential"  # a usable secret the agent can read
    PERMISSION = "permission"  # auto-approve / yolo / allowlist settings
    MCP_SERVER = "mcp_server"  # tools the agent can launch or call
    TRANSCRIPT = "transcript"  # secrets leaked into logs, sessions, history
    HOOK = "hook"  # hooks, plugins, code the agent runs automatically


class ProbeStatus(StrEnum):
    LIVE = "live"  # provider accepted the credential
    REVOKED = "revoked"  # provider rejected it (401/403 or equivalent)
    UNKNOWN = "unknown"  # could not tell (network error, unsupported)
    SKIPPED = "skipped"  # probing not attempted (dry run, no probe for provider)


class SecretValue:
    """Wraps a raw secret so it cannot leak through repr, str, logging or JSON."""

    __slots__ = ("_v",)

    def __init__(self, value: str):
        self._v = value

    def reveal(self) -> str:
        return self._v

    def __repr__(self) -> str:
        return f"SecretValue({preview(self._v)})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SecretValue) and other._v == self._v

    def __hash__(self) -> int:
        return hash(fingerprint(self._v))


def fingerprint(value: str) -> str:
    """Stable, non-reversible id for a secret: first 16 hex chars of sha256."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def preview(value: str) -> str:
    """Human hint that is safe to print: known prefix plus length, never the body."""
    if not value:
        return "<empty>"
    head = value[:4] if len(value) >= 16 else value[:2]
    return f"{head}…({len(value)} chars)"


@dataclass
class Secret:
    """A classified secret. ``value`` is optional and never serialized."""

    kind: str  # e.g. github_oauth_token, anthropic_api_key, telegram_bot_token
    provider: str  # e.g. github, anthropic, openai, slack, telegram, aws, xai, zai, unknown
    fingerprint: str
    preview: str
    value: SecretValue | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_raw(cls, raw: str, kind: str, provider: str) -> Secret:
        return cls(
            kind=kind,
            provider=provider,
            fingerprint=fingerprint(raw),
            preview=preview(raw),
            value=SecretValue(raw),
        )


@dataclass
class SecretRef:
    """Where a secret lives, so the control plane can re-read it at kill time
    instead of storing raw values. ``kind`` is one of: file_json, file_env, file_yaml,
    file_toml, file_aws, file_text, env, keyring. ``locator`` is a JSON path ("a.b[0].c"),
    an env var name, ``A+B`` for values joined from several env vars (AWS key id plus secret),
    an AWS profile section for ``file_aws``, or ``byte:OFF:LEN`` for ``file_text``. A ``#n``
    suffix selects the n-th secret inside one value. Refs into live databases can go stale,
    so callers must check the resolved value's fingerprint before use."""

    kind: str
    path: str | None = None
    locator: str | None = None


@dataclass
class Finding:
    agent: str  # opencode, hermes, copilot, claude-code, codex, cursor, gemini-cli, host
    category: Category
    severity: Severity
    title: str
    source_path: str
    locator: str | None = None
    secret: Secret | None = None
    secret_ref: SecretRef | None = None
    risks: list[str] = field(default_factory=list)
    detail: str | None = None
    revocable: bool = False  # an automated revoke adapter exists for this provider
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            basis = f"{self.agent}|{self.category}|{self.source_path}|{self.locator}|" + (
                self.secret.fingerprint if self.secret else self.title
            )
            self.id = hashlib.sha256(basis.encode()).hexdigest()[:12]


@dataclass
class ScanReport:
    host: str
    generated_at: float
    agents: dict[str, dict[str, Any]]  # agent name -> {"detected": bool, "paths": [...], ...}
    findings: list[Finding]
    meta: dict[str, Any] = field(default_factory=dict)

    def credentials(self) -> list[Finding]:
        return [f for f in self.findings if f.secret is not None]


@dataclass
class CredentialRef:
    """A credential attached to a run. Used by the kill path."""

    provider: str
    kind: str
    fingerprint: str
    preview: str
    secret_ref: SecretRef | None = None
    handle: str | None = None  # provider-side id (API key id, access key id, token id)
    scope: str | None = None  # human description of what it can reach


@dataclass
class Run:
    agent: str
    label: str = ""
    parent_id: str | None = None
    host: str = ""
    pid: int | None = None
    pgid: int | None = None
    container_id: str | None = None
    session_id: str | None = None  # agent's own session id (opencode/hermes/copilot)
    halt_targets: list[dict[str, Any]] = field(default_factory=list)  # see halt adapters
    credentials: list[CredentialRef] = field(default_factory=list)
    budget_usd: float | None = None
    spent_usd: float = 0.0
    reserved_usd: float = 0.0
    status: str = "running"  # running | halted | finished
    started_at: float = field(default_factory=time.time)
    run_id: str = field(default_factory=lambda: "run_" + uuid.uuid4().hex[:12])


@dataclass
class ProbeResult:
    provider: str
    fingerprint: str
    status: ProbeStatus
    http_status: int | None = None
    detail: str | None = None
    checked_at: float = field(default_factory=time.time)
    retryable: bool = False
    retry_after: float | None = None


@dataclass
class RevokeStep:
    description: str
    automated: bool
    method: str | None = None  # e.g. "POST https://api.github.com/credentials/revoke"
    manual_url: str | None = None


@dataclass
class RevokeResult:
    provider: str
    fingerprint: str
    ok: bool
    dry_run: bool
    steps: list[RevokeStep] = field(default_factory=list)
    http_status: int | None = None
    detail: str | None = None
    finished_at: float = field(default_factory=time.time)
    retryable: bool = False
    retry_after: float | None = None


@dataclass
class HaltResult:
    target: dict[str, Any]
    ok: bool
    detail: str | None = None
    finished_at: float = field(default_factory=time.time)


def json_depth_exceeds(obj: Any, limit: int) -> bool:
    """True if a parsed JSON value nests deeper than ``limit``. Iterative, so it is safe on
    values that Python 3.12+ parses without hitting the recursion limit."""
    stack = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(cur, dict):
            stack.extend((v, depth + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, depth + 1) for v in cur)
    return False


def to_dict(obj: Any) -> Any:
    """JSON-safe conversion that drops SecretValue fields."""
    if isinstance(obj, SecretValue):
        return None
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        out = {}
        for f in dataclasses.fields(obj):
            v = getattr(obj, f.name)
            if isinstance(v, SecretValue):
                continue
            out[f.name] = to_dict(v)
        return out
    if isinstance(obj, StrEnum):
        return obj.value
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_dict(v) for v in obj]
    return obj
