"""Helpers shared by the provider adapters.

Retry hints: results built from a provider response carry two extra attributes,
``retryable`` (bool: 408/425/429/5xx or no response at all) and ``retry_after`` (seconds from
the ``Retry-After`` or GitHub ``x-ratelimit-reset`` header, else None). ``models.py`` has no
fields for them yet, so they are plain instance attributes; read them with ``retry_hint``."""

from __future__ import annotations

import email.utils
import time
from typing import NamedTuple

from cutoff.http import Response
from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers.base import ProviderContext

RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504, 529})
MAX_RETRY_AFTER = 300.0


class RetryHint(NamedTuple):
    retryable: bool
    after: float | None


def with_retry(call, attempts: int = 3, budget: float = 30.0, sleep=time.sleep):
    """Run ``call()`` (a revoke or probe) again while its result is retryable, waiting for
    ``Retry-After`` or an exponential backoff, within ``attempts`` and ``budget`` seconds."""
    deadline = time.monotonic() + budget
    res = call()
    for attempt in range(attempts - 1):
        hint = retry_hint(res)
        if not hint.retryable:
            break
        wait = max(0.5 * 2**attempt, hint.after or 0.0)
        if time.monotonic() + wait > deadline:
            break
        sleep(wait)
        res = call()
    return res


def _header(resp: Response, name: str) -> str | None:
    for k, v in (resp.headers or {}).items():
        if k.lower() == name:
            return v
    return None


def retry_after(resp: Response | None) -> float | None:
    """Seconds the provider asked us to wait (``Retry-After`` as seconds or an HTTP date,
    or GitHub's ``x-ratelimit-reset`` when the remaining quota is 0), capped at 300."""
    if resp is None:
        return None
    wait: float | None = None
    raw = _header(resp, "retry-after")
    if raw:
        try:
            wait = float(raw.strip())
        except ValueError:
            try:
                when = email.utils.parsedate_to_datetime(raw)
                wait = when.timestamp() - time.time()
            except (TypeError, ValueError, IndexError):
                wait = None
    elif _header(resp, "x-ratelimit-remaining") == "0":
        try:
            wait = float(_header(resp, "x-ratelimit-reset") or "") - time.time()
        except ValueError:
            wait = None
    if wait is None:
        return None
    return max(0.0, min(wait, MAX_RETRY_AFTER))


def is_retryable(resp: Response | None) -> bool:
    if resp is None:
        return False
    if resp.status == 0:
        return True
    if resp.status == 403 and _header(resp, "x-ratelimit-remaining") == "0":
        return True  # GitHub answers rate limits with 403 as well as 429
    return resp.status in RETRYABLE_STATUS


def mark(obj: RevokeResult | ProbeResult, resp: Response | None, retryable: bool | None = None):
    """Attach ``retryable``/``retry_after`` to a result and say so in its detail."""
    flag = is_retryable(resp) if retryable is None else retryable
    after = retry_after(resp) if flag else None
    obj.retryable = flag  # type: ignore[attr-defined]
    obj.retry_after = after  # type: ignore[attr-defined]
    if flag:
        note = "retryable" + (f", retry after {after:g}s" if after is not None else "")
        obj.detail = f"{obj.detail} ({note})" if obj.detail else note
    return obj


def retry_hint(obj: RevokeResult | ProbeResult) -> RetryHint:
    """Whether a failed result is worth retrying, and how long the provider asked to wait.
    Works for results from any adapter: falls back to the HTTP status and detail text."""
    flag = getattr(obj, "retryable", None)
    if flag is None:
        detail = (obj.detail or "").lower()
        flag = obj.http_status in RETRYABLE_STATUS or (
            obj.http_status is None and "network error" in detail
        )
    if isinstance(obj, RevokeResult) and (obj.ok or obj.dry_run):
        flag = False
    return RetryHint(bool(flag), getattr(obj, "retry_after", None) if flag else None)


def endpoint(ctx: ProviderContext, provider: str, default: str, service: str = "") -> str:
    """Base URL for one of a provider's hosts. An override (``ctx.base_urls`` or
    ``CUTOFF_<PROVIDER>_BASE_URL``) replaces every host; multi-host providers then
    address each host as ``<override>/<service>``."""
    override = ctx.base_url(provider, "")
    if override:
        return f"{override}/{service}" if service else override
    return default.rstrip("/")


def probe_result(
    secret: Secret,
    status: ProbeStatus,
    resp: Response | None = None,
    detail: str | None = None,
) -> ProbeResult:
    no_response = resp is not None and resp.status == 0
    if no_response:
        status, detail = ProbeStatus.UNKNOWN, f"no response (network error: {resp.error})"
    res = ProbeResult(
        provider=secret.provider,
        fingerprint=secret.fingerprint,
        status=status,
        http_status=resp.status if resp is not None and resp.status else None,
        detail=detail,
    )
    res.no_response = no_response  # type: ignore[attr-defined]  # transport failure
    if status == ProbeStatus.UNKNOWN:
        return mark(res, resp)
    res.retryable, res.retry_after = False, None  # type: ignore[attr-defined]
    return res


def by_status(
    secret: Secret,
    resp: Response,
    live: tuple[int, ...] = (200,),
    revoked: tuple[int, ...] = (401,),
) -> ProbeResult:
    if resp.status in live:
        return probe_result(secret, ProbeStatus.LIVE, resp, "accepted")
    if resp.status in revoked:
        return probe_result(secret, ProbeStatus.REVOKED, resp, "rejected")
    return probe_result(secret, ProbeStatus.UNKNOWN, resp, f"unexpected HTTP {resp.status}")


def no_value(secret: Secret) -> ProbeResult:
    return ProbeResult(
        provider=secret.provider,
        fingerprint=secret.fingerprint,
        status=ProbeStatus.SKIPPED,
        detail="secret value not available",
    )


def unsupported_probe(secret: Secret, why: str) -> ProbeResult:
    return ProbeResult(
        provider=secret.provider,
        fingerprint=secret.fingerprint,
        status=ProbeStatus.UNKNOWN,
        detail=why,
    )


def result(
    secret: Secret,
    ctx: ProviderContext,
    steps: list[RevokeStep],
    ok: bool,
    detail: str | None = None,
    resp: Response | None = None,
) -> RevokeResult:
    return RevokeResult(
        provider=secret.provider,
        fingerprint=secret.fingerprint,
        ok=ok,
        dry_run=ctx.dry_run,
        steps=steps,
        http_status=resp.status if resp is not None and resp.status else None,
        detail=detail,
    )


def dry_run(secret: Secret, ctx: ProviderContext, steps: list[RevokeStep]) -> RevokeResult:
    automated = any(s.automated for s in steps)
    detail = "dry run: no request sent" if automated else "manual revocation required"
    return result(secret, ctx, steps, ok=automated, detail=detail)


def manual(secret: Secret, ctx: ProviderContext, steps: list[RevokeStep]) -> RevokeResult:
    return result(secret, ctx, steps, ok=False, detail="manual revocation required")


def failed(
    secret: Secret,
    ctx: ProviderContext,
    steps: list[RevokeStep],
    what: str,
    resp: Response | None = None,
    retryable: bool | None = None,
) -> RevokeResult:
    """A failed revocation. ``retryable`` overrides the status-based guess (for example
    AWS throttling, which answers HTTP 400)."""
    if resp is not None:
        what += f": network error {resp.error}" if resp.status == 0 else f": HTTP {resp.status}"
    return mark(result(secret, ctx, steps, ok=False, detail=what, resp=resp), resp, retryable)


def match_redacted(value: str, hint: str | None) -> bool:
    """True when a provider's redacted hint ("sk-abc...wxyz") fits the raw value."""
    if not hint:
        return False
    for sep in ("...", "…", "***", "*"):
        if sep in hint:
            head, _, tail = hint.partition(sep)
            tail = tail.strip(sep[0])
            return bool(head or tail) and value.startswith(head) and value.endswith(tail)
    return False


def error_text(resp: Response) -> str:
    """Short, secret-free description of an error body for details."""
    body = resp.json()
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            return str(err.get("type") or err.get("code") or err.get("status") or "")[:80]
        if isinstance(err, str):
            return err[:80]
    return ""
