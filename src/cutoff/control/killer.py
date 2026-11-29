"""The kill path.

Order: mark runs halted and write halt files (the gate denies at once), then halt targets and
revoke credentials (deduped by fingerprint across the tree) in two separate pools that start
together, so revocation never waits behind slow halts. Every halt, secret lookup and
revocation has a hard deadline: a target that hangs is reported as failed and abandoned, so it
cannot hold the kill. Revocations that fail with 429, 5xx or a connection error are retried
with backoff (honouring an adapter's ``retry_after``) until the revoke deadline. Each
credential is then probed until it is rejected, time-to-closure is computed, and a signed
evidence entry is appended. Adapters with ``revoke_batch`` (GitHub) get one call for all of
their secrets in the kill; unknown providers fall back to the manual adapter.

Failures to write halt files, the database or the ledger never stop a kill; they are listed in
the report's ``errors``.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from cutoff.control import haltfiles
from cutoff.control.store import Store
from cutoff.evidence import Ledger
from cutoff.models import (
    CredentialRef,
    HaltResult,
    ProbeResult,
    ProbeStatus,
    RevokeResult,
    RevokeStep,
    Run,
    Secret,
    SecretRef,
    SecretValue,
    fingerprint,
    to_dict,
)
from cutoff.providers.base import Provider, ProviderContext

Resolver = Callable[[SecretRef], SecretValue | None]
ProviderLookup = Callable[[Secret], Provider | None]
PostCheck = Callable[[dict[str, Any]], dict[str, Any]]
OnEvent = Callable[[str, int], None]

SENSITIVE_TARGET_KEYS = {"headers", "password", "token", "secret", "authorization", "api_key"}
RETRYABLE = {429, 500, 502, 503, 504}
MAX_RETRIES = 4
PREPARE_TIMEOUT = 5.0
HALT_MARGIN = 2.0
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def default_resolver(ref: SecretRef) -> SecretValue | None:
    try:
        from cutoff.secrets import resolve_ref
    except ImportError:
        return None
    try:
        return resolve_ref(ref)
    except Exception:
        return None


def default_provider_for(secret: Secret) -> Provider | None:
    """The provider's adapter, or the manual fallback that returns manual steps."""
    from cutoff.providers import resolve

    return resolve(secret)


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _probe_timeout() -> float:
    return _env_float("CUTOFF_PROBE_TIMEOUT", 10.0)


def _halt_timeout() -> float:
    return _env_float("CUTOFF_HALT_TIMEOUT", 10.0)


def _revoke_deadline() -> float:
    return _env_float("CUTOFF_REVOKE_DEADLINE", 30.0)


def safe_target(target: dict[str, Any]) -> dict[str, Any]:
    return {
        k: ("<redacted>" if k.lower() in SENSITIVE_TARGET_KEYS else v)
        for k, v in target.items()
        if not k.startswith("_")
    }


def targets_for(run: Run) -> list[dict[str, Any]]:
    targets = [dict(t) for t in run.halt_targets]
    types = {t.get("type") for t in targets}
    if "process" not in types and (run.pgid or run.pid):
        targets.append({"type": "process", "pid": run.pid, "pgid": run.pgid})
    if "docker" not in types and run.container_id:
        targets.append({"type": "docker", "container": run.container_id})
    for t in targets:
        t.setdefault("run_id", run.run_id)
    return targets


def _halt_one(target: dict[str, Any], timeout: float) -> HaltResult:
    from cutoff.halt.base import get

    halter = get(str(target.get("type")))
    shown = safe_target(target)
    if halter is None:
        return HaltResult(shown, False, f"no halter for type {target.get('type')!r}")
    try:
        res = halter.halt(target, timeout=timeout)
    except Exception as e:
        return HaltResult(shown, False, f"{type(e).__name__} during halt")
    res.target = shown
    return res


# bounded pools -----------------------------------------------------------------------------

_PENDING = object()


class _Raised:
    def __init__(self, exc: BaseException):
        self.exc = exc


class _Pool:
    """Runs callables on daemon threads, at most ``workers`` at a time. A task still running
    ``limit`` seconds after it started is abandoned and its slot is replaced with
    ``on_timeout(i)``; a fresh worker takes over the queue, so one hung task cannot stall the
    rest or the caller."""

    def __init__(
        self,
        tasks: list[Callable[[], Any]],
        *,
        workers: int,
        limit: float,
        name: str,
        on_timeout: Callable[[int], Any],
    ):
        self.tasks = tasks
        self.workers = max(1, min(workers, len(tasks)))
        self.limit = limit
        self.name = name
        self.on_timeout = on_timeout
        self.results: list[Any] = [_PENDING] * len(tasks)
        self._started: dict[int, float] = {}
        self._next = 0
        self._cond = threading.Condition()

    def _worker(self) -> None:
        while True:
            with self._cond:
                if self._next >= len(self.tasks):
                    return
                i = self._next
                self._next += 1
                self._started[i] = time.monotonic()
            try:
                res: Any = self.tasks[i]()
            except BaseException as e:  # handed to the caller
                res = _Raised(e)
            with self._cond:
                if self.results[i] is not _PENDING:
                    return  # abandoned after its deadline; a replacement worker runs the queue
                self.results[i] = res
                self._cond.notify_all()

    def _spawn(self) -> None:
        threading.Thread(target=self._worker, name=self.name, daemon=True).start()

    def start(self) -> _Pool:
        for _ in range(self.workers if self.tasks else 0):
            self._spawn()
        return self

    def wait(self) -> list[Any]:
        with self._cond:
            while True:
                now = time.monotonic()
                pending = [i for i, r in enumerate(self.results) if r is _PENDING]
                if not pending:
                    break
                wake = now + 0.5
                for i in pending:
                    began = self._started.get(i)
                    if began is None:
                        continue
                    if now - began >= self.limit:
                        self.results[i] = self.on_timeout(i)
                        self._spawn()
                    else:
                        wake = min(wake, began + self.limit)
                self._cond.wait(max(0.01, wake - now))
        for r in self.results:
            if isinstance(r, _Raised) and not isinstance(r.exc, Exception):
                raise r.exc
        return self.results

    def run(self) -> list[Any]:
        return self.start().wait()


# credentials -------------------------------------------------------------------------------


def _scrub(text: str | None, raw: str | None) -> str | None:
    if text and raw:
        return text.replace(raw, "<redacted>")
    return text


class _CredOutcome:
    def __init__(self, cred: CredentialRef):
        self.cred = cred
        self.revoke: RevokeResult | None = None
        self.probe: ProbeResult | None = None
        self.closed = False
        self.manual = False
        self.not_attempted = False
        self.time_ms: int | None = None


@dataclass
class _Job:
    out: _CredOutcome
    secret: Secret
    provider: Provider
    raw: str


def _gave_up(cred: CredentialRef, dry_run: bool, detail: str) -> _CredOutcome:
    out = _CredOutcome(cred)
    out.revoke = RevokeResult(cred.provider, cred.fingerprint, False, dry_run, detail=detail)
    out.probe = ProbeResult(cred.provider, cred.fingerprint, ProbeStatus.UNKNOWN, detail=detail)
    out.manual = True
    return out


NOT_APPROVED = "not attempted: not in approved plan"


def _prepare(
    cred: CredentialRef,
    *,
    revoke: bool,
    dry_run: bool,
    resolver: Resolver,
    provider_for: ProviderLookup,
    ctx: ProviderContext,
    approved: Collection[str] | None = None,
) -> _CredOutcome | _Job:
    out = _CredOutcome(cred)
    fp = cred.fingerprint
    if revoke and approved is not None and fp not in approved:
        # attached after the operator approved the plan: left alone, no secret read, no call
        out.revoke = RevokeResult(cred.provider, fp, False, dry_run, detail=NOT_APPROVED)
        out.probe = ProbeResult(cred.provider, fp, ProbeStatus.SKIPPED, detail=NOT_APPROVED)
        out.not_attempted = True
        return out
    value = resolver(cred.secret_ref) if cred.secret_ref else None
    raw = value.reveal() if value is not None else None
    # AWS access key refs resolve to "AKID:SECRET[:SESSION]" but are fingerprinted by AKID.
    ident = raw.split(":", 1)[0] if raw is not None and cred.kind == "aws_access_key_id" else raw
    if ident is not None and fingerprint(ident) != fp:
        out.revoke = RevokeResult(
            cred.provider,
            fp,
            False,
            dry_run,
            detail="secret at its reference no longer matches the fingerprint; not revoked",
        )
        out.probe = ProbeResult(cred.provider, fp, ProbeStatus.UNKNOWN, detail="not probed")
        out.manual = True
        return out
    secret = Secret(cred.kind, cred.provider, fp, cred.preview, value)
    provider = provider_for(secret)
    if provider is None:
        out.revoke = RevokeResult(
            cred.provider,
            fp,
            False,
            dry_run,
            steps=[RevokeStep(f"revoke {cred.kind} {cred.preview} by hand", automated=False)],
            detail=f"no revoke adapter for provider {cred.provider}",
        )
        out.probe = ProbeResult(cred.provider, fp, ProbeStatus.UNKNOWN, detail="no adapter")
        out.manual = True
        return out
    if raw is None:
        out.revoke = RevokeResult(
            cred.provider,
            fp,
            False,
            dry_run,
            steps=_safe_plan(provider, secret, ctx),
            detail="secret could not be re-read from its reference",
        )
        out.probe = ProbeResult(cred.provider, fp, ProbeStatus.UNKNOWN, detail="not resolvable")
        out.manual = True
        return out
    if not revoke:
        out.revoke = RevokeResult(cred.provider, fp, False, dry_run, detail="revoke disabled")
        out.probe = ProbeResult(cred.provider, fp, ProbeStatus.SKIPPED, detail="revoke disabled")
        return out
    return _Job(out, secret, provider, raw)


def _scrub_all(text: str | None, raws: list[str]) -> str | None:
    for raw in raws:
        text = _scrub(text, raw)
    return text


def _failed(job: _Job, dry_run: bool, e: Exception, raws: list[str]) -> RevokeResult:
    cred = job.out.cred
    detail = _scrub_all(f"{type(e).__name__}: {e}", raws)
    return RevokeResult(cred.provider, cred.fingerprint, False, dry_run, detail=detail)


def _retryable(res: RevokeResult) -> bool:
    """429/5xx and connection errors are worth another try. Timeouts are not: the request may
    have reached the provider, and the time is better spent on the remaining credentials."""
    if res.ok or res.dry_run:
        return False
    detail = (res.detail or "").lower()
    if "timed out" in detail or "timeout" in detail:
        return False
    flag = getattr(res, "retryable", None)  # set by adapters from the HTTP response
    if flag is not None:
        return bool(flag)
    if res.http_status in RETRYABLE:
        return True
    return res.http_status is None and "network error" in detail


def _retry_after(res: RevokeResult) -> float:
    try:
        v = float(getattr(res, "retry_after", None) or 0)
    except (TypeError, ValueError):
        return 0.0
    return v if v > 0 else 0.0


def _revoke_some(jobs: list[_Job], ctx: ProviderContext, raws: list[str]) -> list[RevokeResult]:
    provider = jobs[0].provider
    batch = getattr(provider, "revoke_batch", None)
    if batch is not None and len(jobs) > 1:
        try:
            results = list(batch([j.secret for j in jobs], ctx))
        except Exception as e:
            results = [_failed(j, ctx.dry_run, e, raws) for j in jobs]
        if len(results) == len(jobs):
            return results
    results = []
    for j in jobs:
        try:
            results.append(j.provider.revoke(j.secret, ctx))
        except Exception as e:
            results.append(_failed(j, ctx.dry_run, e, raws))
    return results


def _revoke_group(jobs: list[_Job], ctx: ProviderContext, deadline: float | None = None) -> None:
    """One revoke_batch call when the adapter supports it and there are several secrets,
    else one revoke per secret. Transient failures are retried until ``deadline``."""
    raws = [j.raw for j in jobs]
    results = _revoke_some(jobs, ctx, raws)
    deadline = deadline if deadline is not None else time.monotonic() + _revoke_deadline()
    for attempt in range(MAX_RETRIES):
        retry = [i for i, r in enumerate(results) if _retryable(r)]
        if not retry:
            break
        wait = max([0.25 * 2**attempt] + [_retry_after(results[i]) for i in retry])
        if time.monotonic() + wait > deadline:
            break
        time.sleep(wait)
        again = _revoke_some([jobs[i] for i in retry], ctx, raws)
        for i, res in zip(retry, again, strict=True):
            results[i] = res
    for j, res in zip(jobs, results, strict=True):
        res.detail = _scrub_all(res.detail, raws)
        j.out.revoke = res


def _verify(
    job: _Job, *, t0: float, ctx: ProviderContext, probe_timeout: float, probe_dry: bool = False
) -> None:
    out = job.out
    assert out.revoke is not None
    if ctx.dry_run:
        fp = out.cred.fingerprint
        if probe_dry:
            out.probe = _probe_until_closed(
                job.provider, job.secret, ctx, probe_timeout, job.raw, expect_closed=False
            )
        else:
            out.probe = ProbeResult(out.cred.provider, fp, ProbeStatus.SKIPPED, detail="dry run")
        return
    out.probe = _probe_until_closed(
        job.provider, job.secret, ctx, probe_timeout, job.raw, expect_closed=out.revoke.ok
    )
    out.closed = out.probe.status == ProbeStatus.REVOKED
    if out.closed:
        out.time_ms = int((time.monotonic() - t0) * 1000)
    else:
        out.manual = any(not s.automated for s in out.revoke.steps)


def _close_group(
    jobs: list[_Job],
    *,
    t0: float,
    ctx: ProviderContext,
    probe_timeout: float,
    deadline: float | None = None,
    probe_dry: bool = False,
    on_event: OnEvent | None = None,
) -> list[_CredOutcome]:
    _revoke_group(jobs, ctx, deadline)
    _note(on_event, "revoked", len(jobs))
    verify = partial(_verify, t0=t0, ctx=ctx, probe_timeout=probe_timeout, probe_dry=probe_dry)

    def one(j: _Job) -> None:
        verify(j)
        _note(on_event, "checked", 1)

    if len(jobs) == 1:
        one(jobs[0])
    else:
        # daemon threads, so an interrupted CLI exits without waiting for a slow probe
        done = _Pool([partial(one, j) for j in jobs], workers=16, limit=math.inf,
                     name="cutoff-probe", on_timeout=lambda i: None).run()  # fmt: skip
        for r in done:
            if isinstance(r, _Raised):
                raise r.exc
    return [j.out for j in jobs]


def _note(on_event: OnEvent | None, what: str, n: int) -> None:
    if on_event is not None:
        try:
            on_event(what, n)
        except Exception:  # progress display must never break a kill
            pass


def _groups(jobs: list[_Job]) -> list[list[_Job]]:
    batched: dict[int, list[_Job]] = {}
    out: list[list[_Job]] = []
    for j in jobs:
        if hasattr(j.provider, "revoke_batch"):
            batched.setdefault(id(j.provider), []).append(j)
        else:
            out.append([j])
    return list(batched.values()) + out


def _safe_plan(provider: Provider, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
    try:
        return provider.plan(secret, ctx)
    except Exception:
        return []


def _probe_until_closed(
    provider: Provider,
    secret: Secret,
    ctx: ProviderContext,
    timeout: float,
    raw: str,
    expect_closed: bool,
) -> ProbeResult:
    deadline = time.monotonic() + timeout
    delay = 0.05
    while True:
        try:
            res = provider.probe(secret, ctx)
        except Exception as e:
            res = ProbeResult(
                secret.provider, secret.fingerprint, ProbeStatus.UNKNOWN, detail=type(e).__name__
            )
        res.detail = _scrub(res.detail, raw)
        if res.status == ProbeStatus.REVOKED or not expect_closed:
            return res
        if res.status == ProbeStatus.SKIPPED or time.monotonic() + delay > deadline:
            return res
        time.sleep(delay)
        delay = min(delay * 2, 1.0)


def is_canary(provider: str, ctx: ProviderContext) -> bool:
    """True when this provider's API is overridden to a loopback address (the mock provider),
    so revoking here cannot touch a real account."""
    try:
        host = urlsplit(ctx.base_url(provider, "")).hostname
    except ValueError:
        return False
    return host in LOCAL_HOSTS


def _close_all(
    jobs: list[_Job],
    *,
    t0: float,
    ctx: ProviderContext,
    probe_timeout: float,
    revoke_deadline: float,
    probe_dry: bool = False,
    on_event: OnEvent | None = None,
) -> dict[str, _CredOutcome]:
    """Revoke and probe every job, grouped per batching adapter, each group under a hard
    deadline. Returns the outcome per fingerprint."""
    groups = _groups(jobs)
    revoke_by = time.monotonic() + revoke_deadline
    group_limit = revoke_deadline + probe_timeout + ctx.timeout + 5.0

    def group_failed(i: int, why: str) -> list[_CredOutcome]:
        return [_gave_up(j.out.cred, ctx.dry_run, why) for j in groups[i]]

    closed_groups = _Pool(
        [
            partial(
                _close_group,
                g,
                t0=t0,
                ctx=ctx,
                probe_timeout=probe_timeout,
                deadline=revoke_by,
                probe_dry=probe_dry,
                on_event=on_event,
            )
            for g in groups
        ],
        workers=32,
        limit=group_limit,
        name="cutoff-revoke",
        on_timeout=lambda i: group_failed(i, f"revocation did not finish within {group_limit:g} s"),
    ).run()
    by_fp: dict[str, _CredOutcome] = {}
    for i, res in enumerate(closed_groups):
        if isinstance(res, _Raised):
            res = group_failed(i, f"{type(res.exc).__name__} during revocation")
        for o in res:
            by_fp[o.cred.fingerprint] = o
    return by_fp


def _state(o: _CredOutcome, *, dry_run: bool, revoke: bool, revoke_dry_run: bool) -> str:
    """What happened to one credential, in words a report can print as is.

    closed: revoked and the provider now rejects it. unverified: revoked, but rejection was
    not confirmed. failed: the revoke request failed. manual: needs manual steps.
    not_attempted: left out of the approved plan. not_checked: revocation was off, nothing
    was sent. planned: dry run. accepted, rejected, unknown: a drill's one probe, nothing
    revoked."""
    if o.not_attempted:
        return "not_attempted"
    if o.closed:
        return "closed"
    if dry_run:
        return "manual" if o.manual else "planned"
    if not revoke:
        return "not_checked"
    if o.manual:
        return "manual"
    if revoke_dry_run:
        status = o.probe.status if o.probe is not None else None
        return {ProbeStatus.LIVE: "accepted", ProbeStatus.REVOKED: "rejected"}.get(
            status, "unknown"
        )
    return "unverified" if o.revoke is not None and o.revoke.ok else "failed"


def _resources(
    outcomes: list[_CredOutcome], ctx: ProviderContext, **mode: bool
) -> list[dict[str, Any]]:
    out = []
    for o in outcomes:
        res: dict[str, Any] = {
            "provider": o.cred.provider,
            "kind": o.cred.kind,
            "fingerprint": o.cred.fingerprint,
            "preview": o.cred.preview,
            "closed": o.closed,
            "time_to_close_ms": o.time_ms,
            "manual_required": o.manual,
            "canary": is_canary(o.cred.provider, ctx),
            "state": _state(o, **mode),
        }
        out.append(res)
    return out


def revoke_and_prove(
    secrets: list[Secret],
    *,
    ctx: ProviderContext | None = None,
    provider_for: ProviderLookup | None = None,
    probe_timeout: float | None = None,
    on_event: OnEvent | None = None,
) -> dict[str, Any]:
    """The kill path's revoke, retry and probe steps for secrets already in memory (no runs,
    no halts): revoke each at its provider, then probe it with backoff until it is rejected or
    ``probe_timeout`` passes. Returns ``revokes``, ``verification`` and ``resources`` (shaped
    like a kill report's) in input order, plus ``time_to_close_ms``."""
    t0 = time.monotonic()
    ctx = ctx or ProviderContext()
    ctx.dry_run = False
    lookup = provider_for or default_provider_for
    jobs: list[_Job] = []
    for s in secrets:
        cred = CredentialRef(s.provider, s.kind, s.fingerprint, s.preview)
        raw = s.value.reveal() if s.value is not None else ""
        jobs.append(_Job(_CredOutcome(cred), s, lookup(s) or default_provider_for(s), raw))
    by_fp = _close_all(
        jobs,
        t0=t0,
        ctx=ctx,
        probe_timeout=probe_timeout if probe_timeout is not None else _probe_timeout(),
        revoke_deadline=_revoke_deadline(),
        on_event=on_event,
    )
    outcomes = [by_fp[j.out.cred.fingerprint] for j in jobs]
    return {
        "revokes": to_dict([o.revoke for o in outcomes]),
        "verification": to_dict([o.probe for o in outcomes]),
        "resources": _resources(outcomes, ctx, dry_run=False, revoke=True, revoke_dry_run=False),
        "time_to_close_ms": int((time.monotonic() - t0) * 1000),
    }


# the kill ----------------------------------------------------------------------------------


def collect(store: Store, run_id: str | None, scope: str) -> list[Run]:
    """Runs a kill covers. Finished runs are included: their processes are gone, but the
    credentials they were given are usually still live."""
    if scope == "all":
        return store.list_runs()
    if not run_id:
        raise ValueError("scope 'tree' needs a run_id")
    ids = store.tree(run_id)
    if not ids:
        raise LookupError(f"run {run_id} not found")
    return [r for r in (store.get_run(i) for i in ids) if r is not None]


def _best_effort(errors: list[str], what: str, fn: Callable[..., Any], *args: Any) -> None:
    try:
        fn(*args)
    except Exception as e:  # a full disk or a locked database must not stop the kill
        errors.append(f"{what}: {type(e).__name__}: {e}")


def _mark_runs(store: Store, ids: list[str], reason: str, kill_id: str, errors: list[str]) -> None:
    if not ids:
        return
    _best_effort(errors, "mark halted", store.set_status, ids, "halted", reason)
    for rid in ids:
        _best_effort(errors, f"halt file {rid}", haltfiles.set_run, rid, reason, kill_id)


def mark(
    store: Store,
    *,
    run_id: str | None,
    scope: str,
    reason: str,
    kill_id: str,
    errors: list[str] | None = None,
) -> list[Run]:
    """Step one of a kill: set the global halt (scope all) before collecting, so a run that
    registers meanwhile is born halted, then mark every covered run halted and write its halt
    file. Idempotent and best effort; returns the runs covered."""
    errors = errors if errors is not None else []
    if scope == "all":
        flag = json.dumps({"reason": reason, "kill_id": kill_id})
        _best_effort(errors, "global halt flag", store.set_meta, "global_halt", flag)
        _best_effort(errors, "global halt file", haltfiles.set_global, reason, kill_id)
    runs = collect(store, run_id, scope)
    _mark_runs(store, [r.run_id for r in runs], reason, kill_id, errors)
    return runs


def new_kill_id() -> str:
    return "kill_" + uuid.uuid4().hex[:12]


def kill(
    store: Store,
    ledger: Ledger,
    *,
    run_id: str | None = None,
    scope: str = "tree",
    reason: str = "",
    revoke: bool = True,
    dry_run: bool = False,
    revoke_dry_run: bool = False,
    drill: bool = False,
    record: bool = True,
    kill_id: str | None = None,
    approved: Collection[str] | None = None,
    on_event: OnEvent | None = None,
    resolver: Resolver | None = None,
    provider_for: ProviderLookup | None = None,
    provider_ctx: ProviderContext | None = None,
    probe_timeout: float | None = None,
    halt_timeout: float | None = None,
    post_check: PostCheck | None = None,
) -> dict[str, Any]:
    """Run the kill path. ``dry_run`` changes nothing; ``revoke_dry_run`` halts for real but
    only plans revocations and probes each credential once (the drill default). With
    ``record=False`` a dry run leaves no evidence entry or kill record (used for plans).
    ``approved`` is the set of fingerprints the operator approved from a plan: any other
    credential in scope (for example one attached after the plan was shown) is not
    revoked and is reported as ``not_attempted``. None means everything in scope."""
    if scope not in ("tree", "all"):
        raise ValueError("scope must be 'tree' or 'all'")
    record = record or not dry_run
    t0 = time.monotonic()
    started_at = time.time()
    kill_id = kill_id or new_kill_id()
    reason = reason or ("drill" if drill else "manual")
    errors: list[str] = []

    if dry_run:
        runs = collect(store, run_id, scope)
    else:
        runs = mark(
            store, run_id=run_id, scope=scope, reason=reason, kill_id=kill_id, errors=errors
        )
    run_ids = [r.run_id for r in runs]
    base: dict[str, Any] = {
        "kill_id": kill_id,
        "reason": reason,
        "scope": scope,
        "run_id": run_id if scope == "tree" else None,
        "run_ids": run_ids,
        "drill": drill,
        "dry_run": dry_run,
        "revoke": revoke,
        "revoke_dry_run": revoke_dry_run and not dry_run,
        "approved": sorted(approved) if approved is not None else None,
        "started_at": started_at,
    }
    if not dry_run:
        started = {**base, "status": "started", "halts": [], "resources": []}
        _best_effort(errors, "kill record", store.save_kill, {**started, "time_to_close_ms": None})
        # runs registered while we were marking are covered too
        seen = set(run_ids)
        late = [r for r in collect(store, run_id, scope) if r.run_id not in seen]
        _mark_runs(store, [r.run_id for r in late], reason, kill_id, errors)
        runs += late
        run_ids += [r.run_id for r in late]

    targets: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for r in runs:
        if r.status == "finished" or (store.run_meta(r.run_id) or {}).get("ended_at"):
            continue  # it finished: its pid may have been reused by an unrelated process
        for t in targets_for(r):
            key = json.dumps({k: v for k, v in t.items() if k != "run_id"}, sort_keys=True)
            if key not in seen_targets:
                seen_targets.add(key)
                t.setdefault("reason", reason)
                if t.get("type") == "process":
                    t["_tree"] = list(run_ids)
                targets.append(t)

    creds: dict[str, CredentialRef] = {}
    for r in runs:
        for c in r.credentials:
            creds.setdefault(c.fingerprint, c)
    cred_list = list(creds.values())

    ctx = provider_ctx or ProviderContext()
    ctx.dry_run = dry_run or revoke_dry_run
    h_timeout = halt_timeout if halt_timeout is not None else _halt_timeout()
    p_timeout = probe_timeout if probe_timeout is not None else _probe_timeout()
    r_deadline = _revoke_deadline()

    def halt_task(t: dict[str, Any]) -> HaltResult:
        res = _halt_one(t, h_timeout)
        _note(on_event, "halted", 1)
        return res

    halt_pool = _Pool(
        [partial(halt_task, t) for t in ([] if dry_run else targets)],
        workers=32,
        limit=h_timeout + HALT_MARGIN,
        name="cutoff-halt",
        on_timeout=lambda i: HaltResult(
            safe_target(targets[i]),
            False,
            f"halt did not finish within {h_timeout + HALT_MARGIN:g} s; abandoned",
        ),
    ).start()

    prep = partial(
        _prepare,
        revoke=revoke,
        dry_run=ctx.dry_run,
        resolver=resolver or default_resolver,
        provider_for=provider_for or default_provider_for,
        ctx=ctx,
        approved=set(approved) if approved is not None else None,
    )
    prepared: list[Any] = _Pool(
        [partial(prep, c) for c in cred_list],
        workers=16,
        limit=PREPARE_TIMEOUT,
        name="cutoff-resolve",
        on_timeout=lambda i: _gave_up(
            cred_list[i], ctx.dry_run, "secret lookup did not finish in time; not revoked"
        ),
    ).run()
    for i, p in enumerate(prepared):
        if isinstance(p, _Raised):
            prepared[i] = _gave_up(
                cred_list[i], ctx.dry_run, f"{type(p.exc).__name__} while reading the secret"
            )

    jobs = [p for p in prepared if isinstance(p, _Job)]
    by_fp = _close_all(
        jobs,
        t0=t0,
        ctx=ctx,
        probe_timeout=p_timeout,
        revoke_deadline=r_deadline,
        probe_dry=revoke_dry_run and not dry_run,
        on_event=on_event,
    )
    outcomes = [by_fp[p.out.cred.fingerprint] if isinstance(p, _Job) else p for p in prepared]

    halts = halt_pool.wait()
    for i, h in enumerate(halts):
        if isinstance(h, _Raised):
            halts[i] = HaltResult(safe_target(targets[i]), False, "halt failed")
    if dry_run:
        halts = [HaltResult(safe_target(t), True, "dry run: not halted") for t in targets]
    halt_dicts = to_dict(halts)
    for h in halt_dicts:
        h["state"] = "planned" if dry_run else ("stopped" if h["ok"] else "failed")

    report: dict[str, Any] = {
        **base,
        "status": "complete",
        "halts": halt_dicts,
        "revokes": to_dict([o.revoke for o in outcomes]),
        "verification": to_dict([o.probe for o in outcomes]),
        "resources": _resources(
            outcomes,
            ctx,
            dry_run=dry_run,
            revoke=revoke,
            revoke_dry_run=revoke_dry_run and not dry_run,
        ),
    }
    report["time_to_close_ms"] = int((time.monotonic() - t0) * 1000)
    if post_check is not None:
        report["checks"] = post_check(report)
    report["errors"] = errors
    if not record:
        report["evidence"] = None
        return report
    try:
        entry = ledger.append("drill" if drill else "kill", report)
        report["evidence"] = {"seq": entry["seq"], "hash": entry["hash"]}
    except Exception as e:
        report["evidence"] = {"error": f"{type(e).__name__}: {e}"}
    try:
        store.save_kill(report)
    except Exception as e:
        errors.append(f"kill record: {type(e).__name__}: {e}")
    return report


def summary(report: dict[str, Any]) -> dict[str, Any]:
    res = report.get("resources", [])
    halts = report.get("halts", [])
    return {
        "runs": len(report.get("run_ids", [])),
        "halts_ok": sum(1 for h in halts if h.get("ok")),
        "halts": len(halts),
        "closed": sum(1 for r in res if r.get("closed")),
        "resources": len(res),
        "manual": sum(1 for r in res if r.get("manual_required")),
    }
