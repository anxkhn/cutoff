"""``cutoff probe`` and ``cutoff revoke``.

Both select credentials from a fresh scan (or ``--from-scan FILE``, ``--env VAR`` or
``--env-file PATH``), dedupe them by fingerprint and print only previews and fingerprints.
``probe`` contacts providers only with ``--live``; ``revoke`` is a dry run unless ``--execute``
is given and asks for confirmation unless ``--yes``. With ``--execute`` it revokes, probes each
credential until the provider rejects it, prints a receipt with the time to close per
credential and appends a signed ``revoke`` entry to the evidence ledger.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from collections import Counter as Tally
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cutoff.models import (
    ProbeResult,
    ProbeStatus,
    RevokeStep,
    Secret,
    SecretRef,
    SecretValue,
    fingerprint,
    preview,
    to_dict,
)
from cutoff.providers.base import ProviderContext
from cutoff.scan import AGENT_NAMES
from cutoff.term import (
    SAMPLE_ROWS,
    Counter,
    Progress,
    compact,
    emit,
    is_tty,
    plural,
    run_waiting,
    sample,
    say,
    seconds,
    width,
)

EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_MANUAL = 3
EXIT_UNVERIFIED = 3
MAX_ENV_FILE = 1 << 20
DEFAULT_DEADLINE = 60.0

PROBE_EPILOG = """\
A probe sends each credential to a read-only endpoint of the provider that issued it. An
accepted credential still works; that is a probe result, not a revocation. Nothing is sent
without --live.

exit codes:
  0    Every probe got a clear answer (accepted or rejected), nothing matched, or dry run.
  1    A provider did not answer (network error). Takes precedence over 3.
  2    Usage error.
  3    A probe could not tell (for example HTTP 403), or a credential has no probe.
"""

REVOKE_EPILOG = """\
With --execute, each credential is revoked at its provider, then probed with backoff until
the provider rejects it or --deadline passes. Cutoff prints the outcome first, then what
needs attention and a receipt (provider, fingerprint, kind, revoked, closed, time to close,
manual steps), and appends a signed `revoke` entry to the evidence ledger; check it with
`cutoff evidence verify`. Without --execute nothing is sent and nothing is written.

--env-file reads a dotenv file (or stdin with -), for example the one you exported after a
"rotate your keys" notice. Values the classifier does not recognize as credentials are
skipped and listed by key name. Values are never printed. With --env-file - and --execute,
pass --yes: stdin holds the credentials, so there is no terminal left to confirm on.

Ctrl-C stops waiting. Requests already sent may have reached providers, so check the
credentials before you retry.

exit codes:
  0    Every credential revoked and confirmed rejected (or dry run, or nothing matched).
  1    A revocation failed.
  2    Usage error, or cancelled.
  3    Manual steps remain, a revoked credential was not confirmed rejected before the
       deadline, or the receipt could not be written to the ledger.
  130  Interrupted.
"""


@dataclass
class Target:
    secret: Secret
    places: list[dict[str, str | None]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)


class SelectionError(Exception):
    pass


def add_parser(sub: argparse._SubParsersAction) -> None:
    probe = sub.add_parser(
        "probe",
        help="check whether credentials are still accepted by their providers",
        description="Check whether credentials found on this machine still work. "
        "Nothing is sent to any provider without --live.",
        epilog=PROBE_EPILOG,
    )
    _selectors(probe)
    probe.add_argument(
        "--live",
        action="store_true",
        help="send each credential to its own provider's read-only endpoint",
    )
    probe.set_defaults(func=cmd_probe)

    revoke = sub.add_parser(
        "revoke",
        help="revoke credentials at the source and check they are closed (dry run unless "
        "--execute)",
        description="Plan, and with --execute perform, revocation of credentials at their "
        "providers, then probe each one until it is rejected and record a signed receipt. "
        "Prints manual steps where no API exists.",
        epilog=REVOKE_EPILOG,
    )
    _selectors(revoke)
    revoke.add_argument(
        "--execute",
        action="store_true",
        help="revoke at the provider and check that it rejects each credential (default: plan)",
    )
    revoke.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    revoke.add_argument(
        "--deadline",
        type=seconds,
        default=DEFAULT_DEADLINE,
        metavar="SECONDS",
        help=f"keep probing each revoked credential this long (default {DEFAULT_DEADLINE:g})",
    )
    revoke.set_defaults(func=cmd_revoke)


def _selectors(p: argparse.ArgumentParser) -> None:
    src = p.add_argument_group("credential source (pick one)")
    one = src.add_mutually_exclusive_group()
    one.add_argument("--from-scan", metavar="FILE", help="use a `cutoff scan --json` report")
    one.add_argument("--home", metavar="PATH", help="home directory to scan (default: ~)")
    src.add_argument(
        "--env",
        metavar="VAR",
        action="append",
        default=[],
        help="read a credential from this environment variable instead of scanning",
    )
    src.add_argument(
        "--env-file",
        metavar="PATH",
        action="append",
        default=[],
        help="read credentials from a dotenv file (- for stdin) instead of scanning",
    )
    sel = p.add_argument_group("selection")
    sel.add_argument(
        "--agent",
        action="append",
        default=[],
        choices=(*AGENT_NAMES, "env"),
        metavar="NAME",
        help=f"only this agent (repeatable): {', '.join(AGENT_NAMES)}, env",
    )
    sel.add_argument("--provider", action="append", default=[], help="only this provider")
    sel.add_argument("--finding", action="append", default=[], help="only this finding id")
    p.add_argument(
        "--timeout",
        type=seconds,
        default=10.0,
        metavar="SECONDS",
        help="per-request timeout (default 10)",
    )
    p.add_argument("--details", action="store_true", help="show every row in full")
    p.add_argument("--json", action="store_true", help="print JSON")


# selection -------------------------------------------------------------------------------


def _known_providers() -> set[str]:
    from cutoff import secrets
    from cutoff.providers.manual import KEY_PAGES

    names = {p.provider for p in secrets.PATTERNS} | set(secrets.PROVIDER_ALIASES.values())
    return names | set(KEY_PAGES) | {"generic", "unknown", "ssh", "docker", "gitlab"}


def _agent_of(agent: str | None) -> str | None:
    """Both environment sources answer to ``--agent env``."""
    return "env" if agent == "env-file" else agent


def load_targets(args: argparse.Namespace) -> list[Target]:
    unknown = sorted(set(args.provider) - _known_providers())
    if unknown:
        raise SelectionError(
            f"unknown provider(s): {', '.join(unknown)}; known: "
            + ", ".join(sorted(_known_providers()))
        )
    if (args.env or args.env_file) and (args.from_scan or args.home):
        raise SelectionError("--env and --env-file cannot be combined with --from-scan or --home")
    if args.env_file.count("-") > 1:
        raise SelectionError("--env-file - (stdin) can be given only once")
    if args.home and not Path(args.home).expanduser().is_dir():
        raise SelectionError(f"--home {args.home} is not a directory")
    if args.env or args.env_file:
        items = list(_from_env(args.env))
        for name in args.env_file:
            items += _from_env_file(name)
    elif args.from_scan:
        items = list(_from_scan_file(Path(args.from_scan)))
    else:
        items = list(_from_live_scan(args.home, args.agent))
    targets: dict[str, Target] = {}
    for agent, path, fid, secret in items:
        if args.agent and _agent_of(agent) not in args.agent:
            continue
        if args.provider and secret.provider not in args.provider:
            continue
        if args.finding and not any(fid and fid.startswith(x) for x in args.finding):
            continue
        t = targets.setdefault(secret.fingerprint, Target(secret))
        if t.secret.value is None and secret.value is not None:
            t.secret = secret
        t.places.append({"agent": agent, "path": path})
        if fid:
            t.finding_ids.append(fid)
    return list(targets.values())


def _from_env(names: list[str]):
    try:
        from cutoff.secrets import classify
    except ImportError as e:
        raise SelectionError("secret classifier not available") from e
    for name in names:
        raw = os.environ.get(name)
        if not raw:
            raise SelectionError(f"environment variable {name} is empty or unset")
        found = classify(raw, name)
        kind, provider = found or ("generic_secret", "unknown")
        yield "env", f"${name}", None, Secret.from_raw(raw.strip(), kind, provider)


def _read_env_file(name: str) -> str:
    if name == "-":
        data = sys.stdin.buffer.read(MAX_ENV_FILE + 1)
    else:
        try:
            with open(os.path.expanduser(name), "rb") as fh:
                data = fh.read(MAX_ENV_FILE + 1)
        except OSError as e:
            raise SelectionError(f"cannot read env file {name}: {e.strerror or e}") from e
    if len(data) > MAX_ENV_FILE:
        raise SelectionError(f"env file {name} is larger than {MAX_ENV_FILE >> 20} MiB")
    return data.decode("utf-8", "replace")


def env_file_secrets(text: str) -> tuple[list[tuple[str, int, Secret]], list[str]]:
    """``(key, line, secret)`` for every value in a dotenv text that the classifier recognizes,
    and the keys it skipped. An AWS access key id is joined with the secret access key (and
    session token) of the same name prefix, ``AKID:SECRET[:TOKEN]``, so it can be probed and
    revoked; it is still fingerprinted by the key id."""
    from cutoff.scan.parsers import parse_env
    from cutoff.secrets import classify

    entries: dict[str, tuple[str, int]] = {}
    for key, value, lineno in parse_env(text):
        entries[key] = (value.strip(), lineno)
    by_upper = {k.upper(): k for k in entries}
    found: list[tuple[str, int, Secret]] = []
    used: set[str] = set()
    for key, (value, lineno) in entries.items():
        if "ACCESS_KEY_ID" not in key.upper() or classify(value, key) != (
            "aws_access_key_id",
            "aws",
        ):
            continue
        parts = [value]
        for part in ("SECRET_ACCESS_KEY", "SESSION_TOKEN"):
            other = by_upper.get(key.upper().replace("ACCESS_KEY_ID", part))
            if other is None or (part == "SESSION_TOKEN" and len(parts) < 2):
                continue
            parts.append(entries[other][0])
            used.add(other)
        used.add(key)
        secret = Secret(
            "aws_access_key_id",
            "aws",
            fingerprint(value),
            preview(value),
            SecretValue(":".join(parts)),
        )
        found.append((key, lineno, secret))
    skipped: list[str] = []
    for key, (value, lineno) in entries.items():
        if key in used:
            continue
        hit = classify(value, key)
        if hit is None:
            skipped.append(key)
            continue
        found.append((key, lineno, Secret.from_raw(value, *hit)))
    found.sort(key=lambda f: f[1])
    return found, skipped


def _safe_key(key: str) -> str:
    from cutoff.secrets import classify

    if classify(key) is not None:
        return "<redacted>"
    return "".join(ch if ch.isprintable() else "?" for ch in key)[:80]


def _from_env_file(name: str) -> list:
    label = "<stdin>" if name == "-" else name
    found, skipped = env_file_secrets(_read_env_file(name))
    if skipped:
        say(
            f"cutoff: {label}: skipped {len(skipped)} value(s) that do not look like credentials: "
            + ", ".join(_safe_key(k) for k in skipped)
        )
    return [("env-file", f"{label}:{line} {_safe_key(key)}", None, s) for key, line, s in found]


def _from_live_scan(home: str | None, agents: list[str]):
    try:
        from cutoff.scan import scan
    except ImportError as e:
        raise SelectionError(
            "Cannot load the scanner. Reinstall Cutoff or pass --from-scan FILE."
        ) from e
    report = scan(home=home, agents=[a for a in agents if a != "env"] or None)
    for f in report.findings:
        if f.secret is not None:
            yield f.agent, f.source_path, f.id, f.secret


SCAN_SHAPE = "expected a scan JSON report. Create one with cutoff scan --json --out FILE."


def _from_scan_file(path: Path):
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise SelectionError(f"cannot read scan report {path}: {e}") from e
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        findings = data["findings"]
    elif isinstance(data, list):
        findings = data  # older reports were a bare list of findings
    else:
        raise SelectionError(f"{path}: {SCAN_SHAPE}")
    out = []
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            raise SelectionError(f"{path}: finding {i} is not an object. {SCAN_SHAPE}")
        s = f.get("secret")
        if s is None:
            continue
        if not isinstance(s, dict) or not isinstance(s.get("fingerprint"), str):
            raise SelectionError(
                f'{path}: finding {i}: "secret" must be an object with a "fingerprint" string'
            )
        secret = Secret(
            kind=s.get("kind", "generic_secret"),
            provider=s.get("provider", "unknown"),
            fingerprint=s["fingerprint"],
            preview=s.get("preview", ""),
            value=_resolve(f.get("secret_ref"), s["fingerprint"]),
        )
        out.append((f.get("agent", "?"), f.get("source_path"), f.get("id"), secret))
    return out


def _resolve(ref: Any, fp: str) -> SecretValue | None:
    if not isinstance(ref, dict) or not ref.get("kind"):
        return None
    try:
        from cutoff.secrets import resolve_ref

        value = resolve_ref(SecretRef(ref["kind"], ref.get("path"), ref.get("locator")))
    except Exception:
        return None
    if value is None or fingerprint(value.reveal()) != fp:
        return None
    return value


# commands --------------------------------------------------------------------------------

NO_MATCH = "No credentials matched these filters. No provider requests sent."


def _adapter(secret: Secret):
    from cutoff.providers import resolve

    return resolve(secret)


def _where(t: Target) -> str:
    first = t.places[0] if t.places else {}
    more = f" (+{len(t.places) - 1} more)" if len(t.places) > 1 else ""
    return f"{first.get('agent')}: {first.get('path')}{more}"


def _row(state: str, t: Target) -> list[str]:
    """A credential as ``STATE provider FINGERPRINT``, then its kind and where it was found
    on indented lines. The fingerprint is never shortened."""
    s = t.secret
    return [
        _safe(f"{state:<11} {s.provider} {s.fingerprint}"),
        _safe(f"  {s.kind} {s.preview}"),
        _safe(f"  found in {_where(t)}"),
    ]


class _Stopped(Exception):
    pass


def _parallel(fn, targets: list[Target], *, progress: Progress | None = None, verb: str = ""):
    """``fn(target, stop)`` for every target on up to 8 daemon threads. Ctrl-C stops the
    queue and returns at once; requests in flight are abandoned, not waited for."""
    if not targets:
        return []
    results: list[Any] = [None] * len(targets)
    stop = threading.Event()
    lock = threading.Lock()
    queue = iter(range(len(targets)))
    done = Counter()

    def worker() -> None:
        while not stop.is_set():
            with lock:
                i = next(queue, None)
            if i is None:
                return
            try:
                results[i] = fn(targets[i], stop)
            except _Stopped:
                return
            done.add("n")

    def state() -> str:
        return f"{verb} {done.get('n')} of {len(targets)}."

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(8, len(targets)))]
    for t in threads:
        t.start()
    try:
        for t in threads:
            while t.is_alive():
                t.join(0.1)
                if progress is not None:
                    progress.poll(state())
    except KeyboardInterrupt:
        stop.set()
        raise
    return results


def _load(args: argparse.Namespace) -> list[Target] | int:
    try:
        return load_targets(args)
    except SelectionError as e:
        say(f"cutoff {getattr(args, 'command', None) or 'revoke'}: {e}")
        return EXIT_USAGE


def _no_response(r: ProbeResult) -> bool:
    return bool(getattr(r, "no_response", False))


def _probe_word(r: ProbeResult) -> str:
    return {
        ProbeStatus.LIVE: "accepted",
        ProbeStatus.REVOKED: "rejected",
        ProbeStatus.UNKNOWN: "unverified",
        ProbeStatus.SKIPPED: "not checked",
    }[r.status]


def _probe_note(r: ProbeResult) -> str | None:
    if r.status == ProbeStatus.UNKNOWN:
        if _no_response(r):
            text = r.detail or "no response"
            return text[:1].upper() + text[1:]
        if r.http_status:
            return f"Unverified: provider returned HTTP {r.http_status}"
        return f"Unverified: {r.detail or 'no clear answer'}"
    if r.status == ProbeStatus.SKIPPED:
        if r.detail == "no probe for this provider":
            return "Not checked: no probe for this credential type"
        return f"Not checked: {r.detail or 'not sent'}"
    return None


def probe_summary(results: list[ProbeResult]) -> dict[str, int]:
    words = Tally(_probe_word(r) for r in results)
    return {
        "checked": len(results),
        "accepted": words["accepted"],
        "rejected": words["rejected"],
        "unverified": words["unverified"],
        "not_checked": words["not checked"],
        "no_response": sum(1 for r in results if _no_response(r)),
    }


def probe_exit(results: list[ProbeResult]) -> int:
    """1 when a provider did not answer, 3 when any probe was inconclusive or not possible,
    else 0. Decided from the structured status, never from detail text."""
    if any(_no_response(r) for r in results):
        return EXIT_FAILED
    if any(r.status in (ProbeStatus.UNKNOWN, ProbeStatus.SKIPPED) for r in results):
        return EXIT_UNVERIFIED
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    from cutoff.providers import with_retry

    targets = _load(args)
    if isinstance(targets, int):
        return targets
    ctx = ProviderContext(timeout=args.timeout)

    def one(t: Target, stop: threading.Event) -> ProbeResult:
        if not args.live:
            return ProbeResult(
                t.secret.provider,
                t.secret.fingerprint,
                ProbeStatus.SKIPPED,
                detail="not sent; pass --live to contact the provider",
            )

        def sleep(wait: float) -> None:
            if stop.wait(wait):
                raise _Stopped

        def call() -> ProbeResult:
            try:
                return _adapter(t.secret).probe(t.secret, ctx)
            except Exception as e:
                return ProbeResult(
                    t.secret.provider,
                    t.secret.fingerprint,
                    ProbeStatus.UNKNOWN,
                    detail=f"probe failed ({type(e).__name__})",
                )

        return with_retry(call, budget=args.timeout * 3, sleep=sleep)

    progress = Progress()
    if args.live and targets:
        progress.start(f"Probing {plural(len(targets), 'credential')}.")
    results = _parallel(one, targets, progress=progress, verb="Probed")
    if args.json:
        out = _dump(targets, "probes", results)
        if args.live:
            out["summary"] = probe_summary(results)
        print(json.dumps(out, indent=2))
        return probe_exit(results) if args.live else 0
    if not targets:
        emit([NO_MATCH])
        return 0
    lines: list[str] = []
    if args.live:
        s = probe_summary(results)
        counts = [
            f"{s[k]} {k.replace('_', ' ')}"
            for k in ("accepted", "rejected", "unverified", "not_checked")
            if s[k]
        ]
        lines.append(f"Checked {plural(len(results), 'credential')}: {', '.join(counts)}.")
        if s["accepted"]:
            lines.append("Accepted means the credential still works.")
    else:
        lines.append(
            f"Dry run: {plural(len(targets), 'credential')} selected. Nothing was sent. "
            "Re-run with --live to probe."
        )
    rows = []
    for t, r in zip(targets, results, strict=True):
        state = _probe_word(r).upper() if args.live else "NOT SENT"
        group = _row(state, t)
        note = _probe_note(r) if args.live else None
        if note:
            group.append(_safe(f"  {note}"))
        rows.append(group)
    lines += _sampled(rows, args.details, [t.secret.provider for t in targets])
    emit(lines, details=args.details)
    unanswered = sum(1 for r in results if _no_response(r))
    if unanswered:
        say(
            f"cutoff probe: {unanswered} provider(s) did not answer (network error), so those "
            "keys are unverified. Check the network or proxy, then run the probe again."
        )
    return probe_exit(results) if args.live else 0


def _sampled(rows: list[list[str]], details: bool, providers: list[str]) -> list[str]:
    """Every row, or on a terminal with more than 50, a count per provider and 10 rows."""
    out: list[str] = []
    shown = rows
    if sample(sys.stdout, len(rows), details):
        by = Tally(providers)
        out += ["", "By provider: " + ", ".join(f"{n} {p}" for p, n in by.most_common())]
        shown = rows[:SAMPLE_ROWS]
    for group in shown:
        out += ["", *group]
    if len(shown) < len(rows):
        out += ["", f"Showing {len(shown)} of {len(rows)}. Use --details for all rows."]
    return out


def _plan_rows(plans: list[tuple[Any, Target, list[RevokeStep]]]) -> list[list[str]]:
    rows = []
    for _, t, steps in plans:
        auto = any(s.automated for s in steps)
        group = _row("AUTOMATED" if auto else "MANUAL", t)
        for step in steps:
            group.append(_safe(f"  {'' if step.automated else 'Manual: '}{step.description}"))
            for extra in (step.method, step.manual_url):
                if extra:
                    group.append(_safe(f"    {extra}"))
        rows.append(group)
    return rows


def cmd_revoke(args: argparse.Namespace) -> int:
    if args.execute and "-" in args.env_file and not args.yes:
        return _usage(
            "--env-file - reads the credentials from stdin, so there is no terminal left to "
            "confirm on. Pass --yes, or pass a file path to review the plan first."
        )
    targets = _load(args)
    if isinstance(targets, int):
        return targets
    plan_ctx = ProviderContext(dry_run=True, timeout=args.timeout)
    plans = []
    for t in targets:
        adapter = _adapter(t.secret)
        plans.append((adapter, t, adapter.plan(t.secret, plan_ctx)))
    listed = False
    if not args.json:
        if not targets:
            emit([NO_MATCH])
            return 0
        auto = sum(1 for _, _, steps in plans if any(s.automated for s in steps))
        manual = len(plans) - auto
        lines = [
            f"Plan: revoke {plural(len(targets), 'credential')}"
            f" ({auto} automated, {manual} manual)."
        ]
        rows = _plan_rows(plans)
        lines += _sampled(rows, args.details, [t.secret.provider for t in targets])
        listed = not sample(sys.stdout, len(rows), args.details)
        emit(lines, details=args.details)
        print()
    if not args.execute:
        results = [a.revoke(t.secret, plan_ctx) for a, t, _ in plans]
        if args.json:
            print(json.dumps(_dump(targets, "revokes", results), indent=2))
        else:
            emit(
                [
                    "Dry run: nothing was sent or written. Re-run with --execute to revoke, "
                    "check that each provider rejects the key, and record a signed receipt."
                ]
            )
        return 0
    if not targets:
        print(json.dumps(empty_receipt(args.deadline), indent=2))
        return 0
    if not args.yes and not _confirm(plans, listed):
        return EXIT_USAGE
    progress = Progress()
    counts = Counter()
    progress.start(
        f"Revoking {plural(len(targets), 'credential')}, then checking each one for up to "
        f"{args.deadline:g} s."
    )

    def state() -> str | None:
        r, c = counts.get("revoked"), counts.get("checked")
        if not r and not c:
            return None
        return f"Revocations answered: {r} of {len(targets)}. Checked: {c} of {len(targets)}."

    try:
        receipt = run_waiting(
            lambda: revoke_and_prove(
                targets, timeout=args.timeout, deadline=args.deadline, on_event=counts.add
            ),
            progress=progress,
            state=state,
        )
    except KeyboardInterrupt:
        say(
            "\nStopped. Some requests may already have reached providers. Check the "
            "credentials before retrying."
        )
        return 130
    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        print_receipt(receipt, details=args.details)
    return receipt_exit(receipt)


def _usage(msg: str) -> int:
    say(f"cutoff revoke: {msg}")
    return EXIT_USAGE


def empty_receipt(deadline: float) -> dict[str, Any]:
    """The receipt shape for an execute run that matched nothing: same keys, no work."""
    return {
        "receipt_id": None,
        "started_at": None,
        "deadline_s": deadline,
        "revokes": [],
        "verification": [],
        "resources": [],
        "time_to_close_ms": None,
        "credentials": [],
        "evidence": None,
    }


def revoke_and_prove(
    targets: list[Target],
    *,
    timeout: float = 10.0,
    deadline: float = DEFAULT_DEADLINE,
    on_event=None,
) -> dict[str, Any]:
    """Revoke, probe until rejected, and append a signed ``revoke`` entry to the ledger.
    Returns the receipt (the ledger payload plus ``evidence``)."""
    from cutoff.control import killer
    from cutoff.evidence import Ledger

    started_at = time.time()
    ctx = ProviderContext(dry_run=False, timeout=timeout)
    result = killer.revoke_and_prove(
        [t.secret for t in targets],
        ctx=ctx,
        provider_for=_adapter,
        probe_timeout=deadline,
        on_event=on_event,
    )
    receipt: dict[str, Any] = {
        "receipt_id": "rev_" + uuid.uuid4().hex[:12],
        "started_at": started_at,
        "deadline_s": deadline,
        **result,
        "credentials": [
            {"fingerprint": t.secret.fingerprint, "places": t.places, "finding_ids": t.finding_ids}
            for t in targets
        ],
    }
    try:
        entry = Ledger().append("revoke", receipt)
        receipt["evidence"] = {"seq": entry["seq"], "hash": entry["hash"]}
    except Exception as e:
        receipt["evidence"] = {"error": f"{type(e).__name__}: {e}"}
    return receipt


def resource_state(res: dict[str, Any], revoke: dict[str, Any]) -> str:
    """closed, manual, unverified (revoked but not confirmed rejected) or failed. Uses the
    recorded ``state`` when the receipt has one."""
    state = res.get("state")
    if state:
        return "unverified" if state == "unproven" else state
    if res.get("closed"):
        return "closed"
    if res.get("manual_required"):
        return "manual"
    return "unverified" if revoke.get("ok") else "failed"


def _states(receipt: dict[str, Any]) -> list[str]:
    revokes = {r.get("fingerprint"): r for r in receipt.get("revokes", [])}
    return [
        resource_state(r, revokes.get(r.get("fingerprint"), {}))
        for r in receipt.get("resources", [])
    ]


def receipt_exit(receipt: dict[str, Any]) -> int:
    states = _states(receipt)
    if "failed" in states:
        return EXIT_FAILED
    if any(s != "closed" for s in states) or (receipt.get("evidence") or {}).get("error"):
        return EXIT_MANUAL
    return 0


def _manual_steps(revoke: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in revoke.get("steps") or [] if not s.get("automated")]


def _safe(value: Any) -> str:
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in str(value))


def _receipt_rows(receipt: dict[str, Any], states: list[str]) -> list[tuple[str, ...]]:
    revokes = {r.get("fingerprint"): r for r in receipt.get("revokes", [])}
    probes = {p.get("fingerprint"): p for p in receipt.get("verification", [])}
    rows = []
    for res, state in zip(receipt.get("resources", []), states, strict=True):
        fp = res.get("fingerprint", "")
        rev = revokes.get(fp, {})
        probe = probes.get(fp, {})
        manual = _manual_steps(rev) if state != "closed" else []
        revoked = "yes" if rev.get("ok") else "manual" if state == "manual" else "FAILED"
        if state == "closed":
            closed = "yes"
        elif probe.get("status") == "live":
            closed = "NO, live"
        else:
            closed = "unverified" if rev.get("ok") else "no"
        ttc = res.get("time_to_close_ms")
        rows.append(
            (
                res.get("provider", ""),
                fp,
                res.get("kind", ""),
                revoked,
                closed,
                f"{ttc} ms" if ttc is not None else "-",
                str(len(manual)) if manual else "-",
            )
        )
    return rows


HEADER = ("PROVIDER", "FINGERPRINT", "KIND", "REVOKED", "CLOSED", "TIME TO CLOSE", "MANUAL STEPS")


def _table(rows: list[tuple[str, ...]]) -> list[str]:
    rows = [HEADER, *rows]
    widths = [max(len(_safe(r[i])) for r in rows) for i in range(len(HEADER))]
    return [
        "  ".join(_safe(c).ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows
    ]


def _attention(receipt: dict[str, Any], states: list[str]) -> list[str]:
    revokes = {r.get("fingerprint"): r for r in receipt.get("revokes", [])}
    probes = {p.get("fingerprint"): p for p in receipt.get("verification", [])}
    deadline = receipt.get("deadline_s", DEFAULT_DEADLINE)
    notes: list[str] = []
    for res, state in zip(receipt.get("resources", []), states, strict=True):
        fp = res.get("fingerprint", "")
        rev = revokes.get(fp, {})
        who = f"{res.get('provider')} {fp}"
        if state == "manual":
            notes.append(f"  Manual action  {who}")
            for s in _manual_steps(rev):
                notes.append(f"      {s.get('description')}")
                for extra in (s.get("method"), s.get("manual_url")):
                    if extra:
                        notes.append(f"      {extra}")
        elif state == "failed":
            notes.append(f"  Revoke failed  {who}")
            notes.append(f"      {rev.get('detail') or 'no detail'}")
        elif state == "unverified":
            why = probes.get(fp, {}).get("detail") or probes.get(fp, {}).get("status")
            notes.append(f"  Unverified  {who}")
            notes.append(
                f"      Revoked, but not confirmed rejected within {deadline:g} s "
                f"({why or 'no answer'}). Check again later with cutoff probe --live."
            )
    ev = receipt.get("evidence") or {}
    if ev.get("error"):
        notes.append(f"  Evidence not written  {ev['error']}")
    return ["", "Needs attention:", *(_safe(n) for n in notes)] if notes else []


def receipt_lines(receipt: dict[str, Any], *, narrow: bool = False) -> list[str]:
    """The outcome first, then what needs attention, then one row per credential (a table,
    or below 80 columns ``STATE provider FINGERPRINT`` with indented details)."""
    states = _states(receipt)
    n = len(states)
    closed = states.count("closed")
    code = receipt_exit(receipt)
    others = ", ".join(
        f"{states.count(s)} {s}" for s in ("manual", "unverified", "failed") if s in states
    )
    lines = [
        f"Revoke {'complete' if code == 0 else 'incomplete'}. {closed} of "
        f"{plural(n, 'credential')} confirmed closed" + (f"; {others}." if others else ".")
    ]
    lines += _attention(receipt, states)
    lines += ["", f"Receipt {receipt.get('receipt_id')}"]
    rows = _receipt_rows(receipt, states)
    if narrow:
        for (provider, fp, kind, revoked, closed_col, ttc, _), state in zip(
            rows, states, strict=True
        ):
            lines.append(_safe(f"  {state:<11} {provider} {fp}"))
            lines.append(_safe(f"      {kind}, revoked {revoked}, closed {closed_col}, {ttc}"))
    else:
        lines += _table(rows)
    ms = receipt.get("time_to_close_ms")
    lines.append(f"Time to close: {ms} ms" if n and closed == n else f"Elapsed: {ms} ms")
    ev = receipt.get("evidence") or {}
    if not ev.get("error"):
        lines.append(
            f"Evidence: seq {ev.get('seq')}, hash {str(ev.get('hash'))[:16]}. "
            "Check it with cutoff evidence verify."
        )
    return lines


def print_receipt(receipt: dict[str, Any], details: bool = False) -> None:
    table = _table(_receipt_rows(receipt, _states(receipt)))
    narrow = compact() or (is_tty(sys.stdout) and len(table[0]) > width())
    emit(receipt_lines(receipt, narrow=narrow), details=details)


def _confirm(plans: list[tuple[Any, Target, list[RevokeStep]]], listed: bool) -> bool:
    """Show what will be revoked on stderr and ask there. Without a terminal on stdin and
    stderr nothing is asked and nothing is revoked."""
    by = Tally(t.secret.provider for _, t, _ in plans)
    manual = sum(1 for _, _, steps in plans if not any(s.automated for s in steps))
    lines = [
        f"cutoff revoke: {plural(len(plans), 'credential')} selected: "
        + ", ".join(f"{n} {p}" for p, n in by.most_common())
        + (f"; {manual} need manual steps" if manual else "")
        + "."
    ]
    if not listed:
        lines += [_safe(f"  {t.secret.provider} {t.secret.fingerprint}") for _, t, _ in plans]
    for line in lines:
        sys.stderr.write(line + "\n")
    if not (is_tty(sys.stdin) and is_tty(sys.stderr)):
        say(
            "cutoff revoke: Confirmation required. Review the plan, then pass --yes to run "
            "without a terminal."
        )
        return False
    sys.stderr.write("Revoke these credentials at their providers? This cannot be undone. [y/N] ")
    sys.stderr.flush()
    answer = sys.stdin.readline().strip().lower()
    if answer in ("y", "yes"):
        return True
    say("Aborted. No credentials were revoked.")
    return False


def _dump(targets: list[Target], key: str, results: list) -> dict[str, Any]:
    out = [
        {
            "secret": to_dict(t.secret),
            "places": t.places,
            "finding_ids": t.finding_ids,
            key[:-1]: to_dict(r),
        }
        for t, r in zip(targets, results, strict=True)
    ]
    return {key: out}
