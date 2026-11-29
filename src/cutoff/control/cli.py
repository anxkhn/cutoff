"""`cutoff serve|status|runs|kill|drill|resume|evidence`."""

from __future__ import annotations

import argparse
import errno
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from cutoff import config
from cutoff.term import (
    SAMPLE_ROWS,
    Counter,
    Progress,
    compact,
    emit,
    plural,
    run_waiting,
    sample,
    say,
    width,
    wrap,
)

KILL_EPILOG = """\
Cutoff stops the selected runs and revokes their attached credentials. Revocation cannot be
undone. Use --dry-run to review the plan or --no-revoke to stop runs without revoking keys.

Before it revokes anything, kill prepares a plan. When a credential in the plan would be
revoked at a provider outside this machine, kill lists it and asks first. Only credentials
in the plan you approve are revoked; one attached after the plan was shown is left alone and
reported. --yes revokes everything in scope without asking. Without a terminal to ask on,
kill stops the runs, revokes nothing outside this machine and exits 3.

Ctrl-C stops waiting. A kill already sent to the control plane keeps running there, so check
`cutoff status` before you retry.

exit codes:
  0    Every target stopped and every credential confirmed closed (or --dry-run,
       --no-revoke).
  2    Usage error, unknown run, cancelled, control plane error, or no answer after the kill
       was sent (its outcome is unknown).
  3    A halt failed, a credential is not confirmed closed, needs manual steps or was left
       out of the approved plan, or the kill could not write its evidence.
  130  Interrupted.
"""

DRILL_EPILOG = """\
A drill stops the selected runs. By default it checks credentials without revoking them.
--revoke revokes credentials and cannot be undone. --no-revoke skips the credential checks.

Without RUN_ID or --all, the drill starts two temporary processes, stops them, and checks
that they are gone and that the gate denies a sample tool call.

exit codes:
  0    Drill passed: every target stopped (and, with --revoke, every credential confirmed
       closed).
  2    Usage error, unknown run, cancelled, control plane error, or no answer after the
       drill was sent (its outcome is unknown).
  3    A halt or a post-drill check failed, or a credential is not confirmed closed, needs
       manual steps or was left out of the approved plan.
  130  Interrupted.
"""

VERIFY_EPILOG = """\
Without --pubkey (or CUTOFF_EVIDENCE_PUBKEY) the ledger is checked against the key in
$CUTOFF_HOME/keys, and anyone who can write there can re-sign a rewritten ledger. For an
audit, export the key once with `cutoff evidence pubkey`, keep it elsewhere, and verify with
--pubkey. Keep the last seq and hash from each kill report off the host too and check them
with --expect-seq and --expect-hash: only an outside copy catches a ledger that was rolled
back.

An empty ledger with no signing key, head or pinned key exits 0 and says no evidence was
recorded.

exit codes: 0 valid (or nothing recorded), 1 broken, 2 usage error
"""


def port(value: str) -> int:
    try:
        n = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid port {value!r}") from e
    if not 0 <= n <= 65535:
        raise argparse.ArgumentTypeError(f"port {n} is out of range (0-65535)")
    return n


def non_negative(value: str) -> int:
    try:
        n = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid number {value!r}") from e
    if n < 0:
        raise argparse.ArgumentTypeError("must be 0 (all) or more")
    return n


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("serve", help="run the local control plane API")
    p.add_argument(
        "--port",
        type=port,
        default=config.DEFAULT_PORT,
        help=f"listen on this port (default: {config.DEFAULT_PORT}; 0 chooses a free port)",
    )
    p.add_argument("--host", default="127.0.0.1", help="listen on this address")
    p.add_argument("-v", "--verbose", action="store_true", help="log requests (no bodies)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("status", help="control plane status and the last kill")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("runs", help="list registered agent runs")
    p.add_argument("--status", choices=["running", "halted", "finished"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_runs)

    p = sub.add_parser(
        "kill",
        help="halt a run tree (or everything) and revoke its credentials",
        epilog=KILL_EPILOG,
    )
    p.add_argument("run_id", nargs="?", metavar="RUN_ID", help="the run tree to stop")
    p.add_argument("--all", action="store_true", help="halt every run and set the global halt")
    p.add_argument("--reason", required=True)
    p.add_argument("--no-revoke", action="store_true", help="stop runs without revoking keys")
    p.add_argument(
        "--dry-run", action="store_true", help="show the plan; change nothing, record nothing"
    )
    p.add_argument("--yes", action="store_true", help="revoke everything in scope without asking")
    p.add_argument("--details", action="store_true", help="show every row in full")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_kill)

    p = sub.add_parser(
        "drill",
        help="rehearse a halt with temporary processes, or on RUN_ID or --all",
        epilog=DRILL_EPILOG,
    )
    p.add_argument("run_id", nargs="?", metavar="RUN_ID", help="drill on this run tree")
    p.add_argument(
        "--all", action="store_true", help="halt every run (credentials checked, not revoked)"
    )
    p.add_argument("--reason", default="drill")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument(
        "--revoke", action="store_true", help="revoke credentials; this cannot be undone"
    )
    mode.add_argument("--no-revoke", action="store_true", help="skip credential checks")
    p.add_argument("--yes", action="store_true", help="with --revoke: revoke without asking")
    p.add_argument("--details", action="store_true", help="show every row in full")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_drill)

    p = sub.add_parser(
        "resume",
        help="clear the global halt (previously halted runs stay halted)",
        description="Clear the global halt. Previously halted runs stay halted.",
    )
    p.set_defaults(func=cmd_resume)

    p = sub.add_parser(
        "evidence", help="verify or show the evidence ledger, or print its public key"
    )
    esub = p.add_subparsers(dest="evidence_cmd", metavar="<action>", required=True)
    v = esub.add_parser("verify", help="check hash chain and signatures", epilog=VERIFY_EPILOG)
    v.add_argument(
        "--pubkey",
        type=Path,
        help="verify with this PEM public key (default $CUTOFF_EVIDENCE_PUBKEY)",
    )
    v.add_argument("--ledger", type=Path, help="ledger file (default $CUTOFF_HOME)")
    v.add_argument("--expect-seq", type=int, help="fail unless the ledger has this entry")
    v.add_argument("--expect-hash", help="fail unless the ledger has an entry with this hash")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_evidence_verify)
    s = esub.add_parser("show", help="print ledger entries")
    s.add_argument("--last", type=non_negative, default=20, help="entries to show (0 = all)")
    s.add_argument("--ledger", type=Path, help="ledger file (default $CUTOFF_HOME)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_evidence_show)
    k = esub.add_parser("pubkey", help="print the ledger's Ed25519 public key (PEM)")
    k.set_defaults(func=cmd_evidence_pubkey)


def _client():
    from cutoff.control.client import Client

    c = Client()
    return c if c.up() else None


def _plane():
    from cutoff.control.plane import ControlPlane

    return ControlPlane()


def _err(msg: str, cmd: str = "") -> int:
    say(f"cutoff{' ' + cmd if cmd else ''}: {msg}")
    return 2


def _safe(value: Any) -> str:
    """Server data (labels, run ids, target fields) without control characters, so a run
    cannot rewrite the operator's terminal."""
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in str(value))


def _call(remote, local):
    """A read-only request: the server when it answers, else the local store."""
    from cutoff.control.client import ServerError
    from cutoff.control.plane import BadRequest, Conflict, NotFound

    try:
        c = _client()
        if c is not None:
            try:
                return remote(c), None
            except ConnectionError:
                pass
        return local(_plane()), None
    except (ServerError, NotFound, BadRequest, Conflict, ValueError) as e:
        return None, str(e)


class _Interrupted(Exception):
    pass


def _local_state(counts: Counter) -> str | None:
    parts = [
        (counts.get("halted"), "halt finished", "halts finished"),
        (counts.get("revoked"), "revocation answered", "revocations answered"),
        (counts.get("checked"), "credential checked", "credentials checked"),
    ]
    shown = [f"{n} {one if n == 1 else many}" for n, one, many in parts if n]
    return ("So far: " + ", ".join(shown) + ".") if shown else None


def _mutate(what: str, remote, local, *, start: str | None = None):
    """Send a kill, drill or resume. It runs in this process only when no control plane
    answers before anything is sent. Once a request is sent, a lost answer is reported as
    an unknown outcome and never replayed here."""
    from cutoff.control.client import ServerError
    from cutoff.control.plane import BadRequest, Conflict, NotFound

    progress = Progress()
    c = _client()
    if c is not None:
        if start:
            progress.start(f"{start} Ctrl-C stops waiting for the server.")
        try:
            return run_waiting(lambda: remote(c), progress=progress), None
        except KeyboardInterrupt:
            say(
                f"\nStopped waiting. The server may still finish the {what}. "
                "Check cutoff status before retrying."
            )
            raise _Interrupted from None
        except ConnectionError:
            return None, (
                f"No response after sending the {what}. Its outcome is unknown. "
                "Check cutoff status."
            )
        except ServerError as e:
            return None, str(e)
    counts = Counter()
    plane = _plane()
    plane.on_event = counts.add
    if start:
        progress.start(start)
    try:
        result = run_waiting(
            lambda: local(plane), progress=progress, state=lambda: _local_state(counts)
        )
        return result, None
    except KeyboardInterrupt:
        say(
            f"\nStopped. The {what} did not finish: some runs may be halted and some requests "
            "may already have reached providers. Check cutoff status before retrying."
        )
        raise _Interrupted from None
    except (NotFound, BadRequest, Conflict, ValueError, LookupError) as e:
        return None, str(e)


def cmd_serve(args) -> int:
    from cutoff.control.server import serve

    try:
        return serve(args.port, args.host, args.verbose)
    except OSError as e:
        msg = f"cannot listen on {args.host}:{args.port}: {e.strerror or e}"
        if e.errno == errno.EADDRINUSE:
            msg += (
                ". Another control plane may already be running (check `cutoff status`); to "
                f"run a second one, pass --port N and export CUTOFF_URL=http://{args.host}:N"
            )
        return _err(msg)


def cmd_status(args) -> int:
    c = _client()
    st = c.status() if c else _plane().status()
    st = {**st, "server": c.url if c else None}
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    lines = [
        f"server: {st['server']}"
        if st["server"]
        else "server: not running (read from the local store); start it with `cutoff serve`"
    ]
    r = st["runs"]
    lines.append(
        f"runs: {r.get('running', 0)} running, {r.get('halted', 0)} halted, "
        f"{r.get('finished', 0)} finished"
    )
    lines.append(f"global halt: {'ON' if st['global_halt'] else 'off'}")
    lk = st.get("last_kill")
    if lk:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(lk["started_at"]))
        kind = "drill" if lk["drill"] else "kill"
        lines.append(f"last {kind}: {_safe(lk['kill_id'])} at {when}, reason {lk['reason']!r}")
        if lk.get("status") == "started":
            lines.append(
                "  Result pending. Check cutoff status again."
                if st["server"]
                else "  No completed report. Verify run and credential state before retrying."
            )
        else:
            lines.append(
                f"  {lk['halts_ok']} of {plural(lk['halts'], 'stop target')} confirmed; "
                f"{lk['closed']} of {plural(lk['resources'], 'credential')} confirmed closed; "
                f"{lk['time_to_close_ms']} ms"
            )
    emit(lines)
    return 0


def cmd_runs(args) -> int:
    from cutoff.models import to_dict

    c = _client()
    runs = c.runs(args.status) if c else [to_dict(r) for r in _plane().list_runs(args.status)]
    if args.json:
        print(json.dumps(runs, indent=2))
        return 0
    if not runs:
        print("no runs")
        return 0
    cols = width()
    lines = []
    for r in runs:
        budget = ""
        if r.get("budget_usd") is not None:
            budget = f" ${r['spent_usd']:.2f}/{r['budget_usd']:.2f}"
        parent = f" parent={_safe(r['parent_id'])}" if r.get("parent_id") else ""
        head = (
            f"{_safe(r['run_id'])}  {_safe(r['status']):<8} {_safe(r['agent']):<10}"
            f" pid={_safe(r.get('pid') or '-')}"
            f" creds={len(r.get('credentials') or [])}{budget}{parent}"
        )
        label = _safe(r["label"]) if r.get("label") else ""
        if label and len(head) + 2 + len(label) <= cols and label.isascii():
            lines.append(f"{head}  {label}")
            continue
        lines.append(head)
        if label:
            lines += wrap(label, cols, "    ", "    ", elide=False)
    emit(lines, details=True)
    return 0


# kill and drill reports ----------------------------------------------------------------------

_ATTENTION = {
    "failed": "Revoke failed",
    "unverified": "Unverified",
    "manual": "Manual action",
    "not_attempted": "Not attempted",
}


def _states(rep: dict[str, Any]) -> list[str]:
    """Each credential's state. Reports from older versions carry no ``state``; theirs is
    worked out from the booleans."""
    revokes = {r.get("fingerprint"): r for r in rep.get("revokes", []) if isinstance(r, dict)}
    out = []
    for r in rep.get("resources", []):
        if r.get("state"):
            out.append(r["state"])
        elif r.get("closed"):
            out.append("closed")
        elif rep.get("dry_run"):
            out.append("planned")
        elif not rep.get("revoke", True):
            out.append("not_checked")
        elif r.get("manual_required"):
            out.append("manual")
        elif rep.get("revoke_dry_run"):
            out.append("unknown")
        else:
            ok = revokes.get(r.get("fingerprint"), {}).get("ok")
            out.append("unverified" if ok else "failed")
    return out


def _target_text(t: dict[str, Any]) -> str:
    what = " ".join(f"{k}={v}" for k, v in t.items() if k not in ("type", "reason", "run_id"))
    return _safe(f"{t.get('type')} {what}".strip())


def _targets_phrase(halts: list[dict[str, Any]]) -> str:
    types = {h.get("target", {}).get("type") for h in halts}
    if types == {"process"}:
        return plural(len(halts), "process", "processes")
    return plural(len(halts), "stop target")


def _halt_part(halts: list[dict[str, Any]]) -> str:
    if not halts:
        return "nothing running to stop"
    ok = sum(1 for h in halts if h.get("ok"))
    return f"{ok} of {plural(len(halts), 'stop target')} confirmed"


def _headline(rep: dict[str, Any], states: list[str], code: int) -> list[str]:
    halts = rep.get("halts", [])
    n = len(states)
    if rep.get("dry_run"):
        runs = len(rep.get("run_ids", []))
        stop = f"{_targets_phrase(halts)} would be stopped" if halts else "nothing running to stop"
        creds = f"{plural(n, 'credential')} in scope" if n else "No credentials in scope"
        return [
            f"Dry run: {plural(runs, 'run')} in scope, {stop}.",
            f"{creds}. No provider requests sent.",
        ]
    closed = states.count("closed")
    halt = _halt_part(halts)
    if rep.get("drill"):
        if not rep.get("revoke", True):
            creds = "credential checks skipped"
        elif rep.get("revoke_dry_run"):
            probed = sum(1 for s in states if s in ("accepted", "rejected", "unknown"))
            creds = "credentials checked; none revoked" if probed else "no credentials checked"
        else:
            creds = f"{closed} of {plural(n, 'credential')} confirmed closed"
        verdict = "Drill passed." if code == 0 else "Drill failed."
        return [verdict, f"{halt[:1].upper()}{halt[1:]}; {creds}."]
    if not rep.get("revoke", True):
        if code == 0:
            return ["Halt complete. Revocation skipped."]
        return [f"Halt incomplete. {halt[:1].upper()}{halt[1:]}. Revocation skipped."]
    creds = f"{closed} of {plural(n, 'credential')} confirmed closed" if n else "no credentials"
    word = "complete" if code == 0 else "incomplete"
    return [f"Kill {word}. {halt[:1].upper()}{halt[1:]}; {creds}."]


def _attention(rep: dict[str, Any], states: list[str]) -> list[str]:
    revokes = {r.get("fingerprint"): r for r in rep.get("revokes", []) if isinstance(r, dict)}
    probes = {p.get("fingerprint"): p for p in rep.get("verification", []) if isinstance(p, dict)}
    out: list[str] = []
    for h in rep.get("halts", []):
        if not h.get("ok"):
            out.append(f"  Halt failed  {_target_text(h.get('target', {}))}")
            if h.get("detail"):
                out.append(f"      {_safe(h['detail'])}")
    for r, state in zip(rep.get("resources", []), states, strict=True):
        label = _ATTENTION.get(state)
        if label is None:
            continue
        fp = r.get("fingerprint")
        rev = revokes.get(fp, {})
        out.append(_safe(f"  {label}  {r.get('provider')} {fp}"))
        if state == "manual":
            steps = [s for s in rev.get("steps") or [] if not s.get("automated")]
            for s in steps:
                out.append(_safe(f"      {s.get('description')}"))
                for extra in (s.get("method"), s.get("manual_url")):
                    if extra:
                        out.append(_safe(f"      {extra}"))
            if not steps and rev.get("detail"):
                out.append(_safe(f"      {rev['detail']}"))
        elif state == "failed":
            out.append(_safe(f"      {rev.get('detail') or 'no detail'}"))
        elif state == "unverified":
            why = probes.get(fp, {}).get("detail") or "no answer"
            out.append(
                _safe(
                    f"      Revoked, but the provider did not reject it in time ({why}). "
                    "Check again with cutoff probe --live."
                )
            )
        elif state == "not_attempted":
            out.append("      Not in the approved plan; nothing was sent for it.")
    checks = rep.get("checks") or {}
    if checks and not checks.get("passed", True):
        out.append("  Drill check failed")
    for e in rep.get("errors") or []:
        out.append(_safe(f"  Error  {e}"))
    ev = rep.get("evidence") or {}
    if ev.get("error"):
        out.append(_safe(f"  Evidence not written  {ev['error']}"))
    return ["", "Needs attention:", *out] if out else []


def _credential_rows(rep: dict[str, Any], states: list[str], narrow: bool) -> list[list[str]]:
    """One group of lines per credential: state, provider and the full fingerprint first;
    below 80 columns the kind and preview go on an indented second line."""
    rows = []
    for r, state in zip(rep.get("resources", []), states, strict=True):
        ttc = r.get("time_to_close_ms")
        when = f"  {ttc} ms" if ttc is not None else ""
        head = f"  {state:<13} {r.get('provider', '')} {r.get('fingerprint')}"
        kind = f"{r.get('kind', '')} {r.get('preview', '')}".strip()
        if narrow:
            rows.append([_safe(head + when)] + ([_safe(f"      {kind}")] if kind else []))
        else:
            rows.append([_safe(f"{head}  {kind}{when}")])
    return rows


def report_lines(rep: dict[str, Any], *, details: bool = False) -> list[str]:
    """A kill or drill report: the outcome first, then what needs attention, then the
    details."""
    kind = "drill" if rep.get("drill") else "kill"
    dry = bool(rep.get("dry_run"))
    states = _states(rep)
    code = _report_exit(rep)
    lines = _headline(rep, states, code)
    lines += _attention(rep, states)
    checks = rep.get("checks") or {}
    if checks.get("synthetic"):
        lines += [
            "",
            f"Processes gone: {'yes' if checks.get('processes_gone') else 'no'}",
            "Gate denied the sample tool call: "
            + ("yes" if checks.get("gate_after_kill") == "deny" else "no"),
        ]
    target = f"run {_safe(rep['run_id'])}" if rep.get("run_id") else "all runs"
    lines += ["", f"{kind} {_safe(rep['kill_id'])}: {target}, reason {_safe(repr(rep['reason']))}"]
    lines.append(f"Runs {'in scope' if dry else 'marked halted'}: {len(rep.get('run_ids', []))}")
    halts = rep.get("halts", [])
    if halts:
        lines.append("Stop targets:")
        for h in halts:
            state = h.get("state") or ("stopped" if h.get("ok") else "failed")
            lines.append(f"  {state:<13} {_target_text(h.get('target', {}))}")
    res = rep.get("resources", [])
    if res:
        lines.append("Credentials:")
        rows = _credential_rows(rep, states, compact())
        if sample(sys.stdout, len(res), details):
            counts = ", ".join(f"{states.count(s)} {s}" for s in dict.fromkeys(states))
            lines.append(f"  {counts}")
            lines += [line for group in rows[:SAMPLE_ROWS] for line in group]
            lines.append(f"  Showing {SAMPLE_ROWS} of {len(res)}. Use --details for all rows.")
        else:
            lines += [line for group in rows for line in group]
    ms = rep.get("time_to_close_ms")
    if dry:
        lines.append(f"Plan prepared in {ms} ms")
    elif (
        code == 0
        and rep.get("revoke", True)
        and not rep.get("revoke_dry_run")
        and res
        and all(s == "closed" for s in states)
    ):
        lines.append(f"Time to close: {ms} ms")
    else:
        lines.append(f"Elapsed: {ms} ms")
    ev = rep.get("evidence")
    if isinstance(ev, dict) and not ev.get("error"):
        lines.append(f"Evidence: seq {ev.get('seq')}, hash {str(ev.get('hash'))[:16]}")
    return lines


def print_report(rep: dict[str, Any], details: bool = False) -> None:
    emit(report_lines(rep, details=details), details=details)


def _report_exit(rep: dict[str, Any]) -> int:
    if not all(h["ok"] for h in rep.get("halts", [])):
        return 3
    if rep.get("checks") and not rep["checks"].get("passed", True):
        return 3
    if rep.get("errors") or (rep.get("evidence") or {}).get("error"):
        return 3
    states = _states(rep)
    if "not_attempted" in states:
        return 3
    if rep.get("dry_run") or rep.get("revoke_dry_run") or not rep.get("revoke", True):
        return 0
    return 0 if all(s == "closed" for s in states) else 3


def _real_revocations(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Credentials in a dry-run plan that an adapter would revoke at a provider outside
    this machine."""
    planned = {r.get("fingerprint"): r for r in plan.get("revokes", []) if isinstance(r, dict)}
    return [
        r
        for r in plan.get("resources", [])
        if not r.get("canary") and planned.get(r.get("fingerprint"), {}).get("ok")
    ]


def _confirm_revocation(cmd: str, plan_body: dict[str, Any]) -> tuple[str, list[str]]:
    """Prepare a plan and, when it would revoke credentials outside this machine, show
    them and ask. Returns the choice ("revoke", "halt" for halt only, or "abort") and the
    fingerprints in the plan, which bind the approval."""
    plan, err = _call(lambda c: c.kill(plan_body), lambda p: p.kill(plan_body))
    if err:
        raise _Abort(err)
    approved = sorted({r["fingerprint"] for r in plan.get("resources", []) if r.get("fingerprint")})
    real = _real_revocations(plan)
    if not real:
        return "revoke", approved
    say(
        f"cutoff {cmd}: {plural(len(real), 'credential')} would be revoked at providers outside "
        "this machine. This cannot be undone:"
    )
    for r in real:
        sys.stderr.write(_safe(f"  {r['provider']} {r['fingerprint']}  {r.get('kind', '')}") + "\n")
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        say("No terminal to confirm on, so these credentials will not be revoked.")
        return "halt", approved
    sys.stderr.write("Revoke them? [y]es / [h]alt only / [N]o, cancel: ")
    sys.stderr.flush()
    answer = sys.stdin.readline().strip().lower()
    if answer in ("y", "yes"):
        return "revoke", approved
    if answer in ("h", "halt"):
        return "halt", approved
    return "abort", approved


class _Abort(Exception):
    pass


def _run_hint(err: str) -> str:
    if err.startswith("run ") and err.endswith("not found"):
        return f"{err}; list run ids with `cutoff runs`"
    return err


def _skipped_revocation(cmd: str) -> int:
    say(
        f"cutoff {cmd}: Credentials in scope were not revoked and may still work. To revoke "
        f"them, run this {cmd} again with --yes."
    )
    return 3


def _show(rep: dict[str, Any], args) -> None:
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print_report(rep, getattr(args, "details", False))


def cmd_kill(args) -> int:
    if args.run_id and args.all:
        return _err("give a RUN_ID or --all, not both", "kill")
    if not args.run_id and not args.all:
        return _err("give a RUN_ID or --all", "kill")
    body: dict[str, Any] = {
        "run_id": args.run_id,
        "scope": "all" if args.all else "tree",
        "reason": args.reason,
        "revoke": not args.no_revoke,
        "dry_run": args.dry_run,
    }
    if args.dry_run:
        body["record"] = False
        rep, err = _call(lambda c: c.kill(body), lambda p: p.kill(body))
        if err:
            return _err(_run_hint(err), "kill")
        _show(rep, args)
        return _report_exit(rep)
    if body["revoke"] and not args.yes:
        try:
            choice, approved = _confirm_revocation(
                "kill", {**body, "dry_run": True, "record": False}
            )
        except _Abort as e:
            return _err(_run_hint(str(e)), "kill")
        if choice == "abort":
            return _err("Cancelled. Nothing was halted or revoked.", "kill")
        if choice == "halt":
            body["revoke"] = False
        else:
            body["approved"] = approved
    try:
        rep, err = _mutate(
            "kill",
            lambda c: c.kill(body),
            lambda p: p.kill(body),
            start="Stopping runs and checking credentials.",
        )
    except _Interrupted:
        return 130
    if err:
        return _err(_run_hint(err), "kill")
    _show(rep, args)
    if body["revoke"] is False and not args.no_revoke and rep.get("resources"):
        return _skipped_revocation("kill")
    return _report_exit(rep)


def cmd_drill(args) -> int:
    if args.run_id and args.all:
        return _err("give a RUN_ID or --all, not both", "drill")
    body: dict[str, Any] = {"reason": args.reason, "scope": "all" if args.all else "tree"}
    if args.run_id:
        body["run_id"] = args.run_id
    if args.revoke:
        body["revoke"] = True
    elif args.no_revoke:
        body["revoke"] = False
    declined = False
    if args.revoke and (args.run_id or args.all) and not args.yes:
        plan = {**body, "dry_run": True, "record": False}
        try:
            choice, approved = _confirm_revocation("drill", plan)
        except _Abort as e:
            return _err(_run_hint(str(e)), "drill")
        if choice == "abort":
            return _err("Cancelled. Nothing was halted or revoked.", "drill")
        if choice == "halt":
            body["revoke"] = False
            declined = True
        else:
            body["approved"] = approved
    try:
        rep, err = _mutate(
            "drill",
            lambda c: c.drill(body),
            lambda p: p.drill(body),
            start="Stopping runs and checking credentials.",
        )
    except _Interrupted:
        return 130
    if err:
        return _err(_run_hint(err), "drill")
    _show(rep, args)
    if declined and rep.get("resources"):
        return _skipped_revocation("drill")
    return _report_exit(rep)


def cmd_resume(args) -> int:
    try:
        res, err = _mutate("resume", lambda c: c.resume(), lambda p: p.resume())
    except _Interrupted:
        return 130
    if err:
        return _err(err, "resume")
    print(
        "Global halt cleared. Previously halted runs stay halted."
        if res["cleared"]
        else "No global halt was set."
    )
    return 0


# evidence ------------------------------------------------------------------------------------


def _ledger_arg(path: Path | None) -> str | None:
    """Why an explicit --ledger cannot be used, or None."""
    if path is None:
        return None
    if path.is_dir():
        return f"expected a ledger file, but {path} is a directory. Pass --ledger FILE."
    if not path.exists():
        return f"ledger {path} does not exist. Pass --ledger FILE."
    return None


def cmd_evidence_verify(args) -> int:
    from cutoff.evidence import load_public_key, verify

    bad = _ledger_arg(args.ledger)
    if bad:
        return _err(bad, "evidence verify")
    pub_path = args.pubkey or (
        Path(os.environ["CUTOFF_EVIDENCE_PUBKEY"])
        if os.environ.get("CUTOFF_EVIDENCE_PUBKEY")
        else None
    )
    pub = None
    if pub_path is not None:
        try:
            pub = pub_path.expanduser().read_text()
            load_public_key(pub)
        except OSError as e:
            return _err(f"cannot read {pub_path}: {e.strerror or e}", "evidence verify")
        except ValueError as e:
            return _err(f"{pub_path} is not an Ed25519 public key ({e})", "evidence verify")
    try:
        res = verify(args.ledger, pub, expect_seq=args.expect_seq, expect_hash=args.expect_hash)
    except (OSError, UnicodeDecodeError) as e:
        return _err(f"cannot read the ledger: {e}", "evidence verify")
    empty = res.ok and res.count == 0
    if args.json:
        out = {
            "ok": res.ok,
            "state": "empty" if empty else ("verified" if res.ok else "failed"),
            "count": res.count,
            "errors": res.errors,
            "key_fingerprint": None if empty else res.key_fingerprint,
            "pinned": res.pinned,
            "head": {k: res.head.get(k) for k in ("seq", "hash")} if res.head else None,
        }
        print(json.dumps(out, indent=2))
    elif empty:
        print("No evidence recorded. No signatures checked.")
    elif res.ok:
        key = f"{'pinned' if res.pinned else 'local'} {res.key_fingerprint}"
        emit([f"Verified {plural(res.count, 'entry', 'entries')}. Signing key: {key}."])
    else:
        lines = [f"FAILED: {len(res.errors)} problem(s) in {res.count} entries"]
        lines += [f"  {e}" for e in res.errors]
        emit(lines)
    if not res.pinned and res.count:
        say(
            "cutoff: warning: checked against the local key in $CUTOFF_HOME/keys; anyone who "
            "can write there can re-sign the ledger. For an audit, save the key once with "
            "`cutoff evidence pubkey > cutoff-evidence.pub`, keep that file off this host, and "
            "verify with --pubkey cutoff-evidence.pub."
        )
    return 0 if res.ok else 1


def cmd_evidence_show(args) -> int:
    from cutoff.evidence import Ledger

    bad = _ledger_arg(args.ledger)
    if bad:
        return _err(bad, "evidence show")
    try:
        entries = Ledger(args.ledger).entries()
    except (OSError, UnicodeDecodeError) as e:
        return _err(f"cannot read the ledger: {e}", "evidence show")
    if args.last:
        entries = entries[-args.last :]
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    if not entries:
        print("No evidence recorded.")
        return 0
    lines = []
    for e in entries:
        if "_invalid" in e:
            lines.append("  <invalid line>")
            continue
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("ts", 0)))
        p = e.get("payload") or {}
        extra = ""
        details: list[str] = []
        if e.get("type") in ("kill", "drill"):
            res = p.get("resources", [])
            extra = (
                f" {p.get('kill_id')} reason={p.get('reason')!r} runs={len(p.get('run_ids', []))}"
                f" closed={sum(1 for r in res if r.get('closed'))}/{len(res)}"
                f" {p.get('time_to_close_ms')}ms"
            )
        elif e.get("type") == "revoke" and isinstance(p, dict):
            extra, details = _revoke_entry(p)
        lines.append(
            _safe(f"{e.get('seq'):>5} {when} {e.get('type'):<7} {str(e.get('hash'))[:16]}{extra}")
        )
        lines += [_safe(line) for line in details]
    emit(lines)
    return 0


def _revoke_entry(p: dict[str, Any]) -> tuple[str, list[str]]:
    """Summary and one line per credential for a `cutoff revoke --execute` receipt."""
    from cutoff.providers.cli import resource_state

    res = [r for r in p.get("resources", []) if isinstance(r, dict)]
    revokes = {r.get("fingerprint"): r for r in p.get("revokes", []) if isinstance(r, dict)}
    states = [resource_state(r, revokes.get(r.get("fingerprint"), {})) for r in res]
    counts = ", ".join(
        f"{n}={states.count(n)}" for n in ("manual", "unverified", "failed") if n in states
    )
    extra = (
        f" {p.get('receipt_id')} closed={states.count('closed')}/{len(res)}"
        + (f" {counts}" if counts else "")
        + f" {p.get('time_to_close_ms')}ms"
    )
    lines = []
    for r, state in zip(res, states, strict=True):
        ttc = r.get("time_to_close_ms")
        lines.append(
            f"        {state:<10} {r.get('provider')} {r.get('kind', '')} fp={r.get('fingerprint')}"
            + (f" in {ttc} ms" if ttc is not None else "")
        )
    return extra, lines


def cmd_evidence_pubkey(args) -> int:
    from cutoff.evidence import public_key_pem

    print(public_key_pem(), end="")
    return 0
