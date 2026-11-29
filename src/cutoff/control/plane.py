"""ControlPlane: the operations behind the HTTP API, also used in-process by the CLI."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import threading
import time
from typing import Any

from cutoff import rules
from cutoff.control import budget, drills, haltfiles, killer
from cutoff.control.store import Store, run_from_dict
from cutoff.evidence import Ledger
from cutoff.models import Run, to_dict
from cutoff.providers.base import ProviderContext


class NotFound(LookupError):
    pass


class BadRequest(ValueError):
    pass


class Conflict(ValueError):
    pass


class Forbidden(PermissionError):
    pass


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_run_token() -> str:
    return "crt_" + secrets.token_urlsafe(32)


MAX_CHILDREN = 512
MAX_LABEL = 200
_BEARER = re.compile(r"(?i)\b(bearer|basic|token)(\s+)(\S{8,})")


def redact_label(label: Any) -> str:
    """Labels are shown in `cutoff runs` and stored in the registry, and `cutoff run` builds
    them from the command line, so replace anything that looks like a secret."""
    text = str(label or "")[:4096]
    try:
        from cutoff.secrets import extract_secrets, find_in_text
    except ImportError:
        return text[:MAX_LABEL]
    found = {raw for raw, *_ in find_in_text(text)}
    for word in re.split(r"[\s'\"]+", text):
        if 8 <= len(word) <= 1024:
            found |= {e.raw for e in extract_secrets(word, None)}
            key, sep, value = word.partition("=")
            if sep and value:
                found |= {e.raw for e in extract_secrets(value, key)}
    for raw in sorted(found, key=len, reverse=True):
        if len(raw) >= 8:
            text = text.replace(raw, "<redacted>")
    text = _BEARER.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", text)
    return text[:MAX_LABEL]


def clean_targets(targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Checks every registration (admin too): grace periods are clamped, the docker CLI is
    always ``docker`` from PATH, halt secrets come only from ``CUTOFF_HALT_*`` variables, and
    keys the kill path sets itself cannot be smuggled in."""
    from cutoff.halt.http import ENV_PREFIX, allowed_env
    from cutoff.halt.process import MAX_GRACE_S

    out = []
    for t in targets:
        t = {k: v for k, v in t.items() if not str(k).startswith("_") and k != "run_id"}
        if "grace_s" in t:
            try:
                g = float(t["grace_s"])
            except (TypeError, ValueError):
                g = math.nan
            if math.isfinite(g):
                t["grace_s"] = min(max(g, 0.0), MAX_GRACE_S)
            else:
                del t["grace_s"]
        if t.get("type") == "docker":
            t.pop("cli", None)
        for key in ("token_env", "password_env"):
            if t.get(key) and not allowed_env(t[key]):
                raise BadRequest(f"{key} must name a {ENV_PREFIX}* environment variable")
        out.append(t)
    return out


class ControlPlane:
    def __init__(
        self,
        store: Store | None = None,
        ledger: Ledger | None = None,
        *,
        resolver: killer.Resolver | None = None,
        provider_for: killer.ProviderLookup | None = None,
        provider_ctx: ProviderContext | None = None,
        probe_timeout: float | None = None,
        halt_timeout: float | None = None,
    ):
        self.store = store or Store()
        self.ledger = ledger or Ledger()
        self.resolver = resolver
        self.provider_for = provider_for
        self.provider_ctx = provider_ctx
        self.probe_timeout = probe_timeout
        self.halt_timeout = halt_timeout
        self.on_event: killer.OnEvent | None = None  # progress counts for the local CLI
        self._kill_lock = threading.Lock()
        self._budget_lock = threading.Lock()
        self._budget_kills: set[str] = set()

    # runs

    def register(self, run: Run | dict[str, Any]) -> str:
        return self.register_with_token(run)[0]

    def _limit_child(self, run: Run, caller: str) -> None:
        """What a run token may register under its own run: only processes that belong to its
        run tree (its process targets' groups and descendants, or processes whose environment
        names a run in the tree), only process halt targets, only credentials its run already
        holds (same fingerprint and reference), and no session id owned by another tree."""
        from cutoff.control.killer import targets_for
        from cutoff.halt.process import _scan, _tree, tagged

        parent = self.get_run(caller)
        tree = set(self.store.tree(caller))
        if self.store.count_children(caller) >= MAX_CHILDREN:
            raise Forbidden(f"run {caller} already has {MAX_CHILDREN} child runs")
        if run.container_id:
            raise Forbidden("a run token may not register a container")
        targets = []
        for t in run.halt_targets:
            if t.get("type") != "process":
                raise Forbidden("a run token may only register process halt targets")
            targets.append({"type": "process", "pid": t.get("pid"), "pgid": t.get("pgid")})
        run.halt_targets = targets

        pids = {run.pid} | {t["pid"] for t in targets}
        pgids = {run.pgid} | {t["pgid"] for t in targets}
        pids, pgids = {_pid(p) for p in pids if p is not None}, {_pid(g) for g in pgids if g}
        if pids or pgids:
            snap = _scan()
            allowed = tagged(tree, snap)
            for rid in tree:
                r = self.store.get_run(rid)
                if r is None or r.status == "finished":
                    continue
                for t in targets_for(r):
                    if t.get("type") == "process":
                        roots = {_pid(t.get("pid"))} - {None}
                        groups = {_pid(t.get("pgid"))} - {None}
                        allowed |= _tree(roots, groups, snap.table)  # type: ignore[arg-type]
            allowed |= _tree(allowed, set(), snap.table)
            for p in pids:
                if p not in allowed:
                    raise Forbidden(f"process {p} does not belong to run {caller}")
            for g in pgids:
                members = _tree(set(), {g}, snap.table)  # type: ignore[arg-type]
                if not members or not members <= allowed:
                    raise Forbidden(f"process group {g} does not belong to run {caller}")

        held = {c.fingerprint: c for c in parent.credentials}
        creds = []
        for c in run.credentials:
            h = held.get(c.fingerprint)
            if h is None or c.secret_ref != h.secret_ref:
                raise Forbidden(
                    f"credential {c.fingerprint} is not held by run {caller}; a run token may "
                    "only pass on credentials its run holds"
                )
            creds.append(h)
        run.credentials = creds

        if run.session_id:
            owners = set(self.store.runs_with_session(run.session_id))
            if owners - tree:
                raise Forbidden("session_id belongs to a run outside this run's tree")

    def register_with_token(
        self, run: Run | dict[str, Any], caller: str | None = None
    ) -> tuple[str, str]:
        """Register a run and issue its scoped run token. Only the token's hash is stored.
        ``caller`` is the run id of a run-token caller, which may only register children of
        its own run, limited by ``_limit_child``."""
        kill_on_budget = True
        if isinstance(run, dict):
            kill_on_budget = bool(run.get("kill_on_budget", True))
            try:
                run = run_from_dict(run)
            except (TypeError, ValueError) as e:
                raise BadRequest(str(e)) from e
        if not haltfiles.valid_run_id(run.run_id):
            raise BadRequest("run_id must match [A-Za-z0-9_.-]{1,128}")
        if run.budget_usd is not None and not math.isfinite(run.budget_usd):
            raise BadRequest("budget_usd must be a finite number")
        run.halt_targets = clean_targets(run.halt_targets)
        run.label = redact_label(run.label)
        run.started_at = time.time()
        if caller is not None:
            if run.parent_id != caller:
                raise Forbidden("a run token may only register children of its own run")
            self._limit_child(run, caller)
        run.spent_usd = 0.0
        run.reserved_usd = 0.0
        run.status = "running"
        halted_by = self._halted_by(run.parent_id) if run.parent_id else None
        if halted_by is None and self.global_halt():
            halted_by = "global halt"
        if halted_by:
            run.status = "halted"
        token = new_run_token()
        try:
            self.store.add_run(run, kill_on_budget=kill_on_budget, token_hash=token_hash(token))
        except KeyError as e:
            raise Conflict(str(e)) from e
        except LookupError as e:
            raise BadRequest(str(e)) from e
        if halted_by:
            haltfiles.set_run(run.run_id, f"registered while halted ({halted_by})")
        return run.run_id, token

    def run_for_token(self, token: str) -> str | None:
        if not token or not token.startswith("crt_"):
            return None
        return self.store.run_id_for_token_hash(token_hash(token))

    def get_run(self, run_id: str) -> Run:
        run = self.store.get_run(run_id)
        if run is None:
            raise NotFound(f"run {run_id} not found")
        return run

    def list_runs(self, status: str | None = None) -> list[Run]:
        return self.store.list_runs(status)

    def processes_running(self, run_id: str) -> bool:
        from cutoff.control.killer import targets_for
        from cutoff.halt.process import is_running

        run = self.store.get_run(run_id)
        if run is None:
            return False
        return any(is_running(t) for t in targets_for(run) if t.get("type") == "process")

    def finish(self, run_id: str) -> None:
        """Mark a running run finished and release what it still holds reserved. Halted runs
        stay halted and keep their reservations, so a kill is never undone by the runner."""
        self.get_run(run_id)
        if self.store.finish_run(run_id):
            run = self.get_run(run_id)
            if run.reserved_usd:
                budget.release(self.store, run_id, run.reserved_usd)

    # halt state

    def global_halt(self) -> dict[str, Any] | None:
        meta = self.store.get_meta("global_halt")
        if meta:
            return json.loads(meta)
        return haltfiles.global_halt()

    def _halted_by(self, run_id: str) -> str | None:
        for rid in [run_id, *self.store.ancestors(run_id)]:
            run = self.store.get_run(rid)
            if (run is not None and run.status == "halted") or haltfiles.run_halt(rid):
                return rid
        return None

    def resume(self) -> dict[str, Any]:
        was = self.global_halt()
        self.store.set_meta("global_halt", None)
        haltfiles.clear_global()
        entry = self.ledger.append(
            "resume", {"cleared_global_halt": was is not None, "previous": was}
        )
        return {
            "ok": True,
            "cleared": was is not None,
            "evidence": {"seq": entry["seq"], "hash": entry["hash"]},
        }

    # gate

    def gate(self, body: dict[str, Any], scope_run: str | None = None) -> dict[str, Any]:
        """Decide a tool call. ``scope_run`` limits a run-token caller to its own subtree."""
        tool = str(body.get("tool") or "")
        args = body.get("args")
        if not isinstance(args, dict):
            args = {} if args is None else {"input": args}
        raw_id = body.get("run_id")
        run_id = str(raw_id) if raw_id not in (None, "") else None
        allowed = set(self.store.tree(scope_run)) if scope_run else None
        if allowed is not None and run_id and run_id not in allowed:
            raise Forbidden("run token may only gate its own run tree")
        run = self.store.get_run(run_id) if run_id else None
        if run is None and not run_id and body.get("session_id"):
            found = self.store.find_by_session(body.get("agent"), str(body["session_id"]))
            if found is not None and (allowed is None or found.run_id in allowed):
                run, run_id = found, found.run_id
        if run is None and not run_id and scope_run:
            run, run_id = self.store.get_run(scope_run), scope_run
        g = self.global_halt()
        if g is not None:
            return {
                "decision": "deny",
                "reason": f"global halt: {g.get('reason') or 'halted'}",
                "rule": "halt",
            }
        if run is not None:
            by = self._halted_by(run.run_id)
            if by is not None:
                who = "run" if by == run.run_id else f"ancestor run {by}"
                return {"decision": "deny", "reason": f"{who} halted", "rule": "halt"}
            over = budget.exhausted(self.store, run.run_id)
            if over is not None:
                who = "run" if over == run.run_id else f"ancestor run {over}"
                return {"decision": "deny", "reason": f"{who} budget exhausted", "rule": "budget"}
        elif run_id and haltfiles.run_halt(run_id):
            return {"decision": "deny", "reason": f"run {run_id} halted", "rule": "halt"}
        note = f" (run {run_id} is not registered)" if run is None and run_id else ""
        m = rules.evaluate(tool, args)
        if m is not None:
            ask_mode = os.environ.get("CUTOFF_GATE_ASK", "").lower()
            decision = "deny" if m.decision == "deny" or ask_mode == "deny" else "ask"
            return {
                "decision": decision,
                "reason": m.reason + note,
                "rule": m.rule,
                "rule_decision": m.decision,
            }
        return {"decision": "allow", "reason": "no rule matched" + note}

    # budgets

    def spend(self, run_id: str, body: dict[str, Any]) -> dict[str, Any]:
        self.get_run(run_id)
        try:
            amounts = {
                k: float(body[k])
                for k in ("reserve_usd", "commit_usd", "release_usd")
                if body.get(k) is not None
            }
        except (TypeError, ValueError) as e:
            raise BadRequest("amounts must be numbers") from e
        if any(math.isnan(v) or v < 0 for v in amounts.values()):
            raise BadRequest("amounts must be numbers >= 0")
        ok, killed, outcome = True, False, None
        exceeded: budget.SpendOutcome | None = None
        if "release_usd" in amounts:
            outcome = budget.release(self.store, run_id, amounts["release_usd"])
        if "commit_usd" in amounts:
            outcome = budget.commit(self.store, run_id, amounts["commit_usd"])
            if outcome.exceeded_run_id:
                exceeded = outcome
        if "reserve_usd" in amounts:
            outcome = budget.reserve(self.store, run_id, amounts["reserve_usd"])
            ok = outcome.ok
            if outcome.exceeded_run_id:
                exceeded = outcome
        remaining = budget.remaining(self.store, run_id)
        if exceeded is not None and exceeded.kill_on_budget:
            killed = self._budget_kill(str(exceeded.exceeded_run_id))
        out: dict[str, Any] = {"ok": ok, "remaining_usd": remaining, "killed": killed}
        if outcome is not None and outcome.detail:
            out["detail"] = outcome.detail
        return out

    def _budget_kill(self, root: str) -> bool:
        """Kill the tree rooted at ``root`` once, however many over-budget calls race here."""
        with self._budget_lock:
            busy = root in self._budget_kills
            target = self.store.get_run(root)
            start = not busy and target is not None and target.status == "running"
            if start:
                self._budget_kills.add(root)
        if not start:
            return busy
        try:
            self.kill({"run_id": root, "scope": "tree", "reason": "budget", "revoke": True})
        finally:
            with self._budget_lock:
                self._budget_kills.discard(root)
        return True

    # kill

    def kill(
        self,
        body: dict[str, Any],
        *,
        drill: bool = False,
        post_check: killer.PostCheck | None = None,
    ) -> dict[str, Any]:
        """Run the kill path. The runs are marked halted (database and halt files) before the
        kill lock is taken, so the gate denies at once even while an earlier kill still runs."""
        scope = body.get("scope") or ("tree" if body.get("run_id") else None)
        if scope not in ("tree", "all"):
            raise BadRequest("scope must be 'tree' (with run_id) or 'all'")
        if scope == "tree" and not body.get("run_id"):
            raise BadRequest("scope 'tree' needs run_id")
        if scope == "tree" and self.store.get_run(body["run_id"]) is None:
            raise NotFound(f"run {body['run_id']} not found")
        drill = drill or bool(body.get("drill", False))
        dry_run = bool(body.get("dry_run", False))
        approved = body.get("approved")
        if approved is not None and (
            not isinstance(approved, list) or not all(isinstance(f, str) for f in approved)
        ):
            raise BadRequest("approved must be a list of credential fingerprints")
        reason = str(body.get("reason") or "") or ("drill" if drill else "manual")
        kill_id = killer.new_kill_id()
        if not dry_run:
            killer.mark(
                self.store, run_id=body.get("run_id"), scope=scope, reason=reason, kill_id=kill_id
            )
        with self._kill_lock:
            return killer.kill(
                self.store,
                self.ledger,
                run_id=body.get("run_id"),
                scope=scope,
                reason=reason,
                revoke=bool(body.get("revoke", True)),
                dry_run=dry_run,
                revoke_dry_run=bool(body.get("revoke_dry_run", False)),
                record=bool(body.get("record", True)),
                kill_id=kill_id,
                approved=approved,
                on_event=self.on_event,
                drill=drill,
                resolver=self.resolver,
                provider_for=self.provider_for,
                provider_ctx=self.provider_ctx,
                probe_timeout=self.probe_timeout,
                halt_timeout=self.halt_timeout,
                post_check=post_check,
            )

    def get_kill(self, kill_id: str) -> dict[str, Any]:
        rep = self.store.get_kill(kill_id)
        if rep is None:
            raise NotFound(f"kill {kill_id} not found")
        return rep

    def drill(self, body: dict[str, Any]) -> dict[str, Any]:
        if body.get("run_id") and self.store.get_run(body["run_id"]) is None:
            raise NotFound(f"run {body['run_id']} not found")
        return drills.run_drill(self, body)

    # status

    def status(self) -> dict[str, Any]:
        counts = self.store.count_by_status()
        last = self.store.last_kill()
        last_summary = None
        if last:
            last_summary = {
                "kill_id": last["kill_id"],
                "reason": last["reason"],
                "scope": last["scope"],
                "drill": last["drill"],
                "dry_run": last["dry_run"],
                "started_at": last["started_at"],
                "time_to_close_ms": last.get("time_to_close_ms"),
                "status": last.get("status", "complete"),
                **killer.summary(last),
            }
        return {
            "runs": counts,
            "global_halt": self.global_halt() is not None,
            "last_kill": last_summary,
        }


def run_dict(run: Run) -> dict[str, Any]:
    return to_dict(run)


def _pid(v: Any) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None
