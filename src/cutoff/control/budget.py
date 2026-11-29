"""Hierarchical budgets with pre-reservation.

``spent_usd`` and ``reserved_usd`` on a run are subtree totals: a child's reservation or
spend also counts against every ancestor. ``own_reserved_usd`` is what the run itself holds,
so commits and releases only give back what that run reserved.
"""

from __future__ import annotations

from dataclasses import dataclass

from cutoff.control.store import Store

EPS = 1e-9


@dataclass
class SpendOutcome:
    ok: bool
    remaining_usd: float | None
    # topmost run in the chain whose budget was exceeded, the root of the tree to kill
    exceeded_run_id: str | None = None
    kill_on_budget: bool = False
    detail: str = ""


def _chain_rows(db, run_id: str) -> list[dict]:
    rows = []
    seen: set[str] = set()
    cur: str | None = run_id
    while cur and cur not in seen:
        seen.add(cur)
        r = db.execute(
            "SELECT run_id, parent_id, status, budget_usd, spent_usd, reserved_usd,"
            " own_reserved_usd, kill_on_budget FROM runs WHERE run_id=?",
            (cur,),
        ).fetchone()
        if r is None:
            break
        rows.append(dict(r))
        cur = r["parent_id"]
    return rows


def _remaining(rows: list[dict]) -> float | None:
    vals = [
        r["budget_usd"] - r["spent_usd"] - r["reserved_usd"]
        for r in rows
        if r["budget_usd"] is not None
    ]
    return round(min(vals), 9) if vals else None


def _apply(db, rows: list[dict], d_reserved: float, d_spent: float, d_own: float) -> None:
    for i, r in enumerate(rows):
        db.execute(
            "UPDATE runs SET reserved_usd=MAX(0, reserved_usd + ?), spent_usd=spent_usd + ?,"
            " own_reserved_usd=MAX(0, own_reserved_usd + ?) WHERE run_id=?",
            (d_reserved, d_spent, d_own if i == 0 else 0.0, r["run_id"]),
        )
        r["reserved_usd"] = max(0.0, r["reserved_usd"] + d_reserved)
        r["spent_usd"] += d_spent


def remaining(store: Store, run_id: str) -> float | None:
    with store.read() as db:
        return _remaining(_chain_rows(db, run_id))


def exhausted(store: Store, run_id: str) -> str | None:
    """Run id in the chain whose spend has reached its budget, else None. Read-only, so the
    gate never waits on a writer."""
    with store.read() as db:
        for r in _chain_rows(db, run_id):
            if r["budget_usd"] is not None and r["spent_usd"] >= r["budget_usd"] - EPS:
                return r["run_id"]
    return None


def reserve(store: Store, run_id: str, amount: float) -> SpendOutcome:
    if amount < 0:
        raise ValueError("amount must be >= 0")
    with store.tx() as db:
        rows = _chain_rows(db, run_id)
        if not rows:
            raise LookupError(run_id)
        halted = [r["run_id"] for r in rows if r["status"] == "halted"]
        if halted:
            return SpendOutcome(False, _remaining(rows), detail=f"run {halted[0]} is halted")
        over = [
            r
            for r in rows
            if r["budget_usd"] is not None
            and r["spent_usd"] + r["reserved_usd"] + amount > r["budget_usd"] + EPS
        ]
        if over:
            top = over[-1]
            return SpendOutcome(
                False,
                _remaining(rows),
                exceeded_run_id=top["run_id"],
                kill_on_budget=bool(top["kill_on_budget"]),
                detail=f"reservation of {amount} exceeds budget of run {top['run_id']}",
            )
        _apply(db, rows, amount, 0.0, amount)
        return SpendOutcome(True, _remaining(rows))


def commit(store: Store, run_id: str, amount: float) -> SpendOutcome:
    if amount < 0:
        raise ValueError("amount must be >= 0")
    with store.tx() as db:
        rows = _chain_rows(db, run_id)
        if not rows:
            raise LookupError(run_id)
        released = min(amount, rows[0]["own_reserved_usd"])
        _apply(db, rows, -released, amount, -released)
        over = [
            r
            for r in rows
            if r["budget_usd"] is not None and r["spent_usd"] > r["budget_usd"] + EPS
        ]
        if over:
            top = over[-1]
            return SpendOutcome(
                True,
                _remaining(rows),
                exceeded_run_id=top["run_id"],
                kill_on_budget=bool(top["kill_on_budget"]),
                detail=f"spend exceeded budget of run {top['run_id']}",
            )
        return SpendOutcome(True, _remaining(rows))


def release(store: Store, run_id: str, amount: float) -> SpendOutcome:
    if amount < 0:
        raise ValueError("amount must be >= 0")
    with store.tx() as db:
        rows = _chain_rows(db, run_id)
        if not rows:
            raise LookupError(run_id)
        released = min(amount, rows[0]["own_reserved_usd"])
        _apply(db, rows, -released, 0.0, -released)
        return SpendOutcome(True, _remaining(rows))
