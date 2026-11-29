"""SQLite run registry, kill reports and control flags at ``config.db_path()``."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import fields
from pathlib import Path
from typing import Any

from cutoff import config
from cutoff.models import CredentialRef, Run, SecretRef, to_dict

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    parent_id TEXT,
    agent TEXT NOT NULL,
    session_id TEXT,
    status TEXT NOT NULL,
    budget_usd REAL,
    spent_usd REAL NOT NULL DEFAULT 0,
    reserved_usd REAL NOT NULL DEFAULT 0,
    own_reserved_usd REAL NOT NULL DEFAULT 0,
    kill_on_budget INTEGER NOT NULL DEFAULT 1,
    started_at REAL NOT NULL,
    ended_at REAL,
    halt_reason TEXT,
    token_hash TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_parent ON runs(parent_id);
CREATE INDEX IF NOT EXISTS runs_session ON runs(agent, session_id);
CREATE UNIQUE INDEX IF NOT EXISTS runs_token ON runs(token_hash);
CREATE TABLE IF NOT EXISTS kills (
    kill_id TEXT PRIMARY KEY,
    started_at REAL NOT NULL,
    report TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

RUN_FIELDS = {f.name for f in fields(Run)}
CRED_FIELDS = {f.name for f in fields(CredentialRef)}
REF_FIELDS = {f.name for f in fields(SecretRef)}


def secret_ref_from_dict(d: Any) -> SecretRef | None:
    if isinstance(d, SecretRef):
        return d
    if not isinstance(d, dict) or not d.get("kind"):
        return None
    return SecretRef(**{k: d[k] for k in REF_FIELDS if k in d})


def credential_from_dict(d: Any) -> CredentialRef:
    if isinstance(d, CredentialRef):
        return d
    if not isinstance(d, dict):
        raise ValueError("credential must be an object")
    missing = [k for k in ("provider", "kind", "fingerprint") if not d.get(k)]
    if missing:
        raise ValueError(f"credential missing {', '.join(missing)}")
    vals = {k: d[k] for k in CRED_FIELDS if k in d and k != "secret_ref"}
    vals.setdefault("preview", "")
    return CredentialRef(**vals, secret_ref=secret_ref_from_dict(d.get("secret_ref")))


def run_from_dict(d: dict[str, Any]) -> Run:
    """Build a Run from an API body or a stored dict. Unknown keys (and any raw secret
    values a client might send) are dropped."""
    vals = {k: d[k] for k in RUN_FIELDS if k in d and d[k] is not None}
    vals["credentials"] = [credential_from_dict(c) for c in d.get("credentials") or []]
    targets = d.get("halt_targets") or []
    if not isinstance(targets, list) or not all(
        isinstance(t, dict) and t.get("type") for t in targets
    ):
        raise ValueError("halt_targets must be a list of objects with a type")
    vals["halt_targets"] = targets
    if not vals.get("agent"):
        raise ValueError("agent is required")
    for k in ("budget_usd", "spent_usd", "reserved_usd", "started_at"):
        if k in vals:
            vals[k] = float(vals[k])
    for k in ("pid", "pgid"):
        if k in vals:
            vals[k] = int(vals[k])
    return Run(**vals)


class Store:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else config.db_path()
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            self.path, check_same_thread=False, isolation_level=None, timeout=10.0
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.execute("PRAGMA synchronous=NORMAL")
        if self._db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._migrate()
        self._db.executescript("BEGIN;" + SCHEMA + "COMMIT;")
        try:
            self.path.chmod(0o600)
        except OSError:
            pass
        # Reads (every gate call) use their own connection and lock: in WAL mode they never
        # wait for a writer, so a slow spend or an external lock cannot stall the gate.
        self._rlock = threading.RLock()
        self._rdb = sqlite3.connect(
            self.path, check_same_thread=False, isolation_level=None, timeout=2.0
        )
        self._rdb.row_factory = sqlite3.Row
        self._rdb.execute("PRAGMA busy_timeout=2000")

    def _migrate(self) -> None:
        cols = {r[1] for r in self._db.execute("PRAGMA table_info(runs)").fetchall()}
        if cols and "token_hash" not in cols:
            self._db.execute("ALTER TABLE runs ADD COLUMN token_hash TEXT")

    def close(self) -> None:
        with self._lock:
            self._db.close()
        with self._rlock:
            self._rdb.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            else:
                self._db.execute("COMMIT")

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """A read-only view: one consistent snapshot, without taking the write lock."""
        with self._rlock:
            self._rdb.execute("BEGIN")
            try:
                yield self._rdb
            finally:
                self._rdb.execute("COMMIT")

    def _q(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._rlock:
            return self._rdb.execute(sql, params).fetchall()

    def add_run(self, run: Run, kill_on_budget: bool = True, token_hash: str | None = None) -> str:
        with self.tx() as db:
            if db.execute("SELECT 1 FROM runs WHERE run_id=?", (run.run_id,)).fetchone():
                raise KeyError(f"run {run.run_id} already exists")
            if (
                run.parent_id
                and not db.execute("SELECT 1 FROM runs WHERE run_id=?", (run.parent_id,)).fetchone()
            ):
                raise LookupError(f"parent run {run.parent_id} not found")
            db.execute(
                "INSERT INTO runs (run_id, parent_id, agent, session_id, status, budget_usd,"
                " spent_usd, reserved_usd, kill_on_budget, started_at, token_hash, data)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run.run_id,
                    run.parent_id,
                    run.agent,
                    run.session_id,
                    run.status,
                    run.budget_usd,
                    run.spent_usd,
                    run.reserved_usd,
                    int(kill_on_budget),
                    run.started_at,
                    token_hash,
                    json.dumps(to_dict(run)),
                ),
            )
        return run.run_id

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> Run:
        d = json.loads(row["data"])
        d.update(
            status=row["status"],
            budget_usd=row["budget_usd"],
            spent_usd=row["spent_usd"],
            reserved_usd=row["reserved_usd"],
        )
        return run_from_dict(d)

    def get_run(self, run_id: str) -> Run | None:
        rows = self._q("SELECT * FROM runs WHERE run_id=?", (run_id,))
        return self._row_to_run(rows[0]) if rows else None

    def run_meta(self, run_id: str) -> dict[str, Any] | None:
        rows = self._q(
            "SELECT kill_on_budget, ended_at, halt_reason FROM runs WHERE run_id=?", (run_id,)
        )
        return dict(rows[0]) if rows else None

    def run_id_for_token_hash(self, token_hash: str) -> str | None:
        rows = self._q("SELECT run_id FROM runs WHERE token_hash=?", (token_hash,))
        return rows[0]["run_id"] if rows else None

    def token_hash_for(self, run_id: str) -> str | None:
        rows = self._q("SELECT token_hash FROM runs WHERE run_id=?", (run_id,))
        return rows[0]["token_hash"] if rows else None

    def find_by_session(self, agent: str | None, session_id: str) -> Run | None:
        """The most recently registered run with this session (registration order, not the
        client's clock)."""
        if agent:
            rows = self._q(
                "SELECT * FROM runs WHERE agent=? AND session_id=? ORDER BY rowid DESC LIMIT 1",
                (agent, session_id),
            )
        else:
            rows = self._q(
                "SELECT * FROM runs WHERE session_id=? ORDER BY rowid DESC LIMIT 1",
                (session_id,),
            )
        return self._row_to_run(rows[0]) if rows else None

    def runs_with_session(self, session_id: str) -> list[str]:
        rows = self._q("SELECT run_id FROM runs WHERE session_id=?", (session_id,))
        return [r["run_id"] for r in rows]

    def count_children(self, run_id: str) -> int:
        return self._q("SELECT COUNT(*) AS n FROM runs WHERE parent_id=?", (run_id,))[0]["n"]

    def list_runs(self, status: str | None = None) -> list[Run]:
        if status:
            rows = self._q(
                "SELECT * FROM runs WHERE status=? ORDER BY started_at, rowid", (status,)
            )
        else:
            rows = self._q("SELECT * FROM runs ORDER BY started_at, rowid")
        return [self._row_to_run(r) for r in rows]

    def count_by_status(self) -> dict[str, int]:
        rows = self._q("SELECT status, COUNT(*) AS n FROM runs GROUP BY status")
        out = {"running": 0, "halted": 0, "finished": 0}
        out.update({r["status"]: r["n"] for r in rows})
        return out

    def ancestors(self, run_id: str) -> list[str]:
        out: list[str] = []
        seen = {run_id}
        cur = run_id
        while True:
            rows = self._q("SELECT parent_id FROM runs WHERE run_id=?", (cur,))
            if not rows or not rows[0]["parent_id"] or rows[0]["parent_id"] in seen:
                return out
            cur = rows[0]["parent_id"]
            seen.add(cur)
            out.append(cur)

    def tree(self, run_id: str) -> list[str]:
        if not self._q("SELECT 1 FROM runs WHERE run_id=?", (run_id,)):
            return []
        rows = self._q(
            "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT r.run_id FROM runs r"
            " JOIN t ON r.parent_id = t.id) SELECT id FROM t",
            (run_id,),
        )
        return [r["id"] for r in rows]

    def set_status(self, run_ids: list[str], status: str, reason: str | None = None) -> None:
        now = time.time()
        with self.tx() as db:
            for rid in run_ids:
                if status == "halted":
                    db.execute(
                        "UPDATE runs SET status='halted', halt_reason=COALESCE(halt_reason, ?)"
                        " WHERE run_id=? AND status != 'halted'",
                        (reason, rid),
                    )
                elif status == "finished":
                    db.execute(
                        "UPDATE runs SET status='finished', ended_at=? WHERE run_id=?"
                        " AND status='running'",
                        (now, rid),
                    )
                else:
                    db.execute(
                        "UPDATE runs SET status=?, ended_at=? WHERE run_id=?", (status, now, rid)
                    )

    def finish_run(self, run_id: str) -> bool:
        """running -> finished. Halted and finished runs are left alone."""
        with self.tx() as db:
            cur = db.execute(
                "UPDATE runs SET status='finished', ended_at=? WHERE run_id=? AND status='running'",
                (time.time(), run_id),
            )
            return cur.rowcount == 1

    def save_kill(self, report: dict[str, Any]) -> None:
        with self.tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO kills (kill_id, started_at, report) VALUES (?,?,?)",
                (report["kill_id"], report["started_at"], json.dumps(report)),
            )

    def get_kill(self, kill_id: str) -> dict[str, Any] | None:
        rows = self._q("SELECT report FROM kills WHERE kill_id=?", (kill_id,))
        return json.loads(rows[0]["report"]) if rows else None

    def last_kill(self) -> dict[str, Any] | None:
        rows = self._q("SELECT report FROM kills ORDER BY started_at DESC, rowid DESC LIMIT 1")
        return json.loads(rows[0]["report"]) if rows else None

    def get_meta(self, key: str) -> str | None:
        rows = self._q("SELECT value FROM meta WHERE key=?", (key,))
        return rows[0]["value"] if rows else None

    def set_meta(self, key: str, value: str | None) -> None:
        with self.tx() as db:
            if value is None:
                db.execute("DELETE FROM meta WHERE key=?", (key,))
            else:
                db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)", (key, value))
