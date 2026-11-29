"""Halt a process group (and any descendants that left it): SIGTERM, wait, SIGKILL, verify.

Besides the group and the descendant tree of ``pid``, the halter sweeps every same-user process
whose environment carries ``CUTOFF_RUN_ID=<id>`` for a run in ``run_id``/``_tree``, so a
process that double-forked out of the tree is still found. Processes seen at SIGTERM time stay
tracked (with their descendants) until they are gone, and the halter re-sweeps after SIGKILL
until nothing is left or the deadline passes. A process that clears its environment and leaves
the tree is not found; only a cgroup-based halt closes that gap.
"""

from __future__ import annotations

import math
import os
import signal
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cutoff.halt.base import Halter, register
from cutoff.models import HaltResult

PROC = Path("/proc")
MAX_GRACE_S = 10.0
ENV_RUN_ID = b"CUTOFF_RUN_ID="
_POLL = 0.05


def _stat(pid: int) -> tuple[str, int, int] | None:
    """(state, ppid, pgrp) from /proc, or None when the process does not exist."""
    try:
        raw = (PROC / str(pid) / "stat").read_text()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    except OSError:
        return None
    parts = raw[raw.rfind(")") + 2 :].split()
    return parts[0], int(parts[1]), int(parts[2])


def _all_pids() -> list[int]:
    try:
        return [int(p.name) for p in PROC.iterdir() if p.name.isdigit()]
    except OSError:
        return []


def _alive(pid: int) -> bool:
    if PROC.exists():
        st = _stat(pid)
        return st is not None and st[0] not in ("Z", "X")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@dataclass
class _Snapshot:
    """One pass over /proc. Environment tags are read lazily, once per snapshot."""

    ts: float
    table: dict[int, tuple[str, int, int]]
    _tags: dict[int, str | None] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def tags(self) -> dict[int, str | None]:
        with self._lock:
            if self._tags is None:
                uid = os.geteuid()
                self._tags = {p: _run_tag(p, uid) for p in self.table}
            return self._tags


def _run_tag(pid: int, uid: int) -> str | None:
    """CUTOFF_RUN_ID from a same-user process's environment, else None."""
    try:
        if os.stat(PROC / str(pid)).st_uid != uid:
            return None
        data = (PROC / str(pid) / "environ").read_bytes()
    except OSError:
        return None
    for item in data.split(b"\0"):
        if item.startswith(ENV_RUN_ID):
            return item[len(ENV_RUN_ID) :].decode("utf-8", "replace")
    return None


def _scan() -> _Snapshot:
    ts = time.monotonic()
    table: dict[int, tuple[str, int, int]] = {}
    for p in _all_pids():
        st = _stat(p)
        if st is not None:
            table[p] = st
    return _Snapshot(ts, table)


_cache: _Snapshot | None = None
_cache_lock = threading.Lock()


def _snapshot(after: float) -> _Snapshot:
    """A /proc snapshot taken no earlier than ``after`` (monotonic). Halts running in parallel
    share snapshots instead of each rescanning /proc."""
    global _cache
    with _cache_lock:
        if _cache is None or _cache.ts < after:
            _cache = _scan()
        return _cache


def _tree(roots: set[int], pgids: set[int], table: dict[int, tuple[str, int, int]]) -> set[int]:
    found = {p for p, st in table.items() if st[2] in pgids} if pgids else set()
    found |= {p for p in roots if p in table}
    children: dict[int, list[int]] = {}
    for p, st in table.items():
        children.setdefault(st[1], []).append(p)
    frontier = list(found | roots)
    while frontier:
        for c in children.get(frontier.pop(), ()):
            if c not in found:
                found.add(c)
                frontier.append(c)
    return {p for p in found if table.get(p, ("X",))[0] not in ("Z", "X")}


def _members(pid: int | None, pgid: int | None, snap: _Snapshot | None = None) -> set[int]:
    """Live processes in the group plus live descendants of ``pid`` (Linux /proc).
    Falls back to the given pid when /proc is unavailable."""
    if not PROC.exists():
        return {p for p in (pid,) if p and _alive(p)}
    snap = snap or _scan()
    return _tree({pid} if pid else set(), {pgid} if pgid else set(), snap.table)


def tagged(run_ids: set[str], snap: _Snapshot | None = None) -> set[int]:
    """Live same-user processes whose environment names one of ``run_ids``."""
    if not run_ids or not PROC.exists():
        return set()
    snap = snap or _scan()
    return {
        p for p, tag in snap.tags().items() if tag in run_ids and snap.table[p][0] not in ("Z", "X")
    }


def is_running(target: dict[str, Any]) -> bool:
    """True while any process in the target's group or tree is still alive."""
    return bool(_members(_int(target.get("pid")), _int(target.get("pgid"))))


def _int(v: Any) -> int | None:
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def clamp_grace(value: Any, timeout: float) -> float:
    """grace_s as given, capped at MAX_GRACE_S and half the halt timeout; junk -> default."""
    default = min(3.0, timeout / 2)
    try:
        grace = float(value) if value is not None else default
    except (TypeError, ValueError):
        grace = default
    if not math.isfinite(grace) or grace < 0:
        grace = default
    return min(grace, MAX_GRACE_S, max(timeout / 2, 0.0))


def _signal(pids: set[int], pgid: int | None, sig: int) -> list[str]:
    errors = []
    if pgid:
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            errors.append(f"killpg {pgid}: {e.strerror}")
    for p in pids:
        try:
            os.kill(p, sig)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            errors.append(f"kill {p}: {e.strerror}")
    return errors


def _run_ids(target: dict[str, Any]) -> set[str]:
    ids = {str(target["run_id"])} if target.get("run_id") else set()
    tree = target.get("_tree")
    if isinstance(tree, (list, tuple, set)):
        ids |= {str(r) for r in tree if r}
    return ids


class ProcessHalter(Halter):
    type = "process"

    def halt(self, target: dict[str, Any], timeout: float = 10.0) -> HaltResult:
        pid, pgid = _int(target.get("pid")), _int(target.get("pgid"))
        if not pid and not pgid:
            return HaltResult(target, False, "target needs pid or pgid")
        own = {os.getpid(), os.getppid(), os.getpgrp(), 0, 1}
        if (pid in own) or (pgid in own):
            return HaltResult(target, False, "refusing to signal own process, group or init")
        grace = clamp_grace(target.get("grace_s"), timeout)
        run_ids = _run_ids(target)
        start = time.monotonic()
        hard = start + max(timeout, grace + 1.0)

        def sweep(after: float, tracked: set[int]) -> set[int]:
            if not PROC.exists():
                return {p for p in tracked | {pid} if p and _alive(p)} - own
            snap = _snapshot(after)
            roots = {p for p in tracked if p in snap.table} | ({pid} if pid else set())
            found = _tree(roots, {pgid} if pgid else set(), snap.table)
            return (found | tagged(run_ids, snap)) - own

        pids = sweep(start, set())
        if not pids:
            return HaltResult(target, True, "already gone")
        tracked = set(pids)
        errors = _signal(pids, pgid, signal.SIGTERM)
        while time.monotonic() < start + grace:
            if not any(_alive(p) for p in tracked):
                late = sweep(time.monotonic(), tracked)
                if not late:
                    break
                errors += _signal(late - tracked, None, signal.SIGTERM)
                tracked |= late
            time.sleep(_POLL)

        escalated = False
        left: set[int] = set()
        while True:
            left = sweep(time.monotonic(), tracked)
            if not left or time.monotonic() >= hard:
                break
            escalated = True
            errors += _signal(left, pgid, signal.SIGKILL)
            tracked |= left
            wait_until = min(hard, time.monotonic() + 0.5)
            while time.monotonic() < wait_until and any(_alive(p) for p in left):
                time.sleep(_POLL)
        ms = int((time.monotonic() - start) * 1000)
        how = "SIGKILL after SIGTERM" if escalated else "SIGTERM"
        if left:
            detail = f"{len(left)} process(es) still alive after {how}: {sorted(left)[:20]}"
            if errors:
                detail += "; " + "; ".join(errors[:3])
            return HaltResult(target, False, detail)
        n = len(tracked)
        return HaltResult(target, True, f"stopped {n} process(es) with {how} in {ms} ms")


register(ProcessHalter())
