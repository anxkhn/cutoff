"""Halt state mirrored to files so hooks can fail closed while the server is down.

``$CUTOFF_HOME/halted`` marks a global halt, ``$CUTOFF_HOME/halted.d/<run_id>`` a halted run.
Each file holds a small JSON object: ``{"reason", "kill_id", "ts"}``.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

from cutoff import config

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def global_path() -> Path:
    return config.home() / "halted"


def runs_dir(create: bool = True) -> Path:
    d = config.home() / "halted.d"
    if create:
        d.mkdir(exist_ok=True, mode=0o700)
    return d


def valid_run_id(run_id: object) -> bool:
    return (
        isinstance(run_id, str) and bool(_SAFE_ID.fullmatch(run_id)) and run_id not in (".", "..")
    )


def run_path(run_id: str, create: bool = True) -> Path | None:
    if not valid_run_id(run_id):
        return None
    return runs_dir(create) / run_id


def _write(path: Path, reason: str, kill_id: str | None) -> None:
    data = json.dumps({"reason": reason, "kill_id": kill_id, "ts": time.time()})
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(data)
    os.replace(tmp, path)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return {"reason": "halted (halt file present but unreadable)"}
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    return data if isinstance(data, dict) else {"reason": "halted"}


def set_global(reason: str, kill_id: str | None = None) -> None:
    _write(global_path(), reason, kill_id)


def clear_global() -> None:
    global_path().unlink(missing_ok=True)


def global_halt() -> dict[str, Any] | None:
    return _read(global_path())


def set_run(run_id: str, reason: str, kill_id: str | None = None) -> None:
    p = run_path(run_id)
    if p is not None:
        _write(p, reason, kill_id)


def clear_run(run_id: str) -> None:
    p = run_path(run_id)
    if p is not None:
        p.unlink(missing_ok=True)


def run_halt(run_id: str) -> dict[str, Any] | None:
    p = run_path(run_id, create=False)
    return _read(p) if p is not None else None


def check(run_id: str | None = None) -> str | None:
    """Reason string when the global halt or the run's halt file exists, else None.
    Used by gate clients that cannot reach the server."""
    g = global_halt()
    if g is not None:
        return f"global halt: {g.get('reason') or 'halted'}"
    if run_id:
        r = run_halt(run_id)
        if r is not None:
            return f"run {run_id} halted: {r.get('reason') or 'halted'}"
    return None
