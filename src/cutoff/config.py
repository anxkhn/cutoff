"""Paths and settings. Everything lives under CUTOFF_HOME (default ~/.cutoff)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

DEFAULT_PORT = 7787


def home() -> Path:
    p = Path(os.environ.get("CUTOFF_HOME", Path.home() / ".cutoff")).expanduser()
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def db_path() -> Path:
    return home() / "cutoff.db"


def ledger_path() -> Path:
    return home() / "evidence.jsonl"


def keys_dir() -> Path:
    d = home() / "keys"
    d.mkdir(exist_ok=True, mode=0o700)
    return d


def server_url() -> str:
    return os.environ.get("CUTOFF_URL", f"http://127.0.0.1:{DEFAULT_PORT}")


def api_token() -> str:
    """Shared local API token. Created on first use with 0600 permissions."""
    env = os.environ.get("CUTOFF_TOKEN")
    if env:
        return env
    p = home() / "token"
    if not p.exists():
        p.write_text(secrets.token_urlsafe(32))
        p.chmod(0o600)
    return p.read_text().strip()
