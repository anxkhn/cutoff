"""Blast-radius scanner: what can the agents on this machine reach?

Public API::

    from cutoff.scan import scan
    report = scan(home=None, agents=None, deep=False)

``home=None`` scans the current user's home and honors ``XDG_CONFIG_HOME``,
``XDG_DATA_HOME``, ``XDG_STATE_HOME``, ``HERMES_HOME``, ``COPILOT_HOME``, ``CODEX_HOME``,
``CLAUDE_CONFIG_DIR`` and the process environment. An explicit ``home`` scans only that
directory tree and ignores the environment, unless ``env`` is passed: then the agent
directories and environment credentials come from that mapping, the way ``cutoff run`` needs
(``scan(home=Path.home(), env=os.environ)``).

``limits`` (a ``ScanLimits``) sets the caps on file counts, config size
and session-log scan time. A cap that is hit adds an INFO finding and an entry in
``report.meta["skipped"]``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cutoff.models import ScanReport


@dataclass
class ScanLimits:
    """Caps that keep a scan bounded. Hitting any of them adds an INFO finding and a
    ``meta["skipped"]`` entry that says what was left out."""

    max_files: int = 5000  # files kept per directory listing (newest first)
    max_walk_entries: int = 200_000  # directory entries visited per listing
    max_config_bytes: int = 5 * 1024 * 1024  # larger configs are only token-scanned
    always_file_bytes: int = 50 * 1024 * 1024  # per session log scanned without --deep
    always_seconds: float = 30.0  # total for session logs scanned without --deep


AGENT_NAMES = (
    "opencode",
    "hermes",
    "copilot",
    "claude-code",
    "codex",
    "cursor",
    "gemini-cli",
    "host",
)


def scan(
    home: str | Path | None = None,
    agents: list[str] | None = None,
    deep: bool = False,
    projects: list[str | Path] | None = None,
    deep_timeout: float = 90.0,
    env: Mapping[str, str] | None = None,
    limits: ScanLimits | None = None,
) -> ScanReport:
    from cutoff.scan.engine import run_scan

    return run_scan(
        home=home,
        agents=agents,
        deep=deep,
        projects=projects,
        deep_timeout=deep_timeout,
        env=env,
        limits=limits,
    )


__all__ = ["AGENT_NAMES", "ScanLimits", "scan"]
