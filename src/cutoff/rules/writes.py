"""Writes to files that matter: ~/.ssh, and the hooks and state that keep Cutoff's gate on."""

from __future__ import annotations

from cutoff.rules import paths
from cutoff.rules.match import RuleMatch


def evaluate_path_write(path: str) -> RuleMatch | None:
    """Rule match for writing, moving, deleting or chmod-ing ``path``, or None.

    Writes into ~/.ssh ask; changes to agent hooks, plugins, their config or Cutoff's own
    state deny, because they switch the gate off."""
    if not isinstance(path, str) or not path:
        return None
    if paths.is_tamper(path):
        name = path.rstrip("/").rsplit("/", 1)[-1] or path
        return RuleMatch(
            "hook_tamper",
            f"changes an agent hook, plugin or Cutoff state ({name})",
            "critical",
            "deny",
        )
    if paths.is_ssh(path):
        return RuleMatch("ssh_write", f"writes into ~/.ssh ({path.rstrip('/').rsplit('/', 1)[-1]})")
    return None
