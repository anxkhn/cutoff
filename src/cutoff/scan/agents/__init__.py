from __future__ import annotations

from importlib import import_module
from types import ModuleType

_MODULES = {
    "opencode": "opencode",
    "hermes": "hermes",
    "copilot": "copilot",
    "claude-code": "claude_code",
    "codex": "codex",
    "cursor": "cursor",
    "gemini-cli": "gemini_cli",
    "host": "host",
}


def detector(name: str) -> ModuleType:
    return import_module(f"cutoff.scan.agents.{_MODULES[name]}")
