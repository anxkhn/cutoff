"""Deny edit/write-style tool calls that would switch Cutoff off for the agent making them.

Covers the agent's own hook, plugin and config files and the Cutoff halt directory. Each target
path goes through ``cutoff.rules.evaluate_path_write`` (a ``deny`` match is final) plus the
local checks below. Shell commands that touch the same paths are matched by ``cutoff.rules``.
"""

from __future__ import annotations

import os
import posixpath
import re
from typing import Any

from cutoff.integrations.payloads import GateCall

WRITE_TOOL = re.compile(
    r"write|edit|create|patch|replace|insert|move|rename|delete|remove|append|save|upload", re.I
)
PATH_KEYS = (
    "filePath", "file_path", "path", "notebook_path", "target_file", "targetFile", "filename",
    "file", "destination", "dest", "target", "new_path", "old_path", "newPath", "oldPath",
)  # fmt: skip
TEXT_KEYS = ("content", "file_text", "text", "contents", "data")
PATCH_FILE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.M)
DIFF_FILE = re.compile(r"^(?:\+\+\+|---) (?:[ab]/)?(\S+)", re.M)

# Any write here disables or rewires a hook.
ALWAYS = re.compile(
    r"(?:^|/)\.opencode(?:/|$)"
    r"|(?:^|/)opencode/plugins?(?:/|$)"
    r"|(?:^|/)\.copilot/hooks(?:/|$)"
    r"|(?:^|/)\.github/hooks(?:/|$)"
    r"|(?:^|/)\.claude/hooks(?:/|$)"
    r"|(?:^|/)\.hermes/(?:agent-hooks(?:/|$)|shell-hooks-allowlist\.json$)"
    r"|(?:^|/)\.cutoff(?:/|$)"
    r"|(?:^|/)halted\.d(?:/|$)",
    re.I,
)
# Config files that also hold ordinary settings: a full rewrite can drop the hook, an edit only
# matters when it touches hooks or plugins.
CONFIGS = {
    re.compile(r"(?:^|/)opencode\.jsonc?$", re.I): re.compile(r"plugin|cutoff", re.I),
    re.compile(r"(?:^|/)\.hermes/config\.ya?ml$", re.I): re.compile(r"hook|cutoff", re.I),
    re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", re.I): re.compile(
        r"hook|cutoff", re.I
    ),
}


def _strings(value: Any, out: list[str], depth: int = 0) -> list[str]:
    if isinstance(value, str):
        out.append(value)
    elif depth < 8 and isinstance(value, dict):
        for v in value.values():
            _strings(v, out, depth + 1)
    elif depth < 8 and isinstance(value, list):
        for v in value:
            _strings(v, out, depth + 1)
    return out


def target_paths(args: dict[str, Any]) -> list[str]:
    paths = [args[k] for k in PATH_KEYS if isinstance(args.get(k), str) and args[k].strip()]
    for edit in args.get("edits") or [] if isinstance(args.get("edits"), list) else []:
        if isinstance(edit, dict):
            paths += target_paths(edit)
    for text in _strings(args, []):
        if "*** " in text:
            paths += [a or b for a, b in PATCH_FILE.findall(text)]
        if text.startswith(("--- ", "diff ")) or "\n+++ " in text:
            paths += DIFF_FILE.findall(text)
    return [p.strip() for p in paths]


def _absolute(path: str, cwd: str | None) -> str:
    p = os.path.expanduser(os.path.expandvars(path.strip().strip("'\"")))
    if not p.startswith("/"):
        p = posixpath.join(cwd or os.getcwd(), p)
    return posixpath.normpath(p)


def _under(path: str, root: str) -> bool:
    root = posixpath.normpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


def _halt_roots() -> list[str]:
    roots = [os.environ.get(v) for v in ("CUTOFF_HALT_DIR", "CUTOFF_HOME")]
    return [os.path.realpath(os.path.expanduser(r)) for r in roots if r]


def _rule_deny(*candidates: str) -> str | None:
    try:
        from cutoff.rules import evaluate_path_write
    except ImportError:
        return None
    for p in candidates:
        m = evaluate_path_write(p)
        if m is not None and getattr(m, "decision", None) == "deny":
            return m.reason
    return None


def tamper_reason(call: GateCall) -> str | None:
    """Why this tool call would disable the agent's own gate, or None."""
    name = re.split(r"[.:/]|__", call.tool)[-1]
    if not call.args or not WRITE_TOOL.search(name):
        return None
    full_write = any(isinstance(call.args.get(k), str) for k in TEXT_KEYS)
    text = "\n".join(_strings({k: v for k, v in call.args.items() if k not in PATH_KEYS}, []))
    for raw in target_paths(call.args):
        path = _absolute(raw, call.cwd)
        real = os.path.realpath(path)
        shown = raw if len(raw) <= 120 else raw[:117] + "..."
        if any(_under(p, r) for r in _halt_roots() for p in (path, real)):
            return f"writes into Cutoff's halt directory ({shown})"
        if reason := _rule_deny(raw, path, real):
            return reason
        if ALWAYS.search(path) or ALWAYS.search(real):
            return f"changes an agent hook or plugin ({shown})"
        for cfg, topic in CONFIGS.items():
            if (cfg.search(path) or cfg.search(real)) and (full_write or topic.search(text)):
                return f"changes the agent's hook or plugin configuration ({shown})"
    return None
