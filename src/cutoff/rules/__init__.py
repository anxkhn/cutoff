"""Destructive-operation rules for the gate.

``evaluate(tool, args)`` returns a :class:`RuleMatch` when a tool call looks destructive.
Tool names differ per agent (OpenCode ``bash``, Hermes ``terminal``, Copilot ``shell``,
Claude Code ``Bash``); they are normalized to ``shell``, ``write`` or the lowercased name.

Shell commands are tokenized by a small quote-aware lexer (``lexer.py``). Wrappers such as
``sudo``, ``timeout``, ``bash -lc``, ``eval``, ``find -exec``, ``ssh host``, heredocs, pipes
into a shell and command substitutions are unwrapped and checked as commands of their own.
Input is capped at ``MAX_INPUT`` characters and a time budget, past which the call gets a
``too_long``/``too_complex`` match instead of an unchecked allow.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from cutoff.rules.match import RuleMatch
from cutoff.rules.shell import MAX_INPUT, Ctx, clean, shell_match
from cutoff.rules.sql import sql_match
from cutoff.rules.writes import evaluate_path_write

__all__ = [
    "MAX_INPUT",
    "RuleMatch",
    "evaluate",
    "evaluate_path_write",
    "normalize_tool",
    "shell_match",
    "sql_match",
]

SHELL_TOOLS = {
    "bash",
    "shell",
    "terminal",
    "sh",
    "zsh",
    "exec",
    "execute",
    "execute_command",
    "run_command",
    "run_shell_command",
    "run_terminal_cmd",
    "shell_command",
    "local_shell",
    "powershell",
    "command",
}
WRITE_TOOLS = {
    "write",
    "edit",
    "multiedit",
    "patch",
    "apply_patch",
    "write_file",
    "edit_file",
    "create_file",
    "replace",
    "str_replace",
    "str_replace_editor",
    "str_replace_based_edit_tool",
    "notebookedit",
    "create",
}
COMMAND_KEYS = ("command", "cmd", "script", "commands", "input", "argv")
ARGV_KEYS = ("command", "cmd", "argv")
CODE_KEYS = ("code",)
PATH_KEYS = (
    "filePath",
    "file_path",
    "path",
    "filename",
    "file",
    "target_file",
    "notebook_path",
    "destination",
    "dest",
    "target",
)
SQL_KEYS = ("query", "sql", "statement", "statements")
CODE_TOOL = re.compile(r"python|code|repl|jupyter|ipython|javascript|nodejs|notebook_run")
PATCH_HEADER = re.compile(
    r"^\*\*\* (?:Add|Update|Delete) File: ([^\n]+)$|^\*\*\* Move to: ([^\n]+)$"
    r"|^(?:\+\+\+|---) (?:[ab]/)?([^\t\n]+)|^diff --git a/\S+ b/([^\n]+)$",
    re.M,
)


def normalize_tool(tool: str) -> str:
    t = (tool or "").strip()
    base = t.rsplit("__", 1)[-1].rsplit(".", 1)[-1].lower()
    if base in SHELL_TOOLS:
        return "shell"
    if base in WRITE_TOOLS:
        return "write"
    return base


def _strings(value: Any, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if depth > 3:
        return []
    if isinstance(value, list):
        out = [s for v in value for s in _strings(v, depth + 1)]
        if len(value) > 1 and all(isinstance(v, str) for v in value):
            out.insert(0, shlex.join(value))
        return out
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    return []


def _commands(args: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    """Command strings under ``keys``. An all-string list under an argv-style key is one
    command (Codex sends ``["bash", "-lc", "..."]``); elsewhere a list holds commands."""
    out: list[str] = []
    for k in keys:
        if k not in args:
            continue
        v = args[k]
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v) and k in ARGV_KEYS:
            out.append(shlex.join(v))
        else:
            out.extend(_strings(v))
    return out


def _pick(args: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for k in keys:
        if k in args:
            out.extend(_strings(args[k]))
    return out


def _too_long() -> RuleMatch:
    return RuleMatch("too_long", "command too long to check", "medium")


def _check_all(texts: list[str], fn: str, strict: bool) -> RuleMatch | None:
    """Run each text through one checker with a shared size budget. Over budget, ``strict``
    callers get a ``too_long`` match; others skip the rest."""
    used = 0
    for t in texts:
        used += len(t)
        if used > MAX_INPUT:
            return _too_long() if strict else None
        ctx = Ctx()
        t = clean(t)
        m = ctx.script(t) if fn == "shell" else ctx.code(t)
        if m:
            return m
    return None


def _patch_paths(args: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for s in _strings(args):
        if "*** " in s or "+++ " in s or "diff --git" in s:
            for m in PATCH_HEADER.finditer(s):
                p = next(g for g in m.groups() if g is not None).strip()
                if p and p != "/dev/null":
                    out.append(p)
    return out


def _write_paths(args: dict[str, Any]) -> RuleMatch | None:
    for p in _pick(args, PATH_KEYS) + _patch_paths(args):
        if m := evaluate_path_write(p):
            return m
    return None


def evaluate(tool: str, args: dict[str, Any] | None) -> RuleMatch | None:
    args = args if isinstance(args, dict) else {"input": args}
    kind = normalize_tool(tool)
    if kind == "shell":
        cmds = _commands(args, COMMAND_KEYS + CODE_KEYS) or _strings(args)
        return _check_all(cmds, "shell", strict=True)
    if kind == "write":
        return _write_paths(args)
    code_tool = bool(CODE_TOOL.search(kind))
    code = _pick(args, CODE_KEYS)
    if code_tool:
        code += _pick(args, ("source", "script", "command", "cmd", "input"))
    if code and (m := _check_all(code, "code", strict=True)):
        return m
    if not code_tool:
        if m := _check_all(_commands(args, ("command", "cmd", "script", "argv")), "shell", True):
            return m
        if m := _check_all(_commands(args, ("commands", "input")), "shell", False):
            return m
    texts = _pick(args, SQL_KEYS)
    if re.search(r"sql|query|database|db|postgres|mysql|sqlite|supabase|redis|mongo", kind):
        texts = texts or _strings(args)
    used = 0
    for t in texts:
        used += len(t)
        if used > MAX_INPUT:
            return _too_long()
        if m := sql_match(t):
            return m
    if re.search(r"write|edit|create|save|put|upload|move|rename|delete|remove|patch|copy", kind):
        if m := _write_paths(args):
            return m
    return None
