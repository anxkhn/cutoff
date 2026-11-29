from __future__ import annotations

from pathlib import Path
from typing import Any

from cutoff.models import Category, Severity
from cutoff.scan.common import mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "claude-code"
_BROAD = {"Bash", "Bash(*)", "Bash(*:*)", "*", "Write", "Edit", "Write(*)", "Edit(*)"}


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.claude_home()
    state = ctx.home / ".claude.json"
    if root != ctx.home / ".claude" and ctx.is_file(root / ".claude.json"):
        state = root / ".claude.json"
    info: dict[str, Any] = {
        "detected": ctx.is_dir(root) or ctx.is_file(state),
        "paths": [ctx.display(p) for p in (root, state) if ctx.is_dir(p) or ctx.is_file(p)],
    }
    if not info["detected"] and not ctx.projects:
        return info
    summary: dict[str, Any] = {"mcp_servers": 0}
    settings = [root / "settings.json", root / "settings.local.json"]
    for proj in ctx.projects:
        settings += [proj / ".claude" / "settings.json", proj / ".claude" / "settings.local.json"]
    for p in settings:
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            ctx.scan_tree(NAME, doc, p, "json", title="Claude Code settings")
            _settings(ctx, doc, p)
    doc = ctx.load(state, "json") if ctx.is_file(state) else None
    if isinstance(doc, dict):
        ctx.scan_tree(NAME, doc, state, "json", skip={"mcpServers", "projects"})
        summary["mcp_servers"] += mcp_servers(
            ctx, NAME, doc.get("mcpServers"), state, "json", ["mcpServers"]
        )
        projects = doc.get("projects") if isinstance(doc.get("projects"), dict) else {}
        for proj, pc in projects.items():
            if not isinstance(pc, dict):
                continue
            summary["mcp_servers"] += mcp_servers(
                ctx, NAME, pc.get("mcpServers"), state, "json", ["projects", proj, "mcpServers"]
            )
            for key, val in pc.items():
                if key != "mcpServers":
                    ctx.scan_tree(
                        NAME,
                        val,
                        state,
                        "json",
                        title="Claude Code project state",
                        prefix=["projects", proj, key],
                    )
            _allow_list(ctx, pc.get("allowedTools"), state, f"projects.{proj}.allowedTools")
    for proj in ctx.projects:
        p = proj / ".mcp.json"
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            summary["mcp_servers"] += mcp_servers(
                ctx, NAME, doc.get("mcpServers"), p, "json", ["mcpServers"]
            )
    creds = root / ".credentials.json"
    doc = ctx.load(creds, "json") if ctx.is_file(creds) else None
    if isinstance(doc, dict):
        ctx.scan_tree(
            NAME, doc, creds, "json", title="Claude Code login", provider_hint="anthropic"
        )
    sessions = ctx.files(root / "projects", "**/*.jsonl") if ctx.deep else []
    summary["deep"] = transcripts(ctx, NAME, sessions, label="Claude Code transcript")
    info["config"] = summary
    return info


def _settings(ctx: ScanContext, s: dict[str, Any], path: Path) -> None:
    perms = s.get("permissions") if isinstance(s.get("permissions"), dict) else {}
    mode = perms.get("defaultMode")
    if mode == "bypassPermissions":
        permission(
            ctx,
            NAME,
            Severity.CRITICAL,
            "defaultMode bypassPermissions skips every prompt",
            path,
            "permissions.defaultMode",
            risks=["the model can run any shell command as your user"],
        )
    elif mode == "acceptEdits":
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            "defaultMode acceptEdits auto-approves file edits",
            path,
            "permissions.defaultMode",
        )
    if s.get("skipDangerousModePermissionPrompt"):
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            "Dangerous-mode warning disabled",
            path,
            "skipDangerousModePermissionPrompt",
        )
    _allow_list(ctx, perms.get("allow"), path, "permissions.allow")
    hooks = s.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for i, g in enumerate(groups if isinstance(groups, list) else []):
                for j, h in enumerate((g or {}).get("hooks", []) if isinstance(g, dict) else []):
                    if isinstance(h, dict) and h.get("command"):
                        permission(
                            ctx,
                            NAME,
                            Severity.MEDIUM,
                            f"Claude Code hook on {event}",
                            path,
                            f"hooks.{event}[{i}].hooks[{j}]",
                            f"command: {ctx.redact(str(h['command']))[:120]}",
                            category=Category.HOOK,
                        )


def _allow_list(ctx: ScanContext, allow: Any, path: Path, locator: str) -> None:
    if not isinstance(allow, list):
        return
    broad = [a for a in allow if isinstance(a, str) and a.strip() in _BROAD]
    narrow = [a for a in allow if isinstance(a, str) and a.strip() not in _BROAD]
    for a in broad:
        permission(ctx, NAME, Severity.HIGH, f"{a} auto-approved", path, locator)
    if narrow:
        shown = ", ".join(ctx.redact(a)[:60] for a in narrow[:6])
        permission(
            ctx, NAME, Severity.LOW, f"{len(narrow)} tool rules auto-approved", path, locator, shown
        )
