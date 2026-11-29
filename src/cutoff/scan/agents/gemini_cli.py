from __future__ import annotations

from typing import Any

from cutoff.models import Severity
from cutoff.scan.common import mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "gemini-cli"


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.home / ".gemini"
    info: dict[str, Any] = {"detected": ctx.is_dir(root), "paths": []}
    if not info["detected"]:
        return info
    info["paths"] = [ctx.display(root)]
    summary: dict[str, Any] = {}
    p = root / "settings.json"
    s = ctx.load(p, "json") if ctx.is_file(p) else None
    if isinstance(s, dict):
        ctx.scan_tree(NAME, s, p, "json", skip={"mcpServers"})
        summary["mcp_servers"] = mcp_servers(
            ctx, NAME, s.get("mcpServers"), p, "json", ["mcpServers"]
        )
        general = s.get("general") if isinstance(s.get("general"), dict) else {}
        mode = general.get("defaultApprovalMode") or s.get("defaultApprovalMode")
        if mode == "yolo":
            permission(
                ctx,
                NAME,
                Severity.CRITICAL,
                "defaultApprovalMode yolo approves every tool",
                p,
                "general.defaultApprovalMode",
            )
        elif mode == "auto_edit":
            permission(
                ctx,
                NAME,
                Severity.MEDIUM,
                "defaultApprovalMode auto_edit approves edits",
                p,
                "general.defaultApprovalMode",
            )
        tools = s.get("tools") if isinstance(s.get("tools"), dict) else {}
        if tools.get("autoAccept") or s.get("autoAccept"):
            permission(
                ctx,
                NAME,
                Severity.MEDIUM,
                "autoAccept runs safe-looking tools unprompted",
                p,
                "tools.autoAccept",
            )
        allowed = tools.get("allowed") or s.get("allowedTools") or []
        for i, a in enumerate(allowed if isinstance(allowed, list) else []):
            if isinstance(a, str):
                broad = a.strip() in {"run_shell_command", "ShellTool", "*"}
                permission(
                    ctx,
                    NAME,
                    Severity.HIGH if broad else Severity.LOW,
                    f"{ctx.redact(a)[:80]} auto-approved",
                    p,
                    f"tools.allowed[{i}]",
                )
    for name in ("oauth_creds.json", "google_accounts.json", "mcp-oauth-tokens.json"):
        f = root / name
        doc = ctx.load(f, "json") if ctx.is_file(f) else None
        if doc is not None:
            ctx.scan_tree(NAME, doc, f, "json", title="Gemini CLI login", provider_hint="google")
    env = root / ".env"
    if ctx.is_file(env):
        ctx.scan_env_file(NAME, env)
    tmp = ctx.files(root / "tmp", "**/*.json*") if ctx.deep else []
    summary["deep"] = transcripts(ctx, NAME, tmp, label="Gemini CLI transcript")
    info["config"] = summary
    return info
