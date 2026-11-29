from __future__ import annotations

from typing import Any

from cutoff.models import Severity
from cutoff.scan.common import mcp_servers, permission
from cutoff.scan.context import ScanContext

NAME = "cursor"
_BROAD = {"Shell(*)", "Write(*)", "Shell(**)", "*"}


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.home / ".cursor"
    auth_dir = ctx.xdg_config() / "cursor"
    info: dict[str, Any] = {
        "detected": ctx.is_dir(root) or ctx.is_dir(auth_dir),
        "paths": [ctx.display(p) for p in (root, auth_dir) if ctx.is_dir(p)],
    }
    if not info["detected"] and not ctx.projects:
        return info
    summary: dict[str, Any] = {"mcp_servers": 0}
    mcp_files = [root / "mcp.json"] + [p / ".cursor" / "mcp.json" for p in ctx.projects]
    for p in mcp_files:
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            summary["mcp_servers"] += mcp_servers(
                ctx, NAME, doc.get("mcpServers"), p, "json", ["mcpServers"]
            )
    cli = root / "cli-config.json"
    doc = ctx.load(cli, "json") if ctx.is_file(cli) else None
    if isinstance(doc, dict):
        ctx.scan_tree(NAME, doc, cli, "json", title="Cursor CLI config")
        perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        allow = perms.get("allow") if isinstance(perms.get("allow"), list) else []
        for i, a in enumerate(allow):
            if isinstance(a, str):
                sev = Severity.HIGH if a.strip() in _BROAD else Severity.LOW
                permission(
                    ctx,
                    NAME,
                    sev,
                    f"{ctx.redact(a)[:80]} auto-approved",
                    cli,
                    f"permissions.allow[{i}]",
                )
    for p in (auth_dir / "auth.json", root / "auth.json"):
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            ctx.scan_tree(NAME, doc, p, "json", title="Cursor login", provider_hint="cursor")
    info["config"] = summary
    return info
