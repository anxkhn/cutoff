from __future__ import annotations

from pathlib import Path
from typing import Any

from cutoff import secrets as sec
from cutoff.models import Category, Severity
from cutoff.scan import parsers
from cutoff.scan.agents.host import gh_hosts_path
from cutoff.scan.common import hook_file, mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "copilot"
TOKEN_ENV = ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
_BROAD_CMDS = {"bash", "sh", "zsh", "rm", "sudo", "curl", "python", "python3", "node", "git"}


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.copilot_home()
    info: dict[str, Any] = {"detected": ctx.is_dir(root), "paths": []}
    if not info["detected"]:
        return info
    info["paths"] = [ctx.display(root)]
    summary: dict[str, Any] = {"auth_sources": []}

    cfg_path = root / "config.json"
    cfg = ctx.load(cfg_path, "json") if ctx.is_file(cfg_path) else None
    if isinstance(cfg, dict):
        found = ctx.scan_tree(NAME, cfg, cfg_path, "json", title="Copilot CLI stored login")
        if found:
            summary["auth_sources"].append("config.json (plaintext)")
        _trusted(ctx, cfg, cfg_path)

    settings_path = root / "settings.json"
    settings = ctx.load(settings_path, "json") if ctx.is_file(settings_path) else None
    if isinstance(settings, dict):
        ctx.scan_tree(NAME, settings, settings_path, "json", skip={"hooks"})
        _settings(ctx, settings, settings_path)

    for name in ("permissions-config.json", "permissions-config"):
        p = root / name
        if ctx.is_file(p):
            doc = ctx.load(p, "json")
            if isinstance(doc, dict):
                ctx.scan_tree(NAME, doc, p, "json", title="Saved approval")
                _saved_permissions(ctx, doc, p)
            break

    mcp_path = root / "mcp-config.json"
    mcp = ctx.load(mcp_path, "json") if ctx.is_file(mcp_path) else None
    if isinstance(mcp, dict):
        summary["mcp_servers"] = mcp_servers(
            ctx, NAME, mcp.get("mcpServers"), mcp_path, "json", ["mcpServers"]
        )
    prov = root / "providers.json"
    doc = ctx.load(prov, "json") if ctx.is_file(prov) else None
    if doc is not None:
        ctx.scan_tree(NAME, doc, prov, "json", title="Copilot BYOK provider")
    for d in ("mcp-oauth-config", "mcp-secrets"):
        for f in ctx.files(root / d, "**/*"):
            text = ctx.read_text(f)
            if text is None:
                continue
            try:
                ctx.scan_tree(NAME, parsers.load_json(text), f, "json", title=f"Copilot {d}")
            except ValueError:
                continue
    for f in ctx.files(root / "hooks", "*"):
        hook_file(ctx, NAME, f, "Copilot CLI hook", Severity.MEDIUM)
    plugins = root / "installed-plugins"
    if ctx.is_dir(plugins):
        for p in sorted(plugins.iterdir()):
            permission(
                ctx, NAME, Severity.LOW, f"Copilot CLI plugin {p.name}", p, category=Category.HOOK
            )

    _auth_fallbacks(ctx, summary)

    always = ctx.files(root / "session-state", "**/*.jsonl") + ctx.files(root / "logs", "*.log")
    always += ctx.files(root / "session-state", "**/*.yaml")
    transcripts(ctx, NAME, always, always=True, label="Copilot session log")
    deep_paths = [root / "session-store.db"]
    if ctx.deep:
        deep_paths += ctx.files(root / "command-history-state", "**/*")
    summary["deep"] = transcripts(ctx, NAME, deep_paths, label="Copilot session store")
    info["config"] = summary
    return info


def _auth_fallbacks(ctx: ScanContext, summary: dict[str, Any]) -> None:
    """Copilot CLI tries COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN, its stored login,
    then the gh CLI token."""
    if ctx.real_home:
        for var in TOKEN_ENV:
            v = ctx.env.get(var)
            found = sec.classify(v, var) if v else None
            if found:
                ctx.credential(
                    NAME,
                    v,
                    *found,
                    None,
                    "env",
                    var,
                    title=f"{var} in the environment (Copilot CLI auth)",
                )
                summary["auth_sources"].append(f"env {var}")
    gh = gh_hosts_path(ctx)
    doc = ctx.load(gh, "yaml") if ctx.is_file(gh) else None
    if not isinstance(doc, dict):
        return
    for segs, value in parsers.walk_strings(doc):
        if not segs or segs[-1] != "oauth_token":
            continue
        loc = parsers.format_path(segs)
        found = sec.classify(value, loc)
        if found:
            ctx.credential(
                NAME,
                value,
                *found,
                gh,
                "file_yaml",
                loc,
                title="gh CLI token Copilot CLI falls back to",
            )
            summary["auth_sources"].append("gh CLI hosts.yml")


def _trusted(ctx: ScanContext, cfg: dict[str, Any], path: Path) -> None:
    folders = cfg.get("trusted_folders") or cfg.get("trustedFolders") or []
    home = str(ctx.home).rstrip("/")
    for i, f in enumerate(folders if isinstance(folders, list) else []):
        fs = str(f).rstrip("/") or "/"
        broad = fs in {"/", home, "~"} or home.startswith(fs + "/")
        permission(
            ctx,
            NAME,
            Severity.HIGH if broad else Severity.LOW,
            f"Trusted folder {ctx.display(fs)}",
            path,
            f"trusted_folders[{i}]",
            "Copilot CLI reads and edits files here without asking for folder trust",
        )
    urls = cfg.get("allowed_urls") or []
    if isinstance(urls, list) and urls:
        permission(
            ctx,
            NAME,
            Severity.LOW,
            f"{len(urls)} URL(s) pre-approved for fetch",
            path,
            "allowed_urls",
            ", ".join(ctx.redact(str(u)) for u in urls[:5]),
        )


def _settings(ctx: ScanContext, s: dict[str, Any], path: Path) -> None:
    mode = s.get("defaultPermissionMode")
    if mode == "allow-all":
        permission(
            ctx,
            NAME,
            Severity.HIGH,
            'defaultPermissionMode "allow-all" approves every tool, path and URL',
            path,
            "defaultPermissionMode",
            risks=["the model can run any shell command"],
        )
    elif mode == "assisted":
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            'defaultPermissionMode "assisted": a model reviews requests instead of you',
            path,
            "defaultPermissionMode",
        )
    hooks = s.get("hooks")
    if isinstance(hooks, dict) and not s.get("disableAllHooks"):
        for event, entries in hooks.items():
            for i, h in enumerate(entries if isinstance(entries, list) else []):
                cmd = h.get("bash") or h.get("command") if isinstance(h, dict) else None
                if cmd:
                    permission(
                        ctx,
                        NAME,
                        Severity.MEDIUM,
                        f"Copilot CLI hook on {event}",
                        path,
                        f"hooks.{event}[{i}]",
                        f"command: {ctx.redact(str(cmd))[:120]}",
                        category=Category.HOOK,
                    )


def _saved_permissions(ctx: ScanContext, doc: dict[str, Any], path: Path) -> None:
    locations = doc.get("locations") or {}
    if not isinstance(locations, dict):
        return
    for loc, entry in locations.items():
        if not isinstance(entry, dict):
            continue
        for i, appr in enumerate(entry.get("tool_approvals") or []):
            if not isinstance(appr, dict):
                continue
            kind = appr.get("kind")
            locator = parsers.format_path(["locations", loc, "tool_approvals", i])
            where = ctx.display(loc)
            if kind == "commands":
                ids = [str(c) for c in appr.get("commandIdentifiers") or []]
                broad = any(c.split(":")[0].split()[0] in _BROAD_CMDS for c in ids if c.strip())
                sev = Severity.HIGH if broad else Severity.MEDIUM
                shown = ", ".join(ctx.redact(c) for c in ids[:6])
                permission(
                    ctx, NAME, sev, f"Shell commands pre-approved in {where}", path, locator, shown
                )
            elif kind in {"write", "mcp", "mcp-sampling", "custom-tool"}:
                target = appr.get("serverName") or appr.get("toolName") or ""
                permission(
                    ctx,
                    NAME,
                    Severity.MEDIUM,
                    f"{kind} pre-approved in {where} {target}",
                    path,
                    locator,
                )
        dirs = entry.get("allowed_directories") or []
        if dirs:
            permission(
                ctx,
                NAME,
                Severity.LOW,
                f"{len(dirs)} extra directories allowed in {ctx.display(loc)}",
                path,
                parsers.format_path(["locations", loc]),
            )
