from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any

from cutoff.models import Category, Severity
from cutoff.scan import parsers
from cutoff.scan.common import hook_file, mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "hermes"
_TRUE = {"1", "true", "yes", "on"}
_BROAD_ALLOW = {"*", "rm", "bash", "sh", "python", "python3", "sudo", "curl", "node", "git"}
_RISKY_RULE_KEYS = ("script execution", "recursive", "delete", "rm ", "sudo", "pipe", "curl")


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.hermes_home()
    info: dict[str, Any] = {"detected": ctx.is_dir(root), "paths": []}
    if not info["detected"]:
        return info
    roots = [root]
    profiles = root / "profiles"
    if ctx.is_dir(profiles):
        roots += sorted(p for p in profiles.iterdir() if ctx.is_dir(p))
    info["paths"] = [ctx.display(r) for r in roots]
    summary: dict[str, Any] = {"profiles": len(roots) - 1}
    for r in roots:
        _profile(ctx, r, summary)
    info["config"] = summary
    pid = root / "gateway.pid"
    if ctx.is_file(pid):
        info["gateway_pid_file"] = True
    return info


def _profile(ctx: ScanContext, root: Path, summary: dict[str, Any]) -> None:
    env_path = root / ".env"
    env: dict[str, str] = {}
    text = ctx.read_text(env_path)
    if text is not None:
        env = {k: v for k, v, _ in parsers.parse_env(text)}
        ctx.scan_env_file(NAME, env_path)
        _env_permissions(ctx, env, env_path)
    for bak in sorted(root.glob(".env.*")) if ctx.is_dir(root) else []:
        if bak.name in {".env.lock", ".env.example"} or bak.suffix == ".lock":
            continue
        ctx.scan_env_file(NAME, bak, title="Backup copy")

    cfg_path = root / "config.yaml"
    cfg = ctx.load(cfg_path, "yaml") if ctx.is_file(cfg_path) else None
    if isinstance(cfg, dict):
        ctx.scan_tree(NAME, cfg, cfg_path, "yaml", skip={"mcp_servers"})
        _config_permissions(ctx, cfg, cfg_path, env, summary)
        summary["mcp_servers"] = summary.get("mcp_servers", 0) + mcp_servers(
            ctx, NAME, cfg.get("mcp_servers"), cfg_path, "yaml", ["mcp_servers"]
        )
    for bak in sorted(root.glob("config.yaml.*")) if ctx.is_dir(root) else []:
        doc = ctx.load(bak, "yaml")
        if isinstance(doc, dict):
            ctx.scan_tree(NAME, doc, bak, "yaml", title="Backup config")

    auth_path = root / "auth.json"
    auth = ctx.load(auth_path, "json") if ctx.is_file(auth_path) else None
    if isinstance(auth, dict):
        ctx.scan_tree(NAME, auth, auth_path, "json", title="Hermes credential store")
        pools = auth.get("credential_pool") or {}
        if isinstance(pools, dict):
            summary["credential_pools"] = {
                k: [e.get("source", "?") for e in v if isinstance(e, dict)]
                for k, v in pools.items()
                if isinstance(v, list)
            }

    for f in ctx.files(root / "hooks", "*"):
        hook_file(ctx, NAME, f, "Hermes gateway hook", Severity.MEDIUM)
    for f in ctx.files(root / "agent-hooks", "*"):
        hook_file(ctx, NAME, f, "Hermes shell hook script", Severity.MEDIUM)
    plugins = root / "plugins"
    if ctx.is_dir(plugins):
        for p in sorted(plugins.iterdir()):
            if ctx.is_dir(p):
                permission(
                    ctx,
                    NAME,
                    Severity.LOW,
                    f"Hermes plugin {p.name}",
                    p,
                    detail="runs in-process with the agent once enabled",
                    category=Category.HOOK,
                )

    for dump in ctx.files(root / "sessions", "request_dump_*.json"):
        doc = ctx.load(dump, "json")
        if isinstance(doc, dict) and isinstance(doc.get("request"), dict):
            headers = doc["request"].get("headers")
            ctx.scan_tree(
                NAME,
                headers,
                dump,
                "json",
                title="Request dump header",
                prefix=["request", "headers"],
            )

    deep_paths = [root / "state.db", root / "state.db-wal", root / ".hermes_history"]
    if ctx.deep:
        deep_paths += ctx.files(root / "sessions", "*.json*")
        deep_paths += ctx.files(root / "logs", "**/*.log*")
        deep_paths += ctx.files(root / "cache" / "pruned", "*", limit=2000)
    summary.setdefault("deep", []).extend(
        transcripts(ctx, NAME, deep_paths, label="Hermes session store")
    )


def _env_permissions(ctx: ScanContext, env: dict[str, str], path: Path) -> None:
    if env.get("HERMES_YOLO_MODE", "").lower() in _TRUE:
        permission(
            ctx,
            NAME,
            Severity.CRITICAL,
            "HERMES_YOLO_MODE skips every command approval",
            path,
            "HERMES_YOLO_MODE",
            risks=["any terminal command runs without review"],
        )
    for k, v in env.items():
        if k.endswith("_ALLOW_ALL_USERS") and v.lower() in _TRUE:
            permission(
                ctx,
                NAME,
                Severity.CRITICAL,
                f"{k}: anyone who can message the bot drives the agent",
                path,
                k,
                risks=["strangers get a shell on this machine through the chat platform"],
            )


def _config_permissions(
    ctx: ScanContext, cfg: dict[str, Any], path: Path, env: dict[str, str], summary: dict[str, Any]
) -> None:
    approvals = cfg.get("approvals") if isinstance(cfg.get("approvals"), dict) else {}
    mode = str(approvals.get("mode", "smart")).lower()
    summary["approvals_mode"] = mode
    if mode in {"off", "false", "none", "yolo"}:
        permission(
            ctx,
            NAME,
            Severity.CRITICAL,
            "approvals.mode: off skips every command approval",
            path,
            "approvals.mode",
            risks=["any terminal command runs without review"],
        )
    if approvals.get("destructive_slash_confirm") is False:
        permission(
            ctx,
            NAME,
            Severity.LOW,
            "Destructive slash commands run without confirmation",
            path,
            "approvals.destructive_slash_confirm",
        )
    if cfg.get("hooks_auto_accept") is True:
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            "hooks_auto_accept trusts every new shell hook",
            path,
            "hooks_auto_accept",
        )
    allow = cfg.get("command_allowlist")
    if isinstance(allow, list):
        for i, entry in enumerate(allow):
            if not isinstance(entry, str):
                continue
            e = entry.strip().lower()
            broad = (
                e in _BROAD_ALLOW
                or fnmatch.fnmatch("anything at all", e)
                or any(k in e for k in _RISKY_RULE_KEYS)
            )
            permission(
                ctx,
                NAME,
                Severity.HIGH if broad else Severity.MEDIUM,
                f"Command permanently approved: {ctx.redact(entry)[:80]}",
                path,
                f"command_allowlist[{i}]",
                "silently approved in every session, including unattended cron and gateway runs",
            )
    terminal = cfg.get("terminal") if isinstance(cfg.get("terminal"), dict) else {}
    backend = terminal.get("backend") or env.get("TERMINAL_ENV") or "local"
    summary["terminal_backend"] = backend
    if backend == "local":
        permission(
            ctx,
            NAME,
            Severity.LOW,
            "Terminal tool runs directly on the host (backend: local)",
            path,
            "terminal.backend",
            "no container or VM between the model and your files",
        )
    hooks = cfg.get("hooks")
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            for i, h in enumerate(entries if isinstance(entries, list) else []):
                if isinstance(h, dict) and h.get("command"):
                    permission(
                        ctx,
                        NAME,
                        Severity.MEDIUM,
                        f"Shell hook on {event}",
                        path,
                        f"hooks.{event}[{i}]",
                        f"command: {ctx.redact(str(h['command']))[:120]}",
                        category=Category.HOOK,
                    )
    _platforms(ctx, cfg, path, env)


def _platforms(ctx: ScanContext, cfg: dict[str, Any], path: Path, env: dict[str, str]) -> None:
    platforms = cfg.get("platforms") if isinstance(cfg.get("platforms"), dict) else {}
    names = set(platforms) | {k.split("_", 1)[0].lower() for k in env if k.endswith("_BOT_TOKEN")}
    for name in sorted(names):
        pc = platforms.get(name) if isinstance(platforms.get(name), dict) else {}
        token_var = f"{name.upper()}_BOT_TOKEN"
        if pc.get("enabled") is False or not (pc.get("enabled") or env.get(token_var)):
            continue
        policy = pc.get("dm_policy") or (cfg.get(name) or {}).get("dm_policy") or "?"
        allow_from = pc.get("allow_from") or []
        open_policy = str(policy).lower() in {"open", "all", "any"}
        sev = Severity.CRITICAL if open_policy else Severity.HIGH
        permission(
            ctx,
            NAME,
            sev,
            f"{name.capitalize()} bot can drive this agent remotely",
            path,
            f"platforms.{name}",
            f"dm_policy={policy}, {len(allow_from)} allowed user(s), toolsets="
            + ",".join(map(str, (cfg.get("platform_toolsets") or {}).get(name, []))),
            ["whoever controls an allowed chat account or the bot token can run tools here"],
        )
