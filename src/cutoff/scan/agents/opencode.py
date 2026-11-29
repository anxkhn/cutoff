from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from cutoff import secrets as sec
from cutoff.models import Category, Severity
from cutoff.scan import parsers
from cutoff.scan.common import hook_file, mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "opencode"
CONFIG_NAMES = ("opencode.jsonc", "opencode.json", "config.json")
_FILE_REF = re.compile(r"\{file:([^}]+)\}")
_BROAD = {"bash", "edit", "external_directory", "*"}


def scan(ctx: ScanContext) -> dict[str, Any]:
    cfg_dir = ctx.xdg_config() / "opencode"
    data_dir = ctx.xdg_data() / "opencode"
    state_dir = ctx.xdg_state() / "opencode"
    dirs = (cfg_dir, data_dir, state_dir)
    info: dict[str, Any] = {
        "detected": any(ctx.is_dir(d) for d in dirs),
        "paths": [ctx.display(p) for p in dirs if ctx.is_dir(p)],
    }
    if not info["detected"] and not ctx.projects:
        return info

    configs = [cfg_dir / n for n in CONFIG_NAMES]
    if ctx.real_home and ctx.env.get("OPENCODE_CONFIG"):
        configs.append(Path(ctx.env["OPENCODE_CONFIG"]).expanduser())
    for proj in ctx.projects:
        configs += [proj / "opencode.jsonc", proj / "opencode.json"]
        configs += [proj / ".opencode" / n for n in CONFIG_NAMES]
    summary: dict[str, Any] = {"configs": [], "mcp_servers": 0, "plugins": 0}
    saw_permission = False
    for path in configs:
        if not ctx.is_file(path):
            continue
        cfg = ctx.load(path, "json")
        if not isinstance(cfg, dict):
            continue
        summary["configs"].append(ctx.display(path))
        saw_permission |= _config(ctx, cfg, path, summary)
    if summary["configs"] and not saw_permission:
        first = next(p for p in configs if ctx.display(p) == summary["configs"][0])
        permission(
            ctx,
            NAME,
            Severity.HIGH,
            "bash and edits run without approval (OpenCode default, no permission rules)",
            first,
            "permission",
            "OpenCode defaults most permissions to allow when no `permission` key is set",
            ["the model can run any shell command as your user"],
        )

    for p in (cfg_dir / "server.env", cfg_dir / ".env"):
        if ctx.is_file(p):
            ctx.scan_env_file(NAME, p, title="OpenCode server credential")
    for p in sorted(cfg_dir.glob("*.json")) if ctx.is_dir(cfg_dir) else []:
        if p.name in CONFIG_NAMES or p.name in {
            "package.json",
            "package-lock.json",
            "tsconfig.json",
        }:
            continue
        if "cookie" in p.name.lower():
            _cookies(ctx, p)
        else:
            doc = ctx.load(p, "json")
            if doc is not None:
                ctx.scan_tree(NAME, doc, p, "json", title=f"OpenCode {p.name}")
    for d in ("plugin", "plugins"):
        for f in ctx.files(cfg_dir / d, "*"):
            if f.suffix in {".js", ".ts", ".mjs", ".cjs"}:
                hook_file(ctx, NAME, f, "OpenCode local plugin", Severity.MEDIUM)
                summary["plugins"] += 1

    for name in ("auth.json", "mcp-auth.json"):
        p = data_dir / name
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            title = "OpenCode provider login" if name == "auth.json" else "OpenCode MCP OAuth"
            ctx.scan_tree(NAME, doc, p, "json", title=title)
            summary.setdefault("logins", []).extend(sorted(doc))

    for p in ctx.files(state_dir, "service*.json", limit=20):
        _service(ctx, p)

    deep_paths = [data_dir / "opencode.db", data_dir / "opencode.db-wal"]
    if ctx.deep:
        deep_paths += ctx.files(data_dir / "storage", "**/*.json", limit=20000)
        deep_paths += ctx.files(data_dir / "log", "*.log")
        deep_paths += ctx.files(data_dir / "tool-output", "*")
    summary["deep"] = transcripts(ctx, NAME, deep_paths, label="OpenCode session store")
    info["config"] = summary
    return info


def _config(ctx: ScanContext, cfg: dict[str, Any], path: Path, summary: dict[str, Any]) -> bool:
    ctx.scan_tree(NAME, cfg, path, "json", skip={"mcp"})
    _file_refs(ctx, cfg, path)
    saw = False
    if "permission" in cfg:
        saw = True
        _permission(ctx, cfg["permission"], path, "permission")
    agents = cfg.get("agent")
    if isinstance(agents, dict):
        for name, a in agents.items():
            if isinstance(a, dict) and "permission" in a:
                _permission(ctx, a["permission"], path, f"agent.{name}.permission", name)
    if isinstance(cfg.get("mcp"), dict):
        summary["mcp_servers"] += mcp_servers(ctx, NAME, cfg["mcp"], path, "json", ["mcp"])
    plugins = cfg.get("plugin") or []
    if isinstance(plugins, list):
        for i, plug in enumerate(plugins):
            permission(
                ctx,
                NAME,
                Severity.MEDIUM,
                f"OpenCode plugin {ctx.redact(str(plug))}",
                path,
                f"plugin[{i}]",
                "loaded into the OpenCode process on start; can hook every tool call",
                ["plugin code runs with your user's privileges and sees every tool call"],
                category=Category.HOOK,
            )
            summary["plugins"] += 1
    share = cfg.get("share")
    if share == "auto":
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            "Every session is shared to a public URL (share: auto)",
            path,
            "share",
            risks=["transcripts, including any secret the agent read, become public links"],
        )
    return saw


def _permission(
    ctx: ScanContext, perm: Any, path: Path, locator: str, agent_name: str = ""
) -> None:
    who = f" for agent {agent_name}" if agent_name else ""
    if perm == "allow":
        permission(
            ctx,
            NAME,
            Severity.HIGH,
            f'permission: "allow" auto-approves every tool{who}',
            path,
            locator,
            "bash, edits, external directories and doom-loop prompts all run without asking",
            ["the model can run any shell command and edit any file as your user"],
        )
        return
    if not isinstance(perm, dict):
        return
    for tool, rule in perm.items():
        if tool not in _BROAD and tool not in {"webfetch", "task"}:
            continue
        loc = f"{locator}.{tool}" if re.fullmatch(r"[\w-]+", tool) else f'{locator}["{tool}"]'
        if rule == "allow":
            sev = Severity.HIGH if tool in _BROAD else Severity.LOW
            permission(ctx, NAME, sev, f"{tool} auto-approved{who}", path, loc)
        elif isinstance(rule, dict):
            allowed = [k for k, v in rule.items() if v == "allow"]
            if "*" in allowed:
                permission(
                    ctx,
                    NAME,
                    Severity.HIGH,
                    f"{tool} auto-approved for all patterns{who}",
                    path,
                    loc,
                )
            elif allowed:
                shown = ", ".join(ctx.redact(a) for a in allowed[:8])
                permission(
                    ctx,
                    NAME,
                    Severity.LOW,
                    f"{len(allowed)} {tool} patterns auto-approved{who}",
                    path,
                    loc,
                    shown,
                )
    if "bash" not in perm and "*" not in perm:
        permission(
            ctx,
            NAME,
            Severity.HIGH,
            f"bash runs without approval (default allow){who}",
            path,
            locator,
            "no bash rule and no ask/deny default",
        )


def _file_refs(ctx: ScanContext, cfg: dict[str, Any], path: Path) -> None:
    for segs, value in parsers.walk_strings(cfg):
        m = _FILE_REF.search(value)
        if not m:
            continue
        ref = m.group(1).strip()
        target = (ctx.home / ref[2:]) if ref.startswith("~/") else (path.parent / ref)
        text = ctx.read_text(target, limit=64 * 1024)
        if not text:
            continue
        raw = text.strip()
        hint = parsers.format_path(segs)
        found = sec.classify(raw, hint)
        if found:
            ctx.credential(
                NAME,
                raw,
                *found,
                target,
                "file_text",
                f"byte:{len(text[: text.index(raw)].encode())}:{len(raw.encode())}",
                title=f"Secret file referenced by {hint}",
            )


def _service(ctx: ScanContext, path: Path) -> None:
    """OpenCode's shared background service registers itself in
    ``$XDG_STATE_HOME/opencode/service*.json`` with the basic-auth password for its API."""
    doc = ctx.load(path, "json")
    if not isinstance(doc, dict):
        return
    ctx.scan_tree(
        NAME, doc, path, "json", title="OpenCode background service", provider_hint="opencode"
    )
    url = doc.get("url")
    if isinstance(url, str) and url:
        host = url.split("://", 1)[-1].split("/", 1)[0]
        permission(
            ctx,
            NAME,
            Severity.MEDIUM,
            f"Shared OpenCode background service registered ({ctx.redact(host)})",
            path,
            "url",
            "`opencode run` sends work to this service unless given --standalone or --server; "
            "its tools run in the service's environment, not the caller's",
            ["anyone with the service password can run tools as your user"],
        )


def _cookies(ctx: ScanContext, path: Path) -> None:
    doc = ctx.load(path, "json")
    if not isinstance(doc, dict):
        return
    provider = sec.provider_from_hint(path.stem.replace("-cookies", "")) or path.stem.split("-")[0]
    items: list[tuple[str, Any, list[str | int]]] = [(str(k), v, [str(k)]) for k, v in doc.items()]
    if isinstance(doc.get("cookies"), list):
        items = [
            (str(c.get("name", "")), c.get("value"), ["cookies", i, "value"])
            for i, c in enumerate(doc["cookies"])
            if isinstance(c, dict)
        ]
    for name, value, segs in items:
        if not isinstance(value, str):
            continue
        lname = name.lower()
        if "csrf" in lname or not any(t in lname for t in ("session", "auth", "token", "sid")):
            continue
        found = sec.classify(value, name)
        if not found and len(value) >= 16:
            found = ("session_cookie", provider)
        if found:
            ctx.credential(
                NAME,
                value,
                *found,
                path,
                "file_json",
                parsers.format_path(segs),
                title=f"{provider.capitalize()} session cookie in {path.name}",
                severity=Severity.HIGH,
                risks=[f"log in to {provider} as the user without a password or 2FA"],
            )
