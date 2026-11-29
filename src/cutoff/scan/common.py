"""Helpers several detectors share: MCP server entries, hooks, permission findings and
transcript scans."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from cutoff.models import Category, Finding, Severity
from cutoff.scan import deep, parsers
from cutoff.scan.context import ScanContext, human_size, kind_label

TRANSCRIPT_HIT_CAP = 100
ALWAYS_SCAN_LIMIT = 50 * 1024 * 1024


def permission(
    ctx: ScanContext,
    agent: str,
    severity: Severity,
    title: str,
    path: Path,
    locator: str | None = None,
    detail: str | None = None,
    risks: list[str] | None = None,
    category: Category = Category.PERMISSION,
) -> Finding:
    return ctx.add(
        Finding(
            agent=agent,
            category=category,
            severity=severity,
            title=title,
            source_path=str(path),
            locator=locator,
            detail=detail,
            risks=risks or [],
        )
    )


def describe_command(ctx: ScanContext, cfg: dict[str, Any]) -> str:
    cmd = cfg.get("command")
    args = cfg.get("args") or []
    parts: list[str] = []
    if isinstance(cmd, list):
        parts = [str(c) for c in cmd]
    elif isinstance(cmd, str):
        parts = [cmd]
    if isinstance(args, list):
        parts += [str(a) for a in args]
    return ctx.redact(" ".join(parts))[:200]


def mcp_server(
    ctx: ScanContext,
    agent: str,
    name: str,
    cfg: Any,
    path: Path,
    fmt: str,
    prefix: list[str | int],
) -> None:
    if not isinstance(cfg, dict):
        return
    locator = parsers.format_path(prefix)
    ctx.scan_tree(agent, cfg, path, fmt, title=f"MCP server {name}", prefix=prefix)
    enabled = cfg.get("enabled", cfg.get("disabled") is not True)
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    secret_keys = [
        k
        for k in ("headers", "environment", "env", "http_headers", "env_http_headers")
        if isinstance(cfg.get(k), dict) and cfg.get(k)
    ]
    if url:
        host = str(url).split("://", 1)[-1].split("/", 1)[0]
        title = f"Remote MCP server {name} ({ctx.redact(host)})"
        detail = f"url host {ctx.redact(host)}"
        risks = ["tool results from a third-party server enter the agent's context"]
        sev = Severity.MEDIUM
    else:
        cmd = describe_command(ctx, cfg)
        title = f"Local MCP server {name}"
        detail = f"command: {cmd}" if cmd else None
        risks = ["runs a local process with your user's privileges on every agent start"]
        sev = Severity.MEDIUM
    if secret_keys:
        detail = (detail + "; " if detail else "") + "passes " + ", ".join(secret_keys)
    if not enabled:
        sev = Severity.LOW
        title += " (disabled)"
    permission(ctx, agent, sev, title, path, locator, detail, risks, category=Category.MCP_SERVER)


def mcp_servers(
    ctx: ScanContext,
    agent: str,
    servers: Any,
    path: Path,
    fmt: str,
    prefix: list[str | int],
) -> int:
    if not isinstance(servers, dict):
        return 0
    n = 0
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        looks_server = any(k in cfg for k in ("type", "command", "url", "args", "serverUrl"))
        if not looks_server and all(isinstance(v, dict) for v in cfg.values()) and cfg:
            n += mcp_servers(ctx, agent, cfg, path, fmt, prefix + [name])
            continue
        mcp_server(ctx, agent, f"{name}", cfg, path, fmt, prefix + [name])
        n += 1
    return n


def hook_file(ctx: ScanContext, agent: str, path: Path, what: str, sev=Severity.LOW) -> None:
    permission(
        ctx,
        agent,
        sev,
        f"{what}: {path.name}",
        path,
        detail="runs automatically with your user's privileges",
        risks=["code that runs on agent events can read every credential listed here"],
        category=Category.HOOK,
    )


def transcripts(
    ctx: ScanContext,
    agent: str,
    paths: list[Path],
    always: bool = False,
    label: str = "transcript",
) -> list[dict[str, Any]]:
    """Stream-scan transcript files. ``always`` files are scanned without --deep within a
    per-file size cap and a shared time budget; deep files share the global --deep time
    budget. Files left out by either cap are counted in an INFO finding."""
    stats = []
    over_size: list[Path] = []
    over_time: list[Path] = []
    for p in paths:
        if not ctx.is_file(p):
            continue
        if always:
            try:
                if p.stat().st_size > ctx.limits.always_file_bytes:
                    over_size.append(p)
                    continue
            except OSError:
                continue
            if ctx.always_deadline is None:
                ctx.always_deadline = time.monotonic() + ctx.limits.always_seconds
            if time.monotonic() >= ctx.always_deadline:
                over_time.append(p)
                continue
            deadline = min(time.monotonic() + 10.0, ctx.always_deadline)
        else:
            if not ctx.deep:
                continue
            if ctx.deep_time_left() <= 0:
                stats.append({"path": ctx.display(p), "skipped": "time cap reached"})
                over_time.append(p)
                continue
            deadline = ctx.deep_deadline
        res = deep.scan_file(p, deadline)
        stat = {
            "path": ctx.display(p),
            "size": res.size,
            "bytes_scanned": res.bytes_scanned,
            "seconds": round(res.elapsed, 2),
            "truncated": res.truncated,
            "counts": dict(res.counts),
            "distinct": len(res.hits),
        }
        if res.presigned:
            stat["presigned_key_ids"] = len(res.presigned)
        stats.append(stat)
        if not always or res.hits:
            ctx.deep_stats.append({"agent": agent, **stat})
        hits = sorted(res.hits.values(), key=lambda h: h.first_offset)
        for h in hits[:TRANSCRIPT_HIT_CAP]:
            ctx.credential(
                agent,
                h.raw,
                h.kind,
                h.provider,
                p,
                "file_text",
                f"byte:{h.first_offset}:{len(h.raw.encode())}",
                title=f"{kind_label(h.kind)} leaked in {label} {p.name}",
                severity=Severity.HIGH,
                detail=f"{h.count} occurrence(s); the model provider and anyone with the file "
                "has seen it",
                category=Category.TRANSCRIPT,
            )
        if res.presigned:
            ctx.presigned(agent, p, [h.raw for h in res.presigned.values()], label)
        if res.truncated:
            permission(
                ctx,
                agent,
                Severity.INFO,
                f"Scan of {p.name} stopped at the time cap",
                p,
                detail=f"scanned {res.bytes_scanned >> 20} of {res.size >> 20} MB",
                category=Category.TRANSCRIPT,
            )
        if len(hits) > TRANSCRIPT_HIT_CAP:
            permission(
                ctx,
                agent,
                Severity.HIGH,
                f"{len(hits) - TRANSCRIPT_HIT_CAP} more distinct secrets in {p.name}",
                p,
                detail=", ".join(f"{k}={v}" for k, v in sorted(res.counts.items())),
                category=Category.TRANSCRIPT,
            )
    if over_size:
        ctx.note(
            f"{agent}|{label}",
            "size",
            f"{len(over_size)} {label} file(s) over "
            f"{human_size(ctx.limits.always_file_bytes)} not scanned",
            over_size[0],
            ", ".join(ctx.display(x) for x in over_size[:5])
            + ("; run with --deep to scan them" if not ctx.deep else ""),
        )
    if over_time:
        cap = "--deep time cap" if not always else "session-log time budget"
        ctx.note(
            f"{agent}|{label}",
            "time",
            f"{len(over_time)} {label} file(s) not scanned: {cap} reached",
            over_time[0],
            ", ".join(ctx.display(x) for x in over_time[:5])
            + (" ..." if len(over_time) > 5 else "")
            + (
                "; raise it with --deep-timeout"
                if not always
                else "; raise it with --always-timeout"
            ),
        )
    return stats
