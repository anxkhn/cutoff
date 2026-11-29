from __future__ import annotations

from pathlib import Path
from typing import Any

from cutoff.models import Severity
from cutoff.scan.common import mcp_servers, permission, transcripts
from cutoff.scan.context import ScanContext

NAME = "codex"


def scan(ctx: ScanContext) -> dict[str, Any]:
    root = ctx.codex_home()
    info: dict[str, Any] = {"detected": ctx.is_dir(root), "paths": []}
    if not info["detected"]:
        return info
    info["paths"] = [ctx.display(root)]
    summary: dict[str, Any] = {}
    cfg_path = root / "config.toml"
    cfg = ctx.load(cfg_path, "toml") if ctx.is_file(cfg_path) else None
    if isinstance(cfg, dict):
        ctx.scan_tree(NAME, cfg, cfg_path, "toml", skip={"mcp_servers"})
        summary["mcp_servers"] = mcp_servers(
            ctx, NAME, cfg.get("mcp_servers"), cfg_path, "toml", ["mcp_servers"]
        )
        _policy(ctx, cfg, cfg_path, "")
        profiles = cfg.get("profiles") if isinstance(cfg.get("profiles"), dict) else {}
        for name, prof in profiles.items():
            if isinstance(prof, dict):
                _policy(ctx, prof, cfg_path, f"profiles.{name}.")
        projects = cfg.get("projects") if isinstance(cfg.get("projects"), dict) else {}
        trusted = [
            p
            for p, v in projects.items()
            if isinstance(v, dict) and v.get("trust_level") == "trusted"
        ]
        if trusted:
            permission(
                ctx,
                NAME,
                Severity.LOW,
                f"{len(trusted)} trusted project(s)",
                cfg_path,
                "projects",
                ", ".join(ctx.display(t) for t in trusted[:5]),
            )
    auth = root / "auth.json"
    doc = ctx.load(auth, "json") if ctx.is_file(auth) else None
    if isinstance(doc, dict):
        ctx.scan_tree(NAME, doc, auth, "json", title="Codex login", provider_hint="openai")
    paths = [root / "history.jsonl"]
    if ctx.deep:
        paths = ctx.files(root / "sessions", "**/*.jsonl") + paths
    summary["deep"] = transcripts(ctx, NAME, paths, label="Codex transcript")
    info["config"] = summary
    return info


def _policy(ctx: ScanContext, cfg: dict[str, Any], path: Path, prefix: str) -> None:
    approval = cfg.get("approval_policy")
    sandbox = cfg.get("sandbox_mode")
    if sandbox == "danger-full-access":
        sev = Severity.CRITICAL if approval == "never" else Severity.HIGH
        permission(
            ctx,
            NAME,
            sev,
            f"{prefix}sandbox_mode danger-full-access",
            path,
            f"{prefix}sandbox_mode",
            f"approval_policy={approval}",
            ["commands run unsandboxed with full disk and network access"],
        )
    if approval == "never":
        permission(
            ctx,
            NAME,
            Severity.HIGH,
            f"{prefix}approval_policy never",
            path,
            f"{prefix}approval_policy",
            "commands never ask for approval",
        )
