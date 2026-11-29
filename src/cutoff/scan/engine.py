from __future__ import annotations

import dataclasses
import socket
import time
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path

from cutoff.models import Category, Finding, ScanReport, Severity
from cutoff.scan import AGENT_NAMES, ScanLimits
from cutoff.scan.agents import detector
from cutoff.scan.context import ScanContext, kind_label, make_context

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
_AGENT_RANK = {a: i for i, a in enumerate(AGENT_NAMES)}


def run_scan(
    home: str | Path | None,
    agents: list[str] | None,
    deep: bool,
    projects: list[str | Path] | None,
    deep_timeout: float,
    env: Mapping[str, str] | None = None,
    limits: ScanLimits | None = None,
) -> ScanReport:
    unknown = [a for a in agents or [] if a not in AGENT_NAMES]
    if unknown:
        raise ValueError(f"unknown agent(s): {', '.join(unknown)}")
    ctx = make_context(home, deep, deep_timeout, projects, env=env, limits=limits)
    infos: dict[str, dict] = {}
    for name in AGENT_NAMES:
        if agents and name not in agents:
            continue
        ctx.agent = name
        try:
            infos[name] = detector(name).scan(ctx)
        except Exception as e:  # one broken detector must not hide the rest
            infos[name] = {"detected": None, "error": type(e).__name__}
    _dedupe(ctx)
    _duplicates(ctx)
    findings = sorted(
        ctx.findings,
        key=lambda f: (_AGENT_RANK.get(f.agent, 99), _SEV_RANK[f.severity], f.category, f.title),
    )
    meta = {
        "home": str(ctx.home),
        "deep": deep,
        "deep_stats": ctx.deep_stats,
        "env": ctx.real_home,
        "limits": dataclasses.asdict(ctx.limits),
        "skipped": ctx.skipped,
    }
    report = ScanReport(
        host=socket.gethostname(), generated_at=time.time(), agents=infos, findings=findings
    )
    report.meta = meta
    return report


def _dedupe(ctx: ScanContext) -> None:
    seen: set[str] = set()
    out = []
    for f in ctx.findings:
        if f.id in seen:
            continue
        seen.add(f.id)
        out.append(f)
    ctx.findings = out


def _duplicates(ctx: ScanContext) -> None:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in ctx.findings:
        if f.secret is not None:
            groups[f.secret.fingerprint].append(f)
    for fp, fs in groups.items():
        places = list(dict.fromkeys((f.source_path, f.locator) for f in fs))
        if len(places) < 2:
            continue
        agents = list(dict.fromkeys(f.agent for f in fs))
        s = fs[0].secret
        backups = any(".bak" in Path(p).name or "backup" in Path(p).name for p, _ in places)
        leaked = any(f.category == Category.TRANSCRIPT for f in fs)
        where = "; ".join(
            f"{ctx.display(p)}" + (f" {loc}" if loc and not loc.startswith("byte:") else "")
            for p, loc in places[:12]
        )
        ctx.add(
            Finding(
                agent=agents[0] if len(agents) == 1 else "host",
                category=Category.CREDENTIAL,
                severity=Severity.HIGH if (leaked or len(agents) > 1) else Severity.MEDIUM,
                title=f"Same {kind_label(s.kind)} {s.preview} stored in {len(places)} places"
                + (f" across {len(agents)} agents" if len(agents) > 1 else "")
                + (" (incl. backup copies)" if backups else ""),
                source_path=places[0][0],
                locator=f"fingerprint:{fp}",
                detail=f"agents: {', '.join(agents)}; {where}",
                risks=[
                    "revoking it cuts off every agent listed; rotating it means updating every copy"
                ],
            )
        )
