"""Turn a ScanReport into text, Markdown or JSON. Only previews and fingerprints are
printed; a final guard replaces any raw value that still slipped into the output."""

from __future__ import annotations

import json
import time
from collections import Counter
from typing import Any

from cutoff.models import Category, Finding, ScanReport, Severity, to_dict
from cutoff.scan import AGENT_NAMES
from cutoff.term import plural

SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _meta(report: ScanReport) -> dict[str, Any]:
    return getattr(report, "meta", None) or {}


def _is_dup(f: Finding) -> bool:
    return bool(f.locator and f.locator.startswith("fingerprint:"))


def summarize(report: ScanReport) -> dict[str, Any]:
    creds = report.credentials()
    fps = {f.secret.fingerprint: f.secret for f in creds if f.secret}
    providers = sorted({s.provider for s in fps.values()})
    detected = [a for a, i in report.agents.items() if a != "host" and i.get("detected")]
    auto = [
        f
        for f in report.findings
        if f.category == Category.PERMISSION
        and f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
    ]
    sev = Counter(f.severity.value for f in report.findings)
    revocable = {f.secret.fingerprint for f in creds if f.secret and f.revocable}
    leaked = {f.secret.fingerprint for f in creds if f.secret and f.category == Category.TRANSCRIPT}
    dups = [f for f in report.findings if _is_dup(f)]
    line = (
        f"{plural(len(fps), 'credential')} across {plural(len(providers), 'provider')} "
        f"reachable by {plural(len(detected), 'agent')}; "
        f"{plural(len(auto), 'auto-approve setting')}"
    )
    return {
        "line": line,
        "credentials": len(fps),
        "credential_findings": len(creds),
        "providers": providers,
        "agents": detected,
        "auto_approve_settings": len(auto),
        "severity_counts": {s.value: sev.get(s.value, 0) for s in SEVERITIES},
        "revocable_credentials": len(revocable),
        "leaked_in_transcripts": len(leaked),
        "duplicated_secrets": len(dups),
        "skipped": len(_meta(report).get("skipped") or []),
    }


def _skipped_line(report: ScanReport) -> str:
    items = _meta(report).get("skipped") or []
    if not items:
        return ""
    shown = "; ".join(str(i.get("what", "")) for i in items[:3])
    more = f"; +{len(items) - 3} more" if len(items) > 3 else ""
    return f"Not scanned (limits hit, see INFO findings): {shown}{more}"


def _guard(text: str, report: ScanReport) -> str:
    raws = sorted(
        {f.secret.value.reveal() for f in report.credentials() if f.secret and f.secret.value},
        key=len,
        reverse=True,
    )
    for raw in raws:
        if len(raw) >= 6 and raw in text:
            text = text.replace(raw, "[REDACTED]")
    return text


def _where(f: Finding, home: str) -> str:
    p = f.source_path
    if home and p.startswith(home.rstrip("/") + "/"):
        p = "~/" + p[len(home.rstrip("/")) + 1 :]
    loc = f.locator
    if loc and not loc.startswith(("byte:", "fingerprint:")):
        return f"{p}  {loc}"
    return p


def _secret_line(f: Finding) -> str:
    s = f.secret
    assert s is not None
    rev = "revocable" if f.revocable else "manual revoke"
    return f"{s.preview}  fp {s.fingerprint}  {s.provider}/{s.kind}  {rev}"


def _finding_lines(f: Finding, home: str, *, agent: bool = False) -> list[str]:
    out = [f"    {f'[{f.agent}] ' if agent else ''}[{f.category.value}] {f.title}"]
    if f.secret:
        out.append(f"        {_secret_line(f)}")
    out.append(f"        {_where(f, home)}")
    if f.detail:
        out.append(f"        {f.detail}")
    if f.risks and f.severity in (Severity.CRITICAL, Severity.HIGH):
        out.append(f"        risk: {f.risks[0]}")
    return out


def render_text(report: ScanReport, max_rows: int | None = None) -> str:
    """The report as text. With ``max_rows``, a long report lists only that many findings,
    most severe first, and says how to see the rest."""
    meta = _meta(report)
    home = meta.get("home", "")
    summ = summarize(report)
    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report.generated_at))
    out = [f"Cutoff scan of {home or '~'} on {report.host} ({ts})", summ["line"]]
    sc = summ["severity_counts"]
    out.append(
        "  "
        + ", ".join(f"{sc[s.value]} {s.value}" for s in SEVERITIES)
        + f"; {summ['revocable_credentials']} credentials have an automated revoke adapter"
        + (f"; {summ['leaked_in_transcripts']} leaked in transcripts" if meta.get("deep") else "")
    )
    skipped = _skipped_line(report)
    if skipped:
        out.append(f"  {skipped}")
    out.append("  Every agent with a shell tool can also read the files listed under host.")
    out.append("")
    out.append("Agents")
    for name in AGENT_NAMES:
        info = report.agents.get(name)
        if info is None:
            continue
        if info.get("error"):
            state = f"error ({info['error']})"
        else:
            state = "found" if info.get("detected") else "not found"
        n = sum(1 for f in report.findings if f.agent == name and not _is_dup(f))
        paths = ", ".join(info.get("paths") or [])
        out.append(f"  {name:<12} {state:<10} {n:>3} findings  {paths}".rstrip())
    listed = [f for f in report.findings if not _is_dup(f)]
    if max_rows is not None and len(listed) > max_rows:
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        top = sorted(listed, key=lambda f: rank[f.severity])[:max_rows]
        out += ["", f"== most severe findings ({len(top)} of {len(listed)}) =="]
        for f in top:
            out.append(f"  {f.severity.value.upper()}")
            out += _finding_lines(f, home, agent=True)
        out += ["", f"Showing {len(top)} of {len(listed)}. Use --details for all rows."]
    else:
        for name in AGENT_NAMES:
            fs = [f for f in listed if f.agent == name]
            if not fs:
                continue
            out += ["", f"== {name} ({len(fs)}) =="]
            for sev in SEVERITIES:
                group = [f for f in fs if f.severity == sev]
                if not group:
                    continue
                out.append(f"  {sev.value.upper()}")
                for f in group:
                    out += _finding_lines(f, home)
    dups = [f for f in report.findings if _is_dup(f)]
    if dups:
        out += ["", f"== duplicated secrets ({len(dups)}) =="]
        shown = dups if max_rows is None else dups[:max_rows]
        for f in shown:
            out.append(f"  {f.severity.value.upper():<8} {f.title}")
            out.append(f"           {f.detail}")
        if len(shown) < len(dups):
            out.append(f"  Showing {len(shown)} of {len(dups)}. Use --details for all rows.")
    stats = meta.get("deep_stats") or []
    if stats:
        title = (
            "deep scan"
            if meta.get("deep")
            else "session logs (--deep adds transcripts and session databases)"
        )
        out += ["", f"== {title} =="]
        for st in _interesting(stats):
            counts = ", ".join(f"{k}={v}" for k, v in sorted(st.get("counts", {}).items()))
            trunc = " (stopped at time cap)" if st.get("truncated") else ""
            out.append(
                f"  {st['path']}  {st.get('bytes_scanned', 0) >> 20} MB in "
                f"{st.get('seconds', 0)}s{trunc}  {counts or 'no secrets'}"
            )
        rest = _quiet(stats)
        if rest:
            out.append(rest)
    return _guard("\n".join(out) + "\n", report)


def _interesting(stats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [s for s in stats if s.get("counts") or s.get("truncated") or s.get("skipped")]


def _quiet(stats: list[dict[str, Any]]) -> str:
    rest = [s for s in stats if s not in _interesting(stats)]
    if not rest:
        return ""
    mb = sum(s.get("bytes_scanned", 0) for s in rest) >> 20
    secs = round(sum(s.get("seconds", 0) for s in rest), 1)
    return f"  {len(rest)} other files ({mb} MB, {secs}s): no secrets"


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: ScanReport) -> str:
    meta = _meta(report)
    home = meta.get("home", "")
    summ = summarize(report)
    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(report.generated_at))
    out = [
        f"# Cutoff blast-radius report: {report.host}",
        "",
        f"Scanned `{home}` at {ts}.",
        "",
        f"**{summ['line']}**",
        "",
        *([_md(_skipped_line(report)), ""] if _skipped_line(report) else []),
        "| severity | findings |",
        "|---|---|",
    ]
    out += [f"| {k} | {v} |" for k, v in summ["severity_counts"].items()]
    out += ["", "## Agents", "", "| agent | status | findings | paths |", "|---|---|---|---|"]
    for name in AGENT_NAMES:
        info = report.agents.get(name)
        if info is None:
            continue
        state = "found" if info.get("detected") else "not found"
        n = sum(1 for f in report.findings if f.agent == name and not _is_dup(f))
        out.append(f"| {name} | {state} | {n} | {_md(', '.join(info.get('paths') or []))} |")
    for name in AGENT_NAMES:
        fs = [f for f in report.findings if f.agent == name and not _is_dup(f)]
        if not fs:
            continue
        out += [
            "",
            f"## {name}",
            "",
            "| severity | category | finding | secret | where |",
            "|---|---|---|---|---|",
        ]
        for f in fs:
            secret = ""
            if f.secret:
                secret = f"`{f.secret.preview}` `{f.secret.fingerprint}`" + (
                    " revocable" if f.revocable else ""
                )
            title = f.title + (f" ({f.detail})" if f.detail and not f.secret else "")
            out.append(
                f"| {f.severity.value} | {f.category.value} | {_md(title)} | {secret} | "
                f"`{_md(_where(f, home))}` |"
            )
    dups = [f for f in report.findings if _is_dup(f)]
    if dups:
        out += ["", "## Duplicated secrets", ""]
        out += [f"- **{f.severity.value}** {_md(f.title)}: {_md(f.detail or '')}" for f in dups]
    stats = meta.get("deep_stats") or []
    if stats:
        out += ["", "## Deep scan", "", "| file | MB | seconds | counts |", "|---|---|---|---|"]
        for st in _interesting(stats):
            counts = ", ".join(f"{k}={v}" for k, v in sorted(st.get("counts", {}).items()))
            out.append(
                f"| `{st['path']}` | {st.get('bytes_scanned', 0) >> 20} | {st.get('seconds')}"
                f"{' (cap)' if st.get('truncated') else ''} | {counts} |"
            )
        rest = _quiet(stats)
        if rest:
            out += ["", rest.strip()]
    return _guard("\n".join(out) + "\n", report)


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    d = to_dict(report)
    d["summary"] = summarize(report)
    d["meta"] = _meta(report)
    return d


def render_json(report: ScanReport) -> str:
    return _guard(json.dumps(report_to_dict(report), indent=2, default=str) + "\n", report)
