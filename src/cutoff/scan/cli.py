from __future__ import annotations

import argparse
import os
import shlex
import sys
from pathlib import Path

from cutoff.scan import AGENT_NAMES, ScanLimits
from cutoff.term import SAMPLE_ROWS, count, emit, megabytes, sample, seconds, seconds_or_zero


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "scan",
        help="map what the agents on this machine can reach (never prints raw secrets)",
        description="Inventory credentials, auto-approve settings, MCP servers, hooks and "
        "transcript leaks for every agent setup under a home directory.",
    )
    p.add_argument("--home", help="home directory to scan (default: your home)")
    p.add_argument(
        "--agent",
        action="extend",
        nargs="+",
        choices=AGENT_NAMES,
        metavar="NAME",
        help=f"limit to these agents: {', '.join(AGENT_NAMES)}",
    )
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="JSON output")
    fmt.add_argument("--markdown", action="store_true", help="Markdown output")
    p.add_argument(
        "--deep", action="store_true", help="also stream transcripts and session databases"
    )
    p.add_argument(
        "--deep-timeout",
        type=seconds,
        default=90.0,
        metavar="SECONDS",
        help="time cap for --deep across all files (default 90)",
    )
    p.add_argument(
        "--project",
        action="append",
        default=[],
        metavar="PATH",
        help="also scan project-level agent config in PATH (repeatable)",
    )
    p.add_argument(
        "--max-files",
        type=count,
        default=ScanLimits.max_files,
        metavar="N",
        help=f"files read per session/log directory, newest first (default {ScanLimits.max_files})",
    )
    p.add_argument(
        "--max-config-mb",
        type=megabytes,
        default=ScanLimits.max_config_bytes / 2**20,
        metavar="MB",
        help="larger config files are only scanned for known token formats (default 5)",
    )
    p.add_argument(
        "--always-timeout",
        type=seconds_or_zero,
        default=ScanLimits.always_seconds,
        metavar="SECONDS",
        help="time budget for session logs read without --deep; 0 skips them (default "
        f"{ScanLimits.always_seconds:g})",
    )
    p.add_argument("--out", metavar="FILE", help="write the report to FILE (mode 0600)")
    p.add_argument("--details", action="store_true", help="show every finding in full")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from cutoff.scan import scan
    from cutoff.scan.report import render_json, render_markdown, render_text

    if args.home and not Path(args.home).expanduser().is_dir():
        print(f"cutoff scan: {args.home} is not a directory", file=sys.stderr)
        return 2
    if args.deep:
        print(f"cutoff scan: deep scan, up to {args.deep_timeout:g}s ...", file=sys.stderr)
    limits = ScanLimits(
        max_files=args.max_files,
        max_config_bytes=int(args.max_config_mb * 2**20),
        always_seconds=args.always_timeout,
    )
    report = scan(
        home=args.home,
        agents=args.agent,
        deep=args.deep,
        projects=args.project,
        deep_timeout=args.deep_timeout,
        limits=limits,
    )
    to_terminal = not (args.json or args.markdown or args.out)
    if args.json:
        text = render_json(report)
    elif args.markdown:
        text = render_markdown(report)
    else:
        rows = sum(1 for f in report.findings if not (f.locator or "").startswith("fingerprint:"))
        short = to_terminal and sample(sys.stdout, rows, args.details)
        text = render_text(report, max_rows=SAMPLE_ROWS if short else None)
    if to_terminal:
        emit(text.splitlines(), details=args.details)
    elif args.out:
        out = Path(args.out).expanduser()
        try:
            _write_private(out, text)
        except OSError as e:
            print(f"cutoff scan: cannot write {out}: {e.strerror or e}", file=sys.stderr)
            return 2
        print(f"cutoff scan: wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if not args.json:
        sys.stdout.flush()
        emit(next_steps(report, args.home).splitlines(), details=True, stream=sys.stderr)
    return 0


def next_steps(report, home_arg: str | None) -> str:
    """What to run after a scan, on stderr so the report itself stays clean."""
    from cutoff.integrations.payloads import AGENTS as HOOK_AGENTS
    from cutoff.scan.report import summarize

    summ = summarize(report)
    detected = summ["agents"]
    home = f" --home {shlex.quote(home_arg)}" if home_arg else ""
    lines = ["", f"summary: {summ['line']}"]
    if not detected:
        where = home_arg or "~"
        lines += [
            f"No agent config found under {where}. If your agents keep it elsewhere, scan that "
            "home with --home, add a repo with --project PATH, or set HERMES_HOME, "
            "COPILOT_HOME or XDG_CONFIG_HOME.",
        ]
        return "\n".join(lines) + "\n"
    holders = [a for a in detected if any(f.agent == a and f.secret for f in report.credentials())]
    hook_home = shlex.quote(home_arg) if home_arg else "~"
    steps: list[tuple[str, str]] = []
    if holders:
        steps.append((f"cutoff revoke --agent {holders[0]}{home}", "dry run: the revocation plan"))
    steps.append(("cutoff serve", "control plane; leave it running"))
    hookable = [a for a in detected if a in HOOK_AGENTS]
    if hookable:
        steps.append((f"cutoff hooks install --agent {hookable[0]} --home {hook_home} --yes", ""))
    steps.append(("cutoff doctor", "check the setup"))
    lines.append("next:")
    for cmd, why in steps:
        lines.append(f"  {cmd:<38} # {why}" if why else f"  {cmd}")
    return "\n".join(lines) + "\n"


def _write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` with mode 0600, also when the file already exists."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fd, 0o600)
        fh.write(text)
