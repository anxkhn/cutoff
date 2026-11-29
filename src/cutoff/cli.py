"""`cutoff` command line. Each feature area contributes its own subcommands through an
``add_parser(subparsers)`` function in its module; this file only wires them together."""

from __future__ import annotations

import argparse
import importlib
import os
import sys

from cutoff import __version__

# module path -> provides add_parser(subparsers)
COMMAND_MODULES = [
    "cutoff.scan.cli",  # scan
    "cutoff.providers.cli",  # probe, revoke
    "cutoff.control.cli",  # serve, status, kill, drill, evidence
    "cutoff.integrations.cli",  # run, gate, hooks
    "cutoff.doctor",  # doctor
]

GROUPS = [
    ("inspect", ["scan", "doctor", "status", "runs", "evidence"]),
    ("respond", ["probe", "revoke", "kill", "drill", "resume"]),
    ("run agents", ["serve", "run", "hooks", "gate", "spend"]),
]

EPILOG = """\
start here:
  cutoff scan                  List what the agents on this machine can reach. Read only.
  cutoff serve                 Run the control plane. Leave it running in its own terminal.
  cutoff hooks install --agent opencode --home ~ --yes
                               Gate every tool call (also: hermes, copilot, claude-code, all).
  cutoff doctor                Check the install, control plane, hooks and halt state.
  cutoff drill                 Rehearse a halt with temporary processes.

exit codes (every command):
  0    Success.
  1    A check failed: the evidence ledger does not verify, a revocation failed, doctor
       found a problem, the hook under test is not installed, or a provider (`probe --live`)
       or the control plane (`spend`) did not answer.
  2    Usage error, or the command could not run: unknown run, cancelled, server error, or
       no answer after a kill, drill or resume was sent (its outcome is unknown).
  3    It ran, but something is still open: a credential not confirmed closed, needing
       manual steps or left out of the approved plan, a failed halt, a probe that could not
       tell whether a key works, a gate denial (`hooks test`) or a refused spend.
  130  Interrupted (Ctrl-C).
  141  Output closed early (for example piped into head).
  `cutoff run` exits with the agent's own code, 126 when a halt blocks the start or Cutoff
    halts the run while it is running, and 127 when the command cannot start.

`cutoff <command> --help` shows each command's flags and any extra exit codes.
"""

SHORT_USAGE = """\
Usage: cutoff <command> [options]
Start with cutoff scan. Check setup with cutoff doctor. See cutoff --help for all commands.
"""


def _commands_text(sub: argparse._SubParsersAction) -> str:
    helps = {a.dest: a.help or "" for a in sub._choices_actions}
    width = max(len(n) for n in helps) + 2
    lines: list[str] = []
    listed: set[str] = set()
    for title, names in GROUPS:
        names = [n for n in names if n in helps]
        if not names:
            continue
        lines += ["", f"{title}:"]
        for n in names:
            text = helps[n]
            lines.append(f"  {n:<{width}}{text[:1].upper()}{text[1:]}")
            listed.add(n)
    rest = [n for n in helps if n not in listed]
    if rest:
        lines += ["", "other:"] + [f"  {n:<{width}}{helps[n]}" for n in rest]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    from cutoff.term import HelpFormatter, all_parsers

    parser = argparse.ArgumentParser(
        prog="cutoff",
        usage="cutoff [-h] [--version] <command> [options]",
        description="Map what your agents can reach, stop them, revoke their credentials "
        "at the source, and check that each one is closed.",
        epilog=EPILOG,
        formatter_class=HelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"cutoff {__version__}")
    sub = parser.add_subparsers(
        dest="command", metavar="<command>", help=argparse.SUPPRESS, prog="cutoff"
    )
    for mod in COMMAND_MODULES:
        try:
            m = importlib.import_module(mod)
        except ModuleNotFoundError as e:
            if e.name and e.name.startswith("cutoff"):
                continue
            raise
        m.add_parser(sub)
    parser.description = f"{parser.description}\n{_commands_text(sub)}"
    for p in all_parsers(parser):
        p.formatter_class = HelpFormatter
    return parser


def _close_stdout() -> None:
    """After a broken pipe: point stdout at /dev/null so the interpreter's final flush cannot
    print another error."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def main(argv: list[str] | None = None) -> int:
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
    except KeyboardInterrupt:
        print("\ncutoff: interrupted", file=sys.stderr)
        return 130
    if not getattr(args, "func", None):
        sys.stderr.write(SHORT_USAGE)
        return 2
    try:
        code = int(args.func(args) or 0)
    except KeyboardInterrupt:
        print(f"\ncutoff {args.command}: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        _close_stdout()
        return 141
    try:
        sys.stdout.flush()
    except BrokenPipeError:
        _close_stdout()
        return code if args.command == "run" else 141
    return code


if __name__ == "__main__":
    sys.exit(main())
