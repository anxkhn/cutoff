"""Subcommands: `cutoff run`, `cutoff gate`, `cutoff hooks install|print|test`."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from cutoff.integrations import client, emulate, hooks, payloads, runner
from cutoff.term import is_tty, say, seconds

MAX_STDIN = 64 << 20
KNOWN_RUN_AGENTS = ("custom", "opencode", "hermes", "copilot", "claude-code", "codex", "cursor",
                    "gemini-cli", "host")  # fmt: skip


def add_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "run",
        help="run an agent under Cutoff: register it, start it in its own process group",
        description="Register a run, start CMD in a new process group with CUTOFF_RUN_ID, "
        "CUTOFF_URL and CUTOFF_TOKEN set, forward signals, and mark the run finished on exit.",
        epilog="Exit codes: the command's own exit code; 126 when a halt blocks the start, or "
        "when Cutoff halts the run (a line on stderr gives the kill reason); 127 when the "
        "command cannot start; 1 when the run cannot be registered and CUTOFF_FAIL_MODE=closed.",
    )
    p.add_argument("--agent", default="custom", help="agent name (opencode, hermes, copilot, ...)")
    p.add_argument("--budget", type=float, default=None, metavar="USD")
    p.add_argument("--label", default="")
    p.add_argument("--parent", default=None, metavar="RUN_ID", help="default: $CUTOFF_RUN_ID")
    p.add_argument("--session-id", default=None, help="the agent's own session id, if known")
    p.add_argument("--home", type=Path, default=None, help="home to scan for credentials")
    p.add_argument("--from-scan", type=Path, default=None, help="attach credentials from scan JSON")
    p.add_argument("--no-scan", action="store_true", help="attach no credentials")
    p.add_argument("--attach-host", action="store_true", help="also attach host credentials")
    p.add_argument("cmd", nargs=argparse.REMAINDER, help="-- CMD ...")
    p.set_defaults(func=cmd_run)

    g = sub.add_parser(
        "gate",
        help="answer an agent's pre-tool-call hook (reads the native payload on stdin)",
        description="Read the agent's native hook payload on stdin, ask the control plane, and "
        "answer in the agent's native format and exit code.",
    )
    g.add_argument(
        "--agent",
        required=True,
        choices=payloads.AGENTS,
        metavar="NAME",
        help="one of: " + ", ".join(payloads.AGENTS),
    )
    g.add_argument("--run-id", default=None, help="default: $CUTOFF_RUN_ID")
    g.add_argument("--timeout", type=seconds, default=3.0, metavar="SECONDS", help="default 3")
    g.set_defaults(func=cmd_gate)

    sp = sub.add_parser(
        "spend",
        help="report model spend for the current run (budgets only move when spend is reported)",
        description="Report spend to the control plane for a run (default: $CUTOFF_RUN_ID). "
        "Exit 0 when accepted, 3 when the budget refused it or the run was killed, 1 when the "
        "control plane did not answer, 2 on usage errors.",
    )
    sp.add_argument("--usd", type=float, required=True, help="amount in US dollars")
    kind = sp.add_mutually_exclusive_group()
    kind.add_argument("--reserve", dest="kind", action="store_const", const="reserve",
                      help="set aside USD before an API call")  # fmt: skip
    kind.add_argument("--release", dest="kind", action="store_const", const="release",
                      help="return unused reserved USD")  # fmt: skip
    kind.add_argument("--commit", dest="kind", action="store_const", const="commit",
                      help="record money already spent (default)")  # fmt: skip
    sp.add_argument("--run-id", default=None, help="default: $CUTOFF_RUN_ID")
    sp.add_argument(
        "--quiet", action="store_true", help="print nothing when accepted; refusals still print"
    )
    sp.set_defaults(func=cmd_spend, kind="commit")

    h = sub.add_parser("hooks", help="install or test the gate hook for an agent")
    hs = h.add_subparsers(dest="hooks_command", metavar="<action>")
    agents = [*payloads.AGENTS, "all"]

    hi = hs.add_parser("install", help="write the hook or plugin into an agent's config")
    agent_help = f"agent to install for (repeatable): {', '.join(agents)}"
    hi.add_argument(
        "--agent", action="append", choices=agents, required=True, metavar="NAME", help=agent_help
    )
    hi.add_argument(
        "--home", type=Path, default=None, help="write under this home (default: print)"
    )
    hi.add_argument("--print", dest="print_only", action="store_true", help="print, write nothing")
    hi.add_argument("--yes", action="store_true", help="allow changes to your home directory")
    hi.add_argument("--trust", action="store_true", help="Hermes: record hook consent")
    hi.add_argument("--gate-cmd", default=None, help="command prefix for the gate, e.g. 'cutoff'")
    hi.set_defaults(func=cmd_hooks_install)

    hp = hs.add_parser("print", help="print the shipped hook files for an agent")
    hp.add_argument(
        "--agent", action="append", choices=agents, required=True, metavar="NAME", help=agent_help
    )
    hp.set_defaults(func=cmd_hooks_print)

    ht = hs.add_parser("test", help="fire a sample tool call through an installed hook")
    ht.add_argument(
        "--agent", required=True, choices=payloads.AGENTS, metavar="NAME",
        help=", ".join(payloads.AGENTS),
    )  # fmt: skip
    ht.add_argument("--home", type=Path, required=True)
    ht.add_argument("--command", dest="tool_command", default="ls -la")
    ht.add_argument("--run-id", default=None)
    ht.set_defaults(func=cmd_hooks_test)

    def hooks_help(_args: argparse.Namespace) -> int:
        h.print_help()
        return 2

    h.set_defaults(func=hooks_help)


def _expand_agents(names: list[str]) -> list[str]:
    out: list[str] = []
    for n in names:
        for a in payloads.AGENTS if n == "all" else [n]:
            if a not in out:
                out.append(a)
    return out


def _opencode_major(exe: str) -> int | None:
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.\d+", r.stdout)
    return int(m.group(1)) if m else None


def opencode_standalone(cmd: list[str]) -> list[str]:
    """OpenCode 2.x runs tools in a shared background service unless told otherwise, and that
    service's plugin has no CUTOFF_RUN_ID. Add --standalone so tools run in this run."""
    if not cmd or Path(cmd[0]).name != "opencode":
        return cmd
    if any(a in ("--standalone", "--server") or a.startswith("--server=") for a in cmd):
        return cmd
    if len(cmd) > 1 and cmd[1] != "run":
        return cmd
    if _opencode_major(cmd[0]) == 1:
        return cmd
    print("cutoff run: adding --standalone so OpenCode runs tools in this run", file=sys.stderr)
    return [*cmd[:2], "--standalone", *cmd[2:]]


def cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if args.agent not in KNOWN_RUN_AGENTS:
        print(
            f"cutoff run: warning: unknown agent {args.agent!r}; no credentials are attached "
            f"(known: {', '.join(KNOWN_RUN_AGENTS)})",
            file=sys.stderr,
        )
    if args.from_scan is not None and not args.from_scan.is_file():
        print(f"cutoff run: {args.from_scan}: no such file", file=sys.stderr)
        return 2
    if args.agent == "opencode":
        cmd = opencode_standalone(cmd)
    creds = []
    if not args.no_scan and args.agent in KNOWN_RUN_AGENTS and args.agent != "custom":
        try:
            creds = runner.collect_credentials(
                args.agent, args.home, args.from_scan, args.attach_host
            )
        except (OSError, ValueError) as e:
            print(f"cutoff run: cannot read credentials: {e}", file=sys.stderr)
            return 2
    return runner.run_command(
        cmd,
        agent=args.agent,
        label=args.label,
        parent=args.parent,
        budget=args.budget,
        credentials=creds,
        session_id=args.session_id,
    )


def _emit(reply: payloads.NativeReply) -> int:
    if reply.stdout:
        sys.stdout.write(reply.stdout + "\n")
    if reply.stderr:
        sys.stderr.write(reply.stderr + "\n")
    sys.stdout.flush()
    return reply.exit_code


def _read_stdin(limit: int = MAX_STDIN) -> str:
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit:
        while sys.stdin.buffer.read(1 << 20):
            pass
        raise payloads.PayloadError(f"hook payload is larger than {limit >> 20} MiB")
    return data.decode("utf-8", "replace")


def _deny_halted(agent: str, reason: str) -> int:
    try:
        _read_stdin()
    except Exception:
        pass
    reply = payloads.render(agent, payloads.Decision("deny", reason, "halt", "halt-file"))
    reply.stderr = f"cutoff: deny {agent}: {reason}"
    return _emit(reply)


def _gate(args: argparse.Namespace, chain: list[str]) -> int:
    managed = bool(chain)
    try:
        call = payloads.parse(args.agent, _read_stdin())
    except payloads.PayloadError as e:
        if client.fail_mode(managed) == "closed":
            decision = payloads.Decision("deny", f"unreadable hook payload ({e})", source="local")
        else:
            print(f"cutoff gate: {e}; allowing (CUTOFF_FAIL_MODE=open)", file=sys.stderr)
            decision = payloads.Decision("allow", source="local")
        return _emit(payloads.render(args.agent, decision))
    if not call.is_tool_event:
        return _emit(payloads.render(args.agent, payloads.Decision("allow", source="local"), call))
    decision = client.gate(call, run_id=args.run_id, timeout=args.timeout)
    reply = payloads.render(args.agent, decision, call)
    if not decision.allowed:
        reply.stderr = f"cutoff: {decision.decision} {call.agent}/{call.tool}: {decision.reason}"
    return _emit(reply)


def cmd_gate(args: argparse.Namespace) -> int:
    """Never crashes: halt files are checked before the payload is read, and any internal error
    denies when a halt applies, otherwise follows the fail mode. Typed at a terminal, with no
    payload piped in, it prints usage instead of waiting for input."""
    if is_tty(sys.stdin):
        say(
            "cutoff gate: pipe the agent's hook payload on stdin, or use cutoff hooks test "
            "--agent NAME --home PATH."
        )
        return 2
    chain: list[str] = []
    try:
        chain = client.run_chain(args.run_id)
        halted = client.halt_file_reason(chain)
        if halted:
            return _deny_halted(args.agent, halted)
        return _gate(args, chain)
    except Exception as e:
        detail = f"cutoff gate failed: {type(e).__name__}"
    try:
        halted = client.halt_file_reason(chain)
        if halted:
            decision = payloads.Decision("deny", halted, "halt", "halt-file")
        elif client.fail_mode(bool(chain)) == "closed":
            decision = payloads.Decision("deny", detail, source="fail-closed")
        else:
            print(f"{detail}; allowing (CUTOFF_FAIL_MODE=open)", file=sys.stderr)
            decision = payloads.Decision("allow", source="fail-open")
        reply = payloads.render(args.agent, decision)
        if not decision.allowed:
            reply.stderr = f"cutoff: {decision.decision} {args.agent}: {decision.reason}"
        return _emit(reply)
    except Exception:
        mode = os.environ.get(client.ENV_FAIL_MODE, "").strip().lower()
        managed = bool(chain or os.environ.get("CUTOFF_RUN_ID"))
        return 0 if mode == "open" or (not mode and not managed) else 2


def cmd_spend(args: argparse.Namespace) -> int:
    import math

    run_id = args.run_id or os.environ.get(client.ENV_RUN_ID)
    if not run_id:
        print("cutoff spend: no run id (pass --run-id or run under `cutoff run`)", file=sys.stderr)
        return 2
    if not math.isfinite(args.usd) or args.usd < 0:
        print("cutoff spend: --usd must be a finite, non-negative amount", file=sys.stderr)
        return 2
    answer, err = client.spend(run_id, {f"{args.kind}_usd": args.usd})
    if answer is None:
        if err.startswith("HTTP 404"):
            say(f"cutoff spend: run {run_id} was not found. List runs with cutoff runs.")
            return 2
        say(
            f"cutoff spend: {err}. Is the control plane running? Start it with cutoff serve, "
            "or set CUTOFF_URL."
        )
        return 1
    refused = bool(answer.get("killed") or answer.get("ok") is False)
    if refused or not args.quiet:
        print(json.dumps(answer))
    return 3 if refused else 0


def cmd_hooks_install(args: argparse.Namespace) -> int:
    try:
        return _hooks_install(args)
    except (OSError, ValueError) as e:
        print(f"cutoff hooks install: {e}", file=sys.stderr)
        return 2


def _hooks_install(args: argparse.Namespace) -> int:
    gate_cmd = shlex.split(args.gate_cmd) if args.gate_cmd else None
    if gate_cmd is None:
        gate_cmd, warning = hooks.default_gate_base()
        if warning:
            print(f"cutoff hooks install: warning: {warning}", file=sys.stderr)
    target = args.home.expanduser() if args.home else Path.home()
    write = args.home is not None and not args.print_only
    if write and hooks.is_real_home(target) and not args.yes:
        print(
            "cutoff hooks install: Pass --yes to write hooks under your home directory.",
            file=sys.stderr,
        )
        return 2
    for agent in _expand_agents(args.agent):
        changes = hooks.plan_install(agent, target, gate_cmd, trust=args.trust)
        if not write:
            for c in changes:
                print(f"# {agent}: {c.note} -> {c.path}")
                print(c.shown())
            continue
        for path in hooks.apply(changes):
            print(f"{agent}: wrote {path}")
        for note in hooks.install_notes(agent, args.trust):
            print(f"{agent}: {note}")
    if not write:
        print("# Nothing written. Pass --home PATH to install.", file=sys.stderr)
        return 0
    sys.stdout.flush()
    sys.stderr.write(_install_next_steps(_expand_agents(args.agent), args.home))
    return 0


def _install_next_steps(agents: list[str], home: Path) -> str:
    from cutoff.doctor import plane_status

    where = "~" if home.expanduser() == Path.home() else shlex.quote(str(home))
    lines = ["next:"]
    try:
        up = plane_status(timeout=0.5) == "up"
    except Exception:  # noqa: BLE001 - only picks which hint to show
        up = False
    if not up:
        lines.append("  cutoff serve      # the gate asks the control plane; leave it running")
    lines += [f"  cutoff hooks test --agent {a} --home {where}" for a in agents]
    lines.append("  cutoff doctor     # checks every agent's hook and the control plane")
    return "\n".join(lines) + "\n"


def cmd_hooks_print(args: argparse.Namespace) -> int:
    for agent in _expand_agents(args.agent):
        text = {
            "opencode": hooks.render_opencode_plugin,
            "hermes": hooks.render_hermes_script,
            "copilot": hooks.render_copilot_hooks,
            "claude-code": hooks.render_claude_settings,
        }[agent]()
        print(f"# {agent}")
        print(text)
    return 0


def cmd_hooks_test(args: argparse.Namespace) -> int:
    env = dict(os.environ)
    # An unreachable control plane should show up as a deny with its reason, not as allow.
    env.setdefault(client.ENV_FAIL_MODE, "closed")
    if args.run_id:
        env[client.ENV_RUN_ID] = args.run_id
    payload = payloads.sample_payload(args.agent, args.tool_command)
    try:
        verdict = emulate.invoke(args.agent, args.home.expanduser(), payload, env=env)
    except emulate.HookNotInstalled as e:
        home = args.home.expanduser()
        where = "~" if home == Path.home() else shlex.quote(str(home))
        if "node" in str(e):
            fix = (
                "hooks test loads the OpenCode plugin with Node.js, which OpenCode itself does "
                "not need. Put node on PATH, or check the hook statically with `cutoff doctor`."
            )
        else:
            fix = f"install it with: cutoff hooks install --agent {args.agent} --home {where} --yes"
            if args.agent == "hermes":
                fix += " --trust"
        print(f"cutoff hooks test: {e}. {fix}", file=sys.stderr)
        return 1
    print(json.dumps({"agent": args.agent, "decision": verdict.decision, "reason": verdict.reason}))
    if is_tty(sys.stderr):
        name = HOOK_NAMES.get(args.agent, args.agent)
        word = "allowed" if verdict.decision == "allow" else f"answered {verdict.decision} to"
        why = f" Reason: {verdict.reason}" if verdict.decision != "allow" and verdict.reason else ""
        say(f"{name} hook {word} the sample tool call.{why}")
    return 0 if verdict.decision == "allow" else 3


HOOK_NAMES = {
    "opencode": "OpenCode",
    "hermes": "Hermes",
    "copilot": "Copilot",
    "claude-code": "Claude Code",
}
