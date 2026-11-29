"""Parse each agent's native pre-tool-call hook payload and answer in its native format.

Contracts, verified against source and docs on 2026-11-28:

OpenCode (plugin, in-process JavaScript; see ``assets/cutoff.js``). The plugin forwards
``{"tool", "sessionID", "callID", "agent"?, "args"}`` to ``cutoff gate --agent opencode`` and
throws when the gate exits 2, which rejects that tool call.
  V2: ``ctx.tool.hook("execute.before", cb)``, event ``{tool, sessionID, agent, messageID, id,
  input}``; a thrown error becomes ``Tool.Error`` for that call only. Source: opencode@dev
  packages/plugin/src/promise/tool.ts (ToolHooks), packages/plugin/src/promise/adapter.ts
  (adaptToolHook, toolError), services/site/src/docs/content/build/plugins/migrate-v1.mdx.
  V1: ``"tool.execute.before"(input {tool, sessionID, callID}, output {args})``, throw to block.
  Source: services/site/src/docs/v1/content/plugins.mdx (".env protection"),
  @opencode-ai/plugin 1.18.34 dist/index.d.ts ``Hooks``.

Hermes Agent (shell hook, ``hooks.pre_tool_call`` in config.yaml). Stdin:
``{"hook_event_name": "pre_tool_call", "tool_name", "tool_input", "session_id", "cwd",
"profile", "extra": {...}}``. Block with stdout ``{"action": "block", "message": ...}`` or exit 2;
escalate to the human approval gate with ``{"action": "approve", "message", "rule_key"}``;
``{}`` is a no-op. Source: ~/.hermes/hermes-agent/agent/shell_hooks.py (_payload_fields,
_evaluate_result, _parse_pre_tool_call) and website/docs/user-guide/features/hooks.md
("JSON wire protocol", "Exit code 2 = block", "Fail-open vs fail-closed").

GitHub Copilot CLI (command hook, ``preToolUse``). camelCase stdin: ``{"sessionId",
"timestamp", "cwd", "toolName", "toolArgs"}`` (toolArgs may be a JSON string); PascalCase
``PreToolUse`` stdin: ``{"hook_event_name", "session_id", "cwd", "tool_name", "tool_input"}``.
Stdout ``{"permissionDecision": "allow"|"deny"|"ask", "permissionDecisionReason"}``; empty
output keeps default behavior; a non-zero exit denies. Source:
https://docs.github.com/en/copilot/reference/hooks-reference ("preToolUse / PreToolUse",
"preToolUse decision control").

Claude Code (command hook, ``PreToolUse``). Stdin: ``{"session_id", "transcript_path", "cwd",
"permission_mode", "hook_event_name": "PreToolUse", "tool_name", "tool_input",
"tool_use_id"}``. Stdout ``{"hookSpecificOutput": {"hookEventName": "PreToolUse",
"permissionDecision": "deny"|"ask", "permissionDecisionReason"}}``; exit 2 also blocks.
``"allow"`` would skip the user's permission prompt, so an allowed call prints nothing.
Source: https://code.claude.com/docs/en/hooks ("PreToolUse input", "PreToolUse decision
control", "Exit code output").
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

AGENTS = ("opencode", "hermes", "copilot", "claude-code")
ALIASES = {
    "claude": "claude-code",
    "claude_code": "claude-code",
    "copilot-cli": "copilot",
    "github-copilot": "copilot",
    "hermes-agent": "hermes",
}

BLOCK_EXIT = 2
MAX_DEPTH = 64
TOO_DEEP = "<cutoff: nested too deep>"
ENV_HERMES_ASK = "CUTOFF_HERMES_ASK"


class PayloadError(ValueError):
    pass


@dataclass
class GateCall:
    agent: str
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    session_id: str | None = None
    call_id: str | None = None
    cwd: str | None = None
    event: str | None = None
    is_tool_event: bool = True

    def body(self, run_id: str | None) -> dict[str, Any]:
        out: dict[str, Any] = {"agent": self.agent, "tool": self.tool, "args": self.args}
        if run_id:
            out["run_id"] = run_id
        if self.session_id:
            out["session_id"] = self.session_id
        return out


@dataclass
class Decision:
    decision: str  # allow | deny | ask
    reason: str = ""
    rule: str | None = None
    source: str = "server"  # server | halt-file | fail-open | fail-closed | local

    @property
    def allowed(self) -> bool:
        return self.decision == "allow"


@dataclass
class NativeReply:
    stdout: str
    exit_code: int
    stderr: str = ""


def normalize_agent(name: str) -> str:
    n = name.strip().lower()
    n = ALIASES.get(n, n)
    if n not in AGENTS:
        raise PayloadError(f"unknown agent {name!r}; expected one of {', '.join(AGENTS)}")
    return n


def _as_args(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {"raw": value}
    if isinstance(value, dict):
        return value
    return {"value": value}


def _bound(value: Any, depth: int = 0) -> Any:
    """Replace containers nested deeper than MAX_DEPTH, so later encoding never recurses far."""
    if isinstance(value, dict):
        if depth >= MAX_DEPTH:
            return TOO_DEEP
        return {str(k): _bound(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        if depth >= MAX_DEPTH:
            return TOO_DEEP
        return [_bound(v, depth + 1) for v in value]
    return value


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def parse(agent: str, raw: str | bytes) -> GateCall:
    agent = normalize_agent(agent)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    try:
        data = json.loads(raw or "")
    except ValueError as e:
        raise PayloadError(f"{agent} hook payload is not JSON") from e
    except (RecursionError, MemoryError) as e:
        raise PayloadError(f"{agent} hook payload is nested too deep or too large") from e
    if not isinstance(data, dict):
        raise PayloadError(f"{agent} hook payload is not a JSON object")
    try:
        call = _PARSERS[agent](data)
    except (RecursionError, MemoryError) as e:
        raise PayloadError(f"{agent} tool arguments are nested too deep or too large") from e
    call.args = _bound(call.args)
    return call


def _parse_opencode(d: dict[str, Any]) -> GateCall:
    tool = _str(d.get("tool"))
    if not tool:
        raise PayloadError("opencode payload has no 'tool'")
    args = d.get("args") if "args" in d else d.get("input")
    return GateCall(
        agent="opencode",
        tool=tool,
        args=_as_args(args),
        session_id=_str(d.get("sessionID")),
        call_id=_str(d.get("callID")) or _str(d.get("id")),
        event="tool.execute.before",
    )


def _parse_hermes(d: dict[str, Any]) -> GateCall:
    event = _str(d.get("hook_event_name")) or "pre_tool_call"
    tool = _str(d.get("tool_name"))
    extra = d.get("extra") if isinstance(d.get("extra"), dict) else {}
    return GateCall(
        agent="hermes",
        tool=tool or "",
        args=_as_args(d.get("tool_input")),
        session_id=_str(d.get("session_id")),
        call_id=_str(extra.get("tool_call_id")),
        cwd=_str(d.get("cwd")),
        event=event,
        is_tool_event=event == "pre_tool_call" and bool(tool),
    )


def _parse_copilot(d: dict[str, Any]) -> GateCall:
    if "toolName" in d or "toolArgs" in d:
        tool, args = _str(d.get("toolName")), d.get("toolArgs")
        session, event = _str(d.get("sessionId")), "preToolUse"
    else:
        tool, args = _str(d.get("tool_name")), d.get("tool_input")
        session = _str(d.get("session_id"))
        event = _str(d.get("hook_event_name")) or "PreToolUse"
    return GateCall(
        agent="copilot",
        tool=tool or "",
        args=_as_args(args),
        session_id=session,
        cwd=_str(d.get("cwd")),
        event=event,
        is_tool_event=bool(tool) and event in ("preToolUse", "PreToolUse"),
    )


def _parse_claude_code(d: dict[str, Any]) -> GateCall:
    event = _str(d.get("hook_event_name")) or "PreToolUse"
    tool = _str(d.get("tool_name"))
    return GateCall(
        agent="claude-code",
        tool=tool or "",
        args=_as_args(d.get("tool_input")),
        session_id=_str(d.get("session_id")),
        call_id=_str(d.get("tool_use_id")),
        cwd=_str(d.get("cwd")),
        event=event,
        is_tool_event=event == "PreToolUse" and bool(tool),
    )


_PARSERS = {
    "opencode": _parse_opencode,
    "hermes": _parse_hermes,
    "copilot": _parse_copilot,
    "claude-code": _parse_claude_code,
}


def _message(decision: Decision) -> str:
    if decision.allowed:
        return f"Cutoff: {decision.reason}" if decision.reason else ""
    reason = decision.reason or ("denied" if decision.decision == "deny" else "needs approval")
    rule = f" [rule: {decision.rule}]" if decision.rule else ""
    return f"Cutoff: {reason}{rule}"


def render(agent: str, decision: Decision, call: GateCall | None = None) -> NativeReply:
    return _RENDERERS[normalize_agent(agent)](decision, call)


def _render_opencode(decision: Decision, call: GateCall | None) -> NativeReply:
    # OpenCode has no "ask" outcome for a plugin hook, so ask blocks.
    body = {"decision": decision.decision, "reason": _message(decision), "rule": decision.rule}
    code = 0 if decision.allowed else BLOCK_EXIT
    return NativeReply(json.dumps(body), code)


def hermes_auto_approves() -> bool:
    """True when Hermes would approve an "approve" directive by itself: --yolo
    (HERMES_YOLO_MODE) or ``approvals.mode: off`` in $HERMES_HOME/config.yaml. A gateway /yolo
    session and unattended turns are invisible from the hook."""
    if os.environ.get("HERMES_YOLO_MODE", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
    try:
        import yaml

        with open(os.path.join(home, "config.yaml")) as fh:
            cfg = yaml.safe_load(fh.read(1 << 20)) or {}
    except FileNotFoundError:
        cfg = {}
    except Exception:
        return True
    approvals = cfg.get("approvals") if isinstance(cfg, dict) else None
    mode = approvals.get("mode", "manual") if isinstance(approvals, dict) else "manual"
    return mode is False or str(mode).strip().lower() in ("off", "allow", "approve", "yes")


def _render_hermes(decision: Decision, call: GateCall | None) -> NativeReply:
    # Hermes approves an "approve" escalation by itself under approvals.mode off, --yolo, gateway
    # /yolo and unattended turns (tools/approval.py, _run_approval_gate), so "ask" blocks unless
    # CUTOFF_HERMES_ASK=approve says a human reviews every escalation, and even then it blocks
    # when the hook can see that Hermes would auto-approve.
    if decision.allowed:
        return NativeReply("{}", 0)
    escalate = (
        decision.decision == "ask"
        and os.environ.get(ENV_HERMES_ASK, "").strip().lower() == "approve"
        and not hermes_auto_approves()
    )
    if decision.decision == "ask" and escalate:
        body: dict[str, Any] = {"action": "approve", "message": _message(decision)}
        if decision.rule:
            body["rule_key"] = f"cutoff:{decision.rule}"
        return NativeReply(json.dumps(body), 0)
    return NativeReply(json.dumps({"action": "block", "message": _message(decision)}), BLOCK_EXIT)


def _render_copilot(decision: Decision, call: GateCall | None) -> NativeReply:
    if decision.allowed:
        return NativeReply("{}", 0)
    body: dict[str, Any] = {
        "permissionDecision": decision.decision,
        "permissionDecisionReason": _message(decision),
    }
    if call is not None and call.event == "PreToolUse":
        body["hookSpecificOutput"] = {"hookEventName": "PreToolUse", **body}
    return NativeReply(json.dumps(body), 0)


def _render_claude_code(decision: Decision, call: GateCall | None) -> NativeReply:
    if decision.allowed:
        return NativeReply("", 0)
    body = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.decision,
            "permissionDecisionReason": _message(decision),
        }
    }
    return NativeReply(json.dumps(body), 0)


_RENDERERS = {
    "opencode": _render_opencode,
    "hermes": _render_hermes,
    "copilot": _render_copilot,
    "claude-code": _render_claude_code,
}


def sample_payload(
    agent: str, command: str = "ls -la", session_id: str = "ses_cutoff_demo"
) -> dict[str, Any]:
    """A native payload for one shell tool call, shaped exactly like the agent sends it."""
    agent = normalize_agent(agent)
    if agent == "opencode":
        return {
            "tool": "bash",
            "sessionID": session_id,
            "callID": "call_demo",
            "args": {"command": command, "description": "demo"},
        }
    if agent == "hermes":
        return {
            "hook_event_name": "pre_tool_call",
            "tool_name": "terminal",
            "tool_input": {"command": command},
            "session_id": session_id,
            "cwd": "/tmp",
            "profile": "default",
            "extra": {"task_id": "", "tool_call_id": "call_demo", "kanban_task_id": ""},
        }
    if agent == "copilot":
        return {
            "sessionId": session_id,
            "timestamp": 1764288000000,
            "cwd": "/tmp",
            "toolName": "bash",
            "toolArgs": json.dumps({"command": command, "description": "demo"}),
        }
    return {
        "session_id": session_id,
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": "/tmp",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "demo"},
        "tool_use_id": "toolu_demo",
    }
