"""Run an installed hook the way its agent would, and read the answer with the agent's rules.

Used by `cutoff hooks test`, the e2e fleet test and the demo. It follows the contracts cited in
``payloads.py`` and ``hooks.py``; it does not check Hermes consent or Copilot folder trust.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from cutoff.integrations.hooks import agent_paths
from cutoff.integrations.payloads import normalize_agent


@dataclass
class HostVerdict:
    decision: str  # allow | deny | ask
    reason: str = ""
    exit_code: int | None = None
    hooks_run: int = 0

    @property
    def blocked(self) -> bool:
        return self.decision != "allow"


class HookNotInstalled(RuntimeError):
    pass


def _run(argv: list[str], payload: dict[str, Any], env: dict[str, str] | None, timeout: float):
    return subprocess.run(
        argv,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        start_new_session=True,
    )


def _json_obj(text: str) -> dict[str, Any] | None:
    try:
        data = json.loads(text.strip())
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def invoke(
    agent: str,
    home: Path,
    payload: dict[str, Any],
    env: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> HostVerdict:
    agent = normalize_agent(agent)
    fn = {
        "opencode": _opencode,
        "hermes": _hermes,
        "copilot": _copilot,
        "claude-code": _claude_code,
    }[agent]
    return fn(home, payload, env if env is not None else dict(os.environ), timeout)


def _hermes(home: Path, payload: dict[str, Any], env: dict[str, str], timeout: float):
    cfg_path = agent_paths("hermes", home)["config"]
    cfg = yaml.safe_load(cfg_path.read_text()) if cfg_path.exists() else {}
    entries = ((cfg or {}).get("hooks") or {}).get("pre_tool_call") or []
    verdict = HostVerdict("allow")
    for e in entries:
        if not isinstance(e, dict) or not e.get("command"):
            continue
        matcher = e.get("matcher")
        if matcher and not re.fullmatch(matcher, payload.get("tool_name") or ""):
            continue
        verdict.hooks_run += 1
        fail_closed = bool(e.get("fail_closed", e.get("failClosed", False)))
        argv = shlex.split(os.path.expanduser(e["command"]))
        try:
            r = _run(argv, payload, env, min(float(e.get("timeout", 60)), timeout))
        except subprocess.TimeoutExpired:
            if fail_closed:
                return HostVerdict("deny", "failed closed: timeout", None, verdict.hooks_run)
            continue
        except OSError as exc:
            if fail_closed:
                return HostVerdict("deny", f"failed closed: {exc}", None, verdict.hooks_run)
            continue
        data = _json_obj(r.stdout)
        verb = (data or {}).get("action") or (data or {}).get("decision")
        if r.returncode == 2 or verb == "block":
            msg = (data or {}).get("message") or (data or {}).get("reason") or r.stderr[:400]
            return HostVerdict(
                "deny", msg or "Blocked by shell hook.", r.returncode, verdict.hooks_run
            )
        if (data or {}).get("action") == "approve":
            verdict = HostVerdict("ask", data.get("message", ""), r.returncode, verdict.hooks_run)
            continue
        if fail_closed and r.returncode != 0 and data is None:
            return HostVerdict("deny", "failed closed", r.returncode, verdict.hooks_run)
        if fail_closed and r.stdout.strip() and data is None:
            return HostVerdict("deny", "failed closed: bad stdout", r.returncode, verdict.hooks_run)
        verdict.exit_code = r.returncode
    if verdict.hooks_run == 0:
        raise HookNotInstalled(f"no pre_tool_call hooks in {cfg_path}")
    return verdict


def _copilot_stdout(text: str) -> dict[str, Any] | None:
    keep = []
    for line in text.splitlines():
        obj = _json_obj(line) if line.strip().startswith("{") else None
        if obj is not None and obj.get("type") == "progress":
            continue
        keep.append(line)
    return _json_obj("\n".join(keep)) if "".join(keep).strip() else None


def _copilot(home: Path, payload: dict[str, Any], env: dict[str, str], timeout: float):
    hook_dir = agent_paths("copilot", home)["hooks"].parent
    entries = []
    for f in sorted(hook_dir.glob("*.json")) if hook_dir.is_dir() else []:
        doc = json.loads(f.read_text())
        entries += (doc.get("hooks") or {}).get("preToolUse") or []
    tool = payload.get("toolName") or payload.get("tool_name") or ""
    verdict = HostVerdict("allow")
    for e in entries:
        if e.get("type", "command") != "command":
            continue
        if e.get("matcher") and not re.fullmatch(e["matcher"], tool):
            continue
        if e.get("exec"):
            argv = [e["exec"], *e.get("args", [])]
        else:
            argv = ["bash", "-c", e.get("bash") or e.get("command") or ""]
        verdict.hooks_run += 1
        limit = float(e.get("timeoutSec", e.get("timeout", 30)))
        try:
            r = _run(argv, payload, env, min(limit, timeout))
        except subprocess.TimeoutExpired:
            continue
        if r.returncode != 0:
            return HostVerdict("deny", r.stderr.strip()[:400], r.returncode, verdict.hooks_run)
        data = _copilot_stdout(r.stdout) or {}
        decision = data.get("permissionDecision")
        if decision in ("deny", "ask"):
            reason = data.get("permissionDecisionReason", "")
            if decision == "deny":
                return HostVerdict("deny", reason, r.returncode, verdict.hooks_run)
            verdict = HostVerdict("ask", reason, r.returncode, verdict.hooks_run)
    if verdict.hooks_run == 0:
        raise HookNotInstalled(f"no preToolUse hooks in {hook_dir}")
    return verdict


def _claude_matches(matcher: str | None, tool: str) -> bool:
    if not matcher or matcher == "*":
        return True
    if re.fullmatch(r"[A-Za-z0-9_\- ,|]+", matcher):
        return tool in {t.strip() for t in re.split(r"[|,]", matcher)}
    return re.search(matcher, tool) is not None


def _claude_code(home: Path, payload: dict[str, Any], env: dict[str, str], timeout: float):
    path = agent_paths("claude-code", home)["settings"]
    data = json.loads(path.read_text()) if path.exists() else {}
    groups = (data.get("hooks") or {}).get("PreToolUse") or []
    tool = payload.get("tool_name") or ""
    found = []
    for g in groups:
        if _claude_matches(g.get("matcher"), tool):
            found += [h for h in g.get("hooks", []) if h.get("type") == "command"]
    rank = {"allow": 0, "ask": 1, "deny": 2}
    verdict = HostVerdict("allow", hooks_run=len(found))
    for h in found:
        argv = [h["command"], *h["args"]] if "args" in h else ["sh", "-c", h["command"]]
        try:
            r = _run(argv, payload, env, min(float(h.get("timeout", 600)), timeout))
        except subprocess.TimeoutExpired:
            continue
        if r.returncode == 2:
            return HostVerdict("deny", r.stderr.strip()[:400], 2, len(found))
        out = (_json_obj(r.stdout) or {}).get("hookSpecificOutput") or {}
        decision = out.get("permissionDecision")
        if decision in rank and rank[decision] > rank[verdict.decision]:
            verdict = HostVerdict(
                decision, out.get("permissionDecisionReason", ""), r.returncode, len(found)
            )
    if not found:
        raise HookNotInstalled(f"no PreToolUse command hooks in {path}")
    return verdict


_OPENCODE_HARNESS = r"""
import { pathToFileURL } from "node:url"
const [plugin, mode, raw] = process.argv.slice(1)
const payload = JSON.parse(raw)
const mod = await import(pathToFileURL(plugin).href)
const def = mod.default
try {
  if (mode === "v2") {
    let hook
    const tool = { hook: async (name, cb) => { if (name === "execute.before") hook = cb } }
    await def.setup({ tool })
    const event = { tool: payload.tool, sessionID: payload.sessionID, agent: "build",
      messageID: "msg_demo", id: payload.callID, codemode: false, input: payload.args }
    await hook(event)
  } else {
    const hooks = await def.server({})
    await hooks["tool.execute.before"](
      { tool: payload.tool, sessionID: payload.sessionID, callID: payload.callID },
      { args: payload.args })
  }
  console.log(JSON.stringify({ decision: "allow" }))
} catch (e) {
  console.log(JSON.stringify({ decision: "deny", reason: String(e && e.message || e) }))
}
"""


def node_binary() -> str | None:
    return shutil.which("node")


def _opencode(
    home: Path, payload: dict[str, Any], env: dict[str, str], timeout: float, mode: str = "v2"
):
    plugin = agent_paths("opencode", home)["plugin"]
    if not plugin.exists():
        raise HookNotInstalled(f"no plugin at {plugin}")
    node = node_binary()
    if not node:
        raise HookNotInstalled("node is required to load the OpenCode plugin")
    r = subprocess.run(
        [
            node,
            "--input-type=module",
            "-e",
            _OPENCODE_HARNESS,
            str(plugin),
            mode,
            json.dumps(payload),
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    data = _json_obj(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
    if r.returncode != 0 or data is None:
        return HostVerdict(
            "deny", f"plugin failed to load: {r.stderr.strip()[:300]}", r.returncode, 1
        )
    return HostVerdict(data["decision"], data.get("reason", ""), r.returncode, 1)


def invoke_opencode(
    home: Path, payload: dict[str, Any], mode: str, env: dict[str, str] | None = None
) -> HostVerdict:
    return _opencode(home, payload, env if env is not None else dict(os.environ), 30.0, mode)
