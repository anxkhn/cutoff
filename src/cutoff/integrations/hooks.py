"""`cutoff hooks`: render and install the gate hook or plugin for each agent.

Where each agent loads hooks from (verified 2026-11-28):
- OpenCode: ``~/.config/opencode/plugins/*.js`` is discovered automatically (V1 and V2).
  opencode@dev services/site/src/docs/content/plugins.mdx ("Discover") and
  services/site/src/docs/v1/content/plugins.mdx ("From local files").
- Hermes: ``hooks.pre_tool_call`` entries in ``$HERMES_HOME/config.yaml`` with ``command``,
  ``timeout`` and ``fail_closed``; first use needs consent recorded in
  ``$HERMES_HOME/shell-hooks-allowlist.json`` as ``{"approvals": [{"event", "command"}]}``.
  ~/.hermes/hermes-agent/website/docs/user-guide/features/hooks.md ("Configuration schema",
  "Consent model", "Manual allowlisting") and agent/shell_hooks.py (_parse_single_entry,
  _record_approval).
- GitHub Copilot CLI: ``*.json`` in ``~/.copilot/hooks/`` (``$COPILOT_HOME/hooks/``), format
  ``{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash", "timeoutSec"}]}}``.
  https://docs.github.com/en/copilot/reference/hooks-reference ("Hooks locations",
  "Command hooks").
- Claude Code: ``hooks.PreToolUse[{matcher, hooks: [{type: "command", command, timeout}]}]`` in
  ``~/.claude/settings.json``. https://code.claude.com/docs/en/hooks ("Hook locations",
  "Matcher patterns", "Hook handler fields").
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import pwd
import shlex
import shutil
import sys
import tempfile
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from cutoff.integrations.payloads import AGENTS, normalize_agent

GATE_CMD_MARKER = "// cutoff:gate-cmd"
HOOK_TIMEOUT_S = 15
HERMES_EVENT = "pre_tool_call"


@dataclass
class FileChange:
    path: Path
    content: str
    mode: int = 0o644
    note: str = ""
    preview: str | None = None  # what to print instead of content (merged files hold secrets)

    def shown(self) -> str:
        return self.content if self.preview is None else self.preview


class InstallError(ValueError):
    pass


def _ephemeral_roots() -> list[Path]:
    return [*_uv_cache_dirs(), Path(tempfile.gettempdir()), Path("/tmp"), Path("/var/tmp")]


def _uv_cache_dirs() -> list[Path]:
    out = [Path.home() / ".cache" / "uv", Path.home() / ".cache" / "pipx"]
    if os.environ.get("UV_CACHE_DIR"):
        out.append(Path(os.environ["UV_CACHE_DIR"]).expanduser())
    if os.environ.get("XDG_CACHE_HOME"):
        out.append(Path(os.environ["XDG_CACHE_HOME"]).expanduser() / "uv")
    return out


def is_ephemeral(path: str | Path) -> bool:
    """A path that disappears on its own: a uv/uvx or pipx cache environment, or a temp dir."""
    try:
        real = Path(path).resolve()
    except OSError:
        return True
    text = str(real)
    if any(part in text for part in ("/archive-v0/", "/builds-v0/", "/environments-v2/")):
        return True
    for root in _ephemeral_roots():
        try:
            real.relative_to(root.resolve())
            return True
        except (ValueError, OSError):
            continue
    return False


def default_gate_base() -> tuple[list[str], str | None]:
    """Command prefix the installed hooks use to run Cutoff, plus a warning when it may vanish.
    Prefers a `cutoff` executable on PATH from a stable install, recorded as an absolute path,
    then the interpreter running this command."""
    for d in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(d or ".").expanduser() / "cutoff"
        if cand.is_file() and os.access(cand, os.X_OK) and not is_ephemeral(cand):
            return [str(cand.absolute())], None
    base = [sys.executable, "-m", "cutoff.cli"]
    if is_ephemeral(sys.executable):
        return base, (
            f"{sys.executable} looks temporary (a uvx/uv cache or temp dir); the hooks stop "
            "working when it is deleted. Install Cutoff with `uv tool install` and rerun, or "
            "pass --gate-cmd."
        )
    return base, None


def gate_argv(agent: str, gate_cmd: list[str] | None = None) -> list[str]:
    """Command that runs the gate for an agent. Defaults to a stable `cutoff` on PATH, else this
    interpreter, so the hook works without `cutoff` on the agent's PATH."""
    base = gate_cmd or default_gate_base()[0]
    return [*base, "gate", "--agent", normalize_agent(agent)]


# POSIX sh run before the gate: deny on a halt file (global, the run, any ancestor) without
# starting Python, and deny a managed run (CUTOFF_RUN_ID set) when the gate cannot run at all.
_HALT_CHECK = (
    'd="${CUTOFF_HALT_DIR:-${CUTOFF_HOME:-$HOME/.cutoff}}"; '
    'for r in "" $CUTOFF_RUN_ID $(echo "$CUTOFF_RUN_ANCESTORS" | tr : " "); do '
    'if [ -e "$d/halted${r:+.d/$r}" ]; then '
    'echo "Cutoff: ${r:-global} halted" >&2; exit 2; fi; done'
)
_FAIL_CHECK = (
    "c=$?; case $c in 0|2) exit $c;; esac; "
    'case "${CUTOFF_FAIL_MODE:-auto}" in [Oo][Pp][Ee][Nn]) exit $c;; '
    'auto) [ -n "$CUTOFF_RUN_ID" ] || exit $c;; esac; '
    'echo "Cutoff: gate failed (exit $c); denying" >&2; exit 2'
)


def guarded_command(gate: str) -> str:
    """One shell command line: halt-file check, the gate, then the fail-closed check."""
    return f"{_HALT_CHECK}; {gate}; {_FAIL_CHECK}"


def asset(name: str) -> str:
    return resources.files("cutoff.integrations").joinpath("assets", name).read_text()


def render_opencode_plugin(argv: list[str] | None = None) -> str:
    src = asset("cutoff.js")
    if argv is None:
        return src
    lines = src.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.rstrip().endswith(GATE_CMD_MARKER):
            lines[i] = f"const DEFAULT_GATE_CMD = {json.dumps(argv)} {GATE_CMD_MARKER}\n"
            return "".join(lines)
    raise RuntimeError("opencode plugin template lost its gate command marker")


def render_hermes_script(argv: list[str] | None = None) -> str:
    cmd = shlex.join(argv) if argv else '"${CUTOFF_BIN:-cutoff}" gate --agent hermes'
    return (
        "#!/bin/sh\n"
        "# Cutoff gate for Hermes pre_tool_call shell hooks: reads the hook payload on stdin,\n"
        '# prints {} to allow or {"action": "block", ...} and exits 2 to block.\n'
        "# Contract: ~/.hermes/hermes-agent/agent/shell_hooks.py and\n"
        "# website/docs/user-guide/features/hooks.md (Shell Hooks).\n"
        "# Halt files are checked first, so a halted run is blocked even when Python is gone.\n"
        'd="${CUTOFF_HALT_DIR:-${CUTOFF_HOME:-$HOME/.cutoff}}"\n'
        'for r in "" $CUTOFF_RUN_ID $(echo "$CUTOFF_RUN_ANCESTORS" | tr : " "); do\n'
        '  if [ -e "$d/halted${r:+.d/$r}" ]; then\n'
        '    echo "Cutoff: ${r:-global} halted" >&2\n'
        "    exit 2\n"
        "  fi\n"
        "done\n"
        f"{cmd}\n"
        "c=$?\n"
        "case $c in 0|2) exit $c;; esac\n"
        "# The gate could not run: deny managed runs unless CUTOFF_FAIL_MODE=open.\n"
        'case "${CUTOFF_FAIL_MODE:-auto}" in\n'
        "  [Oo][Pp][Ee][Nn]) exit $c;;\n"
        '  auto) [ -n "$CUTOFF_RUN_ID" ] || exit $c;;\n'
        "esac\n"
        'echo "Cutoff: gate failed (exit $c); denying" >&2\n'
        "exit 2\n"
    )


def hermes_hook_entry(command: str) -> dict[str, Any]:
    return {"command": command, "timeout": HOOK_TIMEOUT_S, "fail_closed": True}


def render_copilot_hooks(argv: list[str] | None = None) -> str:
    cmd = guarded_command(shlex.join(argv) if argv else "cutoff gate --agent copilot")
    doc = {
        "version": 1,
        "hooks": {"preToolUse": [{"type": "command", "bash": cmd, "timeoutSec": HOOK_TIMEOUT_S}]},
    }
    return json.dumps(doc, indent=2) + "\n"


def claude_hook_group(command: str) -> dict[str, Any]:
    return {
        "matcher": "*",
        "hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT_S}],
    }


def render_claude_settings(argv: list[str] | None = None) -> str:
    cmd = guarded_command(shlex.join(argv) if argv else "cutoff gate --agent claude-code")
    return json.dumps({"hooks": {"PreToolUse": [claude_hook_group(cmd)]}}, indent=2) + "\n"


def _env_dir(var: str, default: Path, home: Path) -> Path:
    """The agent's own home variable, honored only when installing into the real home (a
    fixture home never follows the variables of the process running the install)."""
    v = os.environ.get(var)
    return Path(v).expanduser() if v and is_real_home(home) else default


def agent_paths(agent: str, home: Path) -> dict[str, Path]:
    agent = normalize_agent(agent)
    if agent == "opencode":
        cfg = _env_dir("XDG_CONFIG_HOME", home / ".config", home)
        return {"plugin": cfg / "opencode" / "plugins" / "cutoff.js"}
    if agent == "hermes":
        root = _env_dir("HERMES_HOME", home / ".hermes", home)
        return {
            "config": root / "config.yaml",
            "script": root / "agent-hooks" / "cutoff-gate.sh",
            "allowlist": root / "shell-hooks-allowlist.json",
        }
    if agent == "copilot":
        root = _env_dir("COPILOT_HOME", home / ".copilot", home)
        return {"hooks": root / "hooks" / "cutoff.json"}
    root = _env_dir("CLAUDE_CONFIG_DIR", home / ".claude", home)
    return {"settings": root / "settings.json"}


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text() or "{}")
    except ValueError as e:
        raise InstallError(f"{path} is not valid JSON ({e}); fix it and rerun") from None
    if not isinstance(data, dict):
        raise InstallError(f"{path} is not a JSON object")
    return data


def _merge_hermes_config(path: Path, command: str) -> str:
    """Add the hook entry. When the file has no ``hooks`` key the entry is appended as text, so
    comments and formatting survive; otherwise the file is rewritten (a backup is kept)."""
    text = path.read_text() if path.exists() else ""
    try:
        cfg: Any = yaml.safe_load(text) if text.strip() else {}
    except yaml.YAMLError as e:
        raise InstallError(f"{path} is not valid YAML ({e}); fix it and rerun") from None
    cfg = {} if cfg is None else cfg
    if not isinstance(cfg, dict):
        raise InstallError(f"{path} is not a YAML mapping")
    entry = hermes_hook_entry(command)
    if "hooks" not in cfg:
        block = yaml.safe_dump({"hooks": {HERMES_EVENT: [entry]}}, sort_keys=False)
        merged = text + ("" if not text or text.endswith("\n") else "\n") + block
        try:
            if yaml.safe_load(merged) == {**cfg, "hooks": {HERMES_EVENT: [entry]}}:
                return merged
        except yaml.YAMLError:
            pass
    hooks = cfg.get("hooks")
    if hooks is None:
        hooks = cfg["hooks"] = {}
    if not isinstance(hooks, dict):
        raise InstallError(f"{path}: 'hooks' is not a mapping; refusing to replace it")
    entries = hooks.get(HERMES_EVENT)
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise InstallError(f"{path}: 'hooks.{HERMES_EVENT}' is not a list; refusing to replace it")
    entries = [e for e in entries if not (isinstance(e, dict) and e.get("command") == command)]
    entries.append(entry)
    hooks[HERMES_EVENT] = entries
    return yaml.safe_dump(cfg, sort_keys=False)


def _merge_hermes_allowlist(path: Path, command: str) -> str:
    data = _read_json(path)
    approvals = [
        a
        for a in data.get("approvals", [])
        if not (
            isinstance(a, dict) and a.get("event") == HERMES_EVENT and a.get("command") == command
        )
    ]
    approvals.append(
        {
            "event": HERMES_EVENT,
            "command": command,
            "approved_at": _dt.datetime.now(_dt.UTC).isoformat().replace("+00:00", "Z"),
            "approved_by": "cutoff hooks install --trust",
        }
    )
    data["approvals"] = approvals
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _is_cutoff_hook(h: Any, command: str) -> bool:
    if not isinstance(h, dict) or not isinstance(h.get("command"), str):
        return False
    return h["command"] == command or "gate --agent claude-code" in h["command"]


def _merge_claude_settings(path: Path, command: str) -> str:
    data = _read_json(path)
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    groups = [g for g in hooks.get("PreToolUse", []) if isinstance(g, dict)]
    for g in groups:
        g["hooks"] = [h for h in g.get("hooks", []) if not _is_cutoff_hook(h, command)]
    groups = [g for g in groups if g.get("hooks")]
    groups.append(claude_hook_group(command))
    hooks["PreToolUse"] = groups
    data["hooks"] = hooks
    return json.dumps(data, indent=2) + "\n"


def plan_install(
    agent: str, home: Path, gate_cmd: list[str] | None = None, trust: bool = False
) -> list[FileChange]:
    agent = normalize_agent(agent)
    argv = gate_argv(agent, gate_cmd)
    paths = agent_paths(agent, home)
    if agent == "opencode":
        return [FileChange(paths["plugin"], render_opencode_plugin(argv), note="OpenCode plugin")]
    if agent == "hermes":
        script = paths["script"]
        command = shlex.quote(str(script))
        changes = [
            FileChange(script, render_hermes_script(argv), 0o755, "Hermes shell hook"),
            FileChange(
                paths["config"],
                _merge_hermes_config(paths["config"], command),
                0o600,
                "hooks.pre_tool_call entry merged into",
                yaml.safe_dump({"hooks": {HERMES_EVENT: [hermes_hook_entry(command)]}}),
            ),
        ]
        if trust:
            changes.append(
                FileChange(
                    paths["allowlist"],
                    _merge_hermes_allowlist(paths["allowlist"], command),
                    0o600,
                    "shell hook consent merged into",
                    json.dumps({"approvals": [{"event": HERMES_EVENT, "command": command}]}),
                )
            )
        return changes
    if agent == "copilot":
        return [FileChange(paths["hooks"], render_copilot_hooks(argv), note="preToolUse hook")]
    settings, command = paths["settings"], guarded_command(shlex.join(argv))
    snippet = {"hooks": {"PreToolUse": [claude_hook_group(command)]}}
    return [
        FileChange(
            settings,
            _merge_claude_settings(settings, command),
            note="PreToolUse hook merged into",
            preview=json.dumps(snippet, indent=2),
        )
    ]


def real_homes() -> set[Path]:
    homes = {Path.home().resolve()}
    try:
        homes.add(Path(pwd.getpwuid(os.getuid()).pw_dir).resolve())
    except KeyError:
        pass
    return homes


def is_real_home(home: Path) -> bool:
    return home.expanduser().resolve() in real_homes()


def apply(changes: list[FileChange]) -> list[Path]:
    written = []
    stamp = _dt.datetime.now(_dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    for c in changes:
        c.path.parent.mkdir(parents=True, exist_ok=True)
        mode = c.mode
        if c.path.exists():
            mode = (c.path.stat().st_mode & 0o777) | (c.mode & 0o111)
            if c.path.read_text() != c.content:
                shutil.copy2(c.path, c.path.with_name(f"{c.path.name}.bak-cutoff-{stamp}"))
        tmp = c.path.with_name(f".{c.path.name}.cutoff-tmp")
        tmp.write_text(c.content)
        tmp.chmod(mode)
        os.replace(tmp, c.path)
        written.append(c.path)
    return written


def install_notes(agent: str, trust: bool) -> list[str]:
    agent = normalize_agent(agent)
    if agent == "hermes" and not trust:
        return [
            "Hermes asks for consent the first time it sees this hook in a foreground "
            "`hermes chat`; the gateway never prompts. Approve it there, or rerun with --trust "
            "to record the approval in shell-hooks-allowlist.json."
        ]
    if agent == "opencode":
        return ["Restart OpenCode (or touch the plugin file) so it loads the plugin."]
    return []


__all__ = ["AGENTS", "FileChange", "InstallError", "apply", "gate_argv", "plan_install"]
