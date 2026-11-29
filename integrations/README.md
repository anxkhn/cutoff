# Cutoff agent integrations

Each file here calls `cutoff gate --agent NAME` before every tool call. The gate asks the
control plane whether the call may run and answers in the agent's own hook format.

Halt files come first. The plugin (in JavaScript) and the hook commands (in `sh`) check
`$CUTOFF_HALT_DIR/halted` and `$CUTOFF_HALT_DIR/halted.d/<run>` for the run and each ancestor
before they start Python, so a halted run stays blocked even when the gate's interpreter is
gone. `CUTOFF_HALT_DIR` defaults to `$CUTOFF_HOME`, then `~/.cutoff`.

When the control plane cannot answer (down, timed out, an HTTP error, a malformed answer, or a
server that fails the identity check), the gate follows `CUTOFF_FAIL_MODE`. Unset, it is
`closed` for runs started with `cutoff run` (`CUTOFF_RUN_ID` set) and `open`, with a warning on
stderr, for sessions Cutoff did not start. The hook commands also deny a managed run when the
gate cannot start at all. The gate sends its token only to a server that proves it knows that
token (`GET /healthz?nonce=...`).

Install into a home with `cutoff hooks install --agent NAME --home PATH`. Without `--home` it
prints what it would write. Writing into your real home also needs `--yes`, and then the
install follows `XDG_CONFIG_HOME`, `HERMES_HOME`, `COPILOT_HOME` and `CLAUDE_CONFIG_DIR`. The
installed copies call a `cutoff` executable found on `PATH`, recorded as an absolute path, or
else the Python that ran the install. If that path is in a uv/uvx/pipx cache or a temp dir,
`hooks install` warns: those disappear (`uv cache clean`), and the hooks with them. Install
Cutoff with `uv tool install` or pass `--gate-cmd`. The copies in this directory call `cutoff`
from `PATH` (the Hermes script honors `$CUTOFF_BIN`).

Agents started with `cutoff run` get a per-run token in `CUTOFF_TOKEN`, never the admin token,
and no `CUTOFF_HOME`. A run token can gate its own run and runs under it, report spend, read
its run, register child runs and finish child runs whose processes have exited. Resume, kill
and finishing its own run return 403. The agent still runs as your user, so it can read
`~/.cutoff/token` or `/proc/<runner pid>/environ` if you exported the admin token there.
Run agents as a different user from `CUTOFF_HOME` when that matters.

## OpenCode and `cutoff run`

OpenCode 2.x runs tools in a shared background service unless started with `--standalone` or
`--server`. That service has no `CUTOFF_RUN_ID`, so its plugin cannot tell which run a call
belongs to. `cutoff run --agent opencode -- opencode run ...` therefore adds `--standalone`
unless you passed `--standalone` or `--server` yourself. It also sets `PWD` to its working
directory, because OpenCode picks the project (and its `.opencode/plugins`) from `$PWD`.

## Budgets: what is metered

Budgets only move when something reports spend to `POST /v1/runs/{id}/spend`.

- OpenCode: the plugin reports the model cost OpenCode records for each assistant message or
  step (V1 `message.updated`, V2 `session.step.ended` and `session.usage.recorded`) through
  `cutoff spend`. It waits for pending reports before the next tool call, so a tripped budget
  denies that call. Only runs under `cutoff run` report.
- Hermes, GitHub Copilot CLI and Claude Code: not metered. Their hooks carry no cost.
- Anything else: call `cutoff spend --usd X` (commit, the default), `--reserve` or `--release`
  from the agent or a wrapper script. It uses `CUTOFF_RUN_ID` and `CUTOFF_TOKEN`, exits 3 when
  the budget refused the amount or the run was killed.

Tool calls, MCP servers and anything the agent pays for outside the model are not metered.

## Self-protection

The gate denies edit and write tools (`write`, `edit`, `patch`, `Write`, `Edit`, `MultiEdit`,
`create`, `write_file`, ...) that target the agent's own hook or plugin files: `.opencode/`,
`~/.config/opencode/plugin(s)/`, `.copilot/hooks/`, `.github/hooks/`, `.claude/hooks/`,
`~/.hermes/agent-hooks/`, `shell-hooks-allowlist.json`, `opencode.json(c)`,
`~/.hermes/config.yaml`, `.claude/settings*.json` and the Cutoff halt directory and home. Shell commands on the same paths are matched by the destructive-operation
rules. This slows an agent down; it cannot stop one that writes a script to do the edit. Making
those files read-only to the agent, or running it as another user, can.

`cutoff hooks test --agent NAME --home PATH` fires a sample shell tool call through the
installed hook and reads the answer with that agent's rules.

| Agent | File | Installed at | Contract source (verified 2026-11-28) |
|---|---|---|---|
| OpenCode | `opencode/cutoff.js` | `~/.config/opencode/plugins/cutoff.js` | V2: opencode@dev `packages/plugin/src/promise/tool.ts` (`ToolHooks["execute.before"]`), `packages/plugin/src/promise/adapter.ts` (a throw becomes `Tool.Error` for that call), `services/site/src/docs/content/build/plugins/migrate-v1.mdx`. V1: `services/site/src/docs/v1/content/plugins.mdx`, `@opencode-ai/plugin` 1.18.34 `dist/index.d.ts` |
| Hermes Agent | `hermes/cutoff-gate.sh` | `~/.hermes/agent-hooks/cutoff-gate.sh` plus a `hooks.pre_tool_call` entry in `~/.hermes/config.yaml` | `~/.hermes/hermes-agent/agent/shell_hooks.py`, `website/docs/user-guide/features/hooks.md` (Shell Hooks) |
| GitHub Copilot CLI | `copilot/hooks.json` | `~/.copilot/hooks/cutoff.json` (`$COPILOT_HOME/hooks/`) | https://docs.github.com/en/copilot/reference/hooks-reference |
| Claude Code | `claude-code/settings.json` | merged into `~/.claude/settings.json` | https://code.claude.com/docs/en/hooks |

## Answers per agent

| Gate decision | OpenCode | Hermes | Copilot CLI | Claude Code |
|---|---|---|---|---|
| allow | gate exits 0, plugin returns | `{}`, exit 0 | `{}`, exit 0 (default flow) | no output, exit 0 (normal permission flow) |
| deny | gate exits 2, plugin throws | `{"action": "block", "message"}`, exit 2 | `{"permissionDecision": "deny", "permissionDecisionReason"}` | `hookSpecificOutput.permissionDecision: "deny"` |
| ask | same as deny (plugins cannot ask) | same as deny (see below) | `"permissionDecision": "ask"` | `"permissionDecision": "ask"` |

The gate never answers `allow` explicitly to Copilot or Claude Code, because both treat an
explicit allow as permission to skip the user's own approval prompt.

Hermes approves an `{"action": "approve"}` escalation by itself under `approvals.mode: off`,
`--yolo`, a gateway `/yolo` session and unattended turns, so Cutoff blocks instead. Set
`CUTOFF_HERMES_ASK=approve` to escalate to Hermes's approval prompt when a human always answers
it; the gate still blocks when it sees `HERMES_YOLO_MODE` or `approvals.mode: off`. A gateway
`/yolo` is not visible to the hook, so leave the default for gateways, or set
`CUTOFF_GATE_ASK=deny` on the server.

## Hermes config entry

```yaml
hooks:
  pre_tool_call:
    - command: /home/you/.hermes/agent-hooks/cutoff-gate.sh
      timeout: 15
      fail_closed: true
```

Hermes asks for consent the first time a foreground `hermes chat` sees a new hook. The gateway
never prompts, so approve it in the CLI once, or install with `--trust` to record the approval
in `~/.hermes/shell-hooks-allowlist.json`.

## Failure behavior

- Copilot CLI denies the call when a command `preToolUse` hook crashes or exits non-zero, but a
  hook timeout fails open. The hook timeout is 15 s and the gate's HTTP timeout is 3 s.
- Hermes entries are installed with `fail_closed: true`, so a crash or timeout blocks.
- Claude Code treats exits other than 0 and 2 as non-blocking errors, so the hook command turns
  a gate that cannot run into exit 2 for managed runs.
- The OpenCode plugin blocks on gate exit 2 and follows `CUTOFF_FAIL_MODE` (closed for managed
  runs) when the gate itself cannot run.

## Exit codes

| Command | 0 | 1 | 2 | 3 | other |
|---|---|---|---|---|---|
| `gate` | allow, or a native answer the agent reads from stdout | | deny (OpenCode, Hermes, hook guards) | | |
| `spend` | accepted | no answer from the control plane | usage error | budget refused it or the run was killed | |
| `hooks install` | written or printed | | usage error, invalid agent config | | |
| `hooks test` | allow | hook not installed | usage error | deny or ask | |
| `run` | the agent's exit code | could not register with `CUTOFF_FAIL_MODE=closed` | usage error | | 126 halted, 127 command not found, 128+N killed by signal N |
