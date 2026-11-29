<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/wordmark-light.svg">
    <img alt="cutoff" src="docs/brand/wordmark-light.svg" height="72">
  </picture>
</p>

<p align="center">
  <b>A kill switch for rogue AI agents.</b>
</p>

<p align="center">
  <a href="https://labs.anaskhan.me/cutoff"><b>labs.anaskhan.me/cutoff</b></a>
  &nbsp;·&nbsp;
  <a href="#install">Install</a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a>
  &nbsp;·&nbsp;
  <a href="docs/architecture.md">Architecture</a>
</p>

<p align="center">
  <a href="https://github.com/anxkhn/cutoff/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/anxkhn/cutoff/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-0B0D10"></a>
  <img alt="Python 3.11 to 3.14" src="https://img.shields.io/badge/python-3.11%E2%80%933.14-0B0D10">
  <img alt="Linux" src="https://img.shields.io/badge/tested%20on-Linux-0B0D10">
</p>

One command finds every API key your agents can reach, revokes each one at the provider that
issued it, and produces a signed audit trail proving it's dead.

<p align="center">
  <a href="https://labs.anaskhan.me/cutoff"><img alt="The Cutoff landing page at labs.anaskhan.me/cutoff" src="docs/preview.png" width="820"></a>
</p>

After each revocation, Cutoff probes the key until the provider rejects it, then writes a signed
receipt with the time to close. A read-only scan shows which keys each agent can
reach. If an agent is still running, `cutoff kill` halts its run tree and closes its keys in the
same command.

Agents hold keys to GitHub, clouds, chat platforms and model APIs. Vendor kill switches stop
traffic at their own gateway and leave issued keys valid. Cutoff works at the source. It maps
each credential to the agent and run that can use it and revokes it with the provider's own API.

```console
$ cutoff kill --all --reason "runaway"
kill kill_3970b67ae374: 6 halts, 6 revokes, time to close 201 ms
  github   ac9d11a91623a880  closed 16 ms
  openai   d14118cd7d499d55  closed 19 ms
  slack    d4bdeb1359180703  closed 16 ms
  ...
evidence: seq 2 hash 66fdaf36eba9f5d5  verify ok: True
```

<sub>Output from <code>examples/demo.sh</code>.</sub>

> [!WARNING]
> `cutoff kill` and `cutoff revoke --execute` revoke credentials at their providers, and that
> cannot be undone. A revoked GitHub token is gone for every tool that shares it. `kill` shows
> the plan and asks before revoking at a provider outside this machine, and it revokes only the
> credentials in the plan you approved. `revoke` is a dry run unless you pass `--execute`, and
> `drill` checks credentials without revoking them unless you pass `--revoke`. Read the plan it
> prints.

## What it does

| | Command | What happens |
|---|---|---|
| **Find** | `cutoff scan` | Lists the credentials, auto-approve settings, MCP servers, hooks and leaked secrets that each agent on the machine can reach. Prints fingerprints and short previews, never raw values. |
| **Revoke** | `cutoff revoke --execute` | Revokes each key through the API of the provider that issued it, retrying on 429 and 5xx. Takes keys from a scan, an environment variable or a dotenv file. Prints manual steps where a provider has no revocation API. Without `--execute` it only prints the plan. |
| **Prove** | `cutoff revoke --execute`, `cutoff probe --live`, `cutoff evidence verify` | Probes each revoked key until the provider rejects it or the deadline passes, records time to close, and appends an Ed25519-signed, hash-chained receipt to the evidence ledger. `probe --live` checks any key again later. |
| **Kill** | `cutoff kill`, `cutoff drill` | Halts the processes, containers and OpenCode sessions of a run tree (or everything), then revokes and probes the run's credentials in the same command. `drill` rehearses it without revoking any key. |
| **Prevent** | `cutoff run`, `cutoff gate`, `cutoff hooks install` | Runs agents as tracked runs with per-run tokens and budgets. Hooks ask the gate before every tool call and get denied for halted runs, spent budgets, destructive commands and attempts to disable the hook. |

## How a kill works

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant CP as Cutoff control plane
    participant Agents as Agent run tree
    participant P as Providers (GitHub, OpenAI, Slack, ...)
    participant L as Evidence ledger
    You->>CP: cutoff kill --all
    CP->>CP: write halt files, mark runs halted
    Note over Agents: next tool call is denied by the hook
    par halt compute
        CP->>Agents: SIGTERM, then SIGKILL the process tree
    and revoke at the source
        CP->>P: revoke each credential (retries on 429 and 5xx)
    end
    CP->>P: probe each credential
    P-->>CP: 401 revoked
    CP->>L: append signed entry with time to close
    CP-->>You: kill report
```

## Install

```sh
uv tool install git+https://github.com/anxkhn/cutoff
cutoff --version      # cutoff 0.1.0
cutoff doctor         # checks the install, control plane, hooks and halt state
```

Python 3.11 or newer. If your shell says `cutoff: command not found`, the uv tool directory is
not on `PATH`; `uv tool update-shell` adds it. From a checkout: `uv sync && uv run cutoff --help`.
The package is named `cutoff-cli`. The `cutoff` package on PyPI is an unrelated project, so
don't run `pip install cutoff`, `pipx install cutoff` or `uvx cutoff`.

> [!NOTE]
> Install it as a tool (`uv tool install` or `pipx install git+https://github.com/anxkhn/cutoff`)
> before you install hooks. Hooks call the `cutoff` executable by absolute path, and a `uvx`
> cache path disappears when the cache is cleaned. `cutoff hooks install` warns when it sees one,
> and `cutoff doctor` fails when a hook points at an executable that is gone.

## Quick start

`cutoff --help` lists these steps and the exit codes every command uses (0 ok, 1 a check failed,
2 usage error or could not run, 3 ran but something is still open, 130 interrupted, 141 output
closed early, for example by `head`).

**1. See what your agents can reach.** Read only, nothing leaves the machine.

```sh
cutoff scan                 # add --deep to also search transcripts and session stores
cutoff scan --markdown --out scan.md
```

On a development box running OpenCode, Hermes and GitHub Copilot CLI, the first scan reported:

```text
15 credentials across 9 providers reachable by 4 agents; 9 auto-approve settings
  8 critical, 27 high, 16 medium, 3 low, 0 info; 2 credentials have an automated revoke adapter
```

One GitHub OAuth token appeared in four files across two agents and in a session transcript.
The scan ends with the summary again and the next commands to run for the agents it found.

**2. See what revocation would do.** Dry run by default.

```sh
cutoff revoke --agent hermes            # prints the plan, sends nothing
cutoff probe --agent hermes --live      # sends each key to its provider's read-only endpoint
```

Add `--execute` to revoke; see [Revoke and prove](#revoke-and-prove). `probe --live` exits 0
when every key got a clear answer, 3 when a provider answered without saying (an HTTP 403, for
example) or a key has no probe, and 1 when a provider did not answer. An accepted key still
works; that is a probe result, not a revocation.

**3. Run agents under Cutoff.** Start the control plane in its own terminal and leave it running:

```sh
cutoff serve                            # control plane on 127.0.0.1:7787
```

Then, in another terminal:

```sh
cutoff hooks install --agent opencode --home ~ --yes   # or: hermes, copilot, claude-code, all
cutoff hooks test --agent opencode --home ~            # fires a sample tool call (needs node for OpenCode)
cutoff doctor                                          # no line should read fail
cutoff run --agent opencode --budget 5 -- opencode run "fix the failing tests"
```

**4. Stop everything.**

```sh
cutoff kill --all --reason "runaway agent"   # shows the plan, asks before revoking
cutoff kill --all --reason "check" --dry-run  # the plan only; records nothing
cutoff evidence verify
cutoff resume                                 # lift the global halt when you're done
```

Without a terminal to ask on (a script, CI, an agent), `kill` halts the runs, revokes nothing
at providers outside this machine, says so and exits 3. Add `--yes` to revoke everything in
scope. A credential attached to a run after you approved the plan is not revoked; the report
lists it as not attempted and the kill exits 3.

The report starts with the outcome (`Kill complete.` or `Kill incomplete.` with how many stop
targets and credentials were confirmed), then `Needs attention` with each failed halt, failed
revocation, unverified credential and manual step, then the details. It prints `Time to close`
only when every credential was confirmed closed, and `Elapsed` otherwise.

Ctrl-C while `kill` waits for the control plane stops waiting; the kill keeps running there.
Check `cutoff status` before you retry. If the answer to a sent kill is lost, `kill` exits 2 and
says the outcome is unknown; it never runs the same kill again on its own. For an audit, save the
evidence key once with `cutoff evidence pubkey > cutoff-evidence.pub`, keep that file off the
host, and verify with `cutoff evidence verify --pubkey cutoff-evidence.pub`.

**5. Rehearse.** `cutoff drill` with no run id starts two temporary processes, stops them and
records the result, so you can show an auditor that the stop works without revoking any key.
It starts with `Drill passed.`, lists `Processes gone: yes` and
`Gate denied the sample tool call: yes`, and exits 0.

### Revoke and prove

After a leak or a "rotate your keys" email, you don't need a running fleet or the control
plane. Export the affected keys to a dotenv file and hand it to `revoke`:

```sh
cutoff revoke --env-file leaked.env              # the plan; sends nothing, writes nothing
cutoff revoke --env-file leaked.env --execute    # revoke, probe until rejected, sign a receipt
cutoff evidence show                             # the receipt, from the signed ledger
```

`--env-file -` reads stdin, so `--execute` needs `--yes` up front: there is no terminal left to
confirm on. Otherwise the plan and the question go to stderr, so `--json` output stays one
document, and Enter, `n` or Ctrl-D cancels.
`cutoff probe --env-file leaked.env --live` takes the same input. Each value goes through the
secret classifier; anything that doesn't look like a credential is skipped and listed by key
name, and no value is ever printed. `--from-scan`, `--agent` and `--env VAR` select keys the
same way.

With `--execute`, each key is revoked at its provider, then probed with backoff until the
provider rejects it or `--deadline` (60 s) runs out. On a terminal, stderr gets a line when the
work starts and a short status line now and then while it waits. A receipt looks like this:

```text
Revoke incomplete. 3 of 4 credentials confirmed closed; 1 manual.

Needs attention:
  Manual action  telegram 4605be33eae036d3
      Revoke or rotate the telegram_bot_token on telegram's key page
      https://t.me/BotFather

Receipt rev_5d0c2a8e41b7
PROVIDER  FINGERPRINT       KIND                REVOKED  CLOSED    TIME TO CLOSE  MANUAL STEPS
github    32d05898224c6218  github_pat_classic  yes      yes       8 ms           -
slack     3f031557a852016c  slack_bot           yes      yes       362 ms         -
telegram  4605be33eae036d3  telegram_bot_token  manual   NO, live  -              1
aws       1b5947e689fe219b  aws_access_key_id   yes      yes       9 ms           -
Elapsed: 371 ms
Evidence: seq 3, hash 9a1f0c2b7d3e4f50. Check it with cutoff evidence verify.
```

Below 80 columns the table becomes one `STATE provider FINGERPRINT` line per key with the
details indented under it. On a terminal, lists longer than 50 rows show a count per provider
and the first 10 rows; `--details` shows every row, and pipes and files always get every row.

The same receipt is appended to the evidence ledger as a signed `revoke` entry, so
`cutoff evidence verify` covers it, and `--json` prints it. Exit 0 means every key was revoked
and is now rejected. Exit 3 means manual steps remain (Telegram has no revoke API) or a key was
revoked but not yet rejected before the deadline; GitHub, for one, revokes asynchronously, so
run `cutoff probe --live` again later. Exit 1 means a revocation failed.

## Agents

| Agent | Scan | Gate hook | Budget metering | Notes |
|---|:---:|:---:|:---:|---|
| OpenCode | yes | plugin (v1 and v2) | yes | `cutoff run` adds `--standalone` so tools run in the tracked process |
| Hermes Agent | yes | `pre_tool_call` shell hook | no | "ask" becomes a block, since Hermes can auto-approve |
| GitHub Copilot CLI | yes | `preToolUse` hook | no | |
| Claude Code | yes | `PreToolUse` hook | no | allowed calls print nothing, so your own permission prompts still apply |
| Codex, Cursor, Gemini CLI | yes | not yet | no | |

<details>
<summary><b>OpenCode</b></summary>

```sh
cutoff hooks install --agent opencode --home ~ --yes
cutoff run --agent opencode --budget 5 -- opencode run "..."
```

The plugin checks halt files in JavaScript before it starts Python, so a halted run stays blocked
even if the gate can't start. It reports the model cost OpenCode records for each step through
`cutoff spend`, so `--budget` is enforced for OpenCode. OpenCode 2.x runs tools in a shared
background service unless started with `--standalone` or `--server`; `cutoff run` adds
`--standalone` for you.
</details>

<details>
<summary><b>Hermes Agent</b></summary>

```sh
cutoff hooks install --agent hermes --home ~ --yes --trust
```

Installs a `pre_tool_call` shell hook with `fail_closed: true`. `--trust` records hook consent
in `shell-hooks-allowlist.json`. Comments in `config.yaml` are preserved and a backup is written
first. Cutoff answers "ask" as a block, because Hermes with `approvals.mode: off` or yolo would
approve it on its own.
</details>

<details>
<summary><b>GitHub Copilot CLI</b></summary>

```sh
cutoff hooks install --agent copilot --home ~ --yes
```

Writes `~/.copilot/hooks/cutoff.json` with a `preToolUse` hook. Copilot fails open when a hook
times out, so the hook command checks halt files in `sh` before calling the gate.
</details>

<details>
<summary><b>Claude Code</b></summary>

```sh
cutoff hooks install --agent claude-code --home ~ --yes
```

Adds a `PreToolUse` hook to `~/.claude/settings.json`. Reinstalling replaces the old Cutoff
entry.
</details>

## Providers

| Provider | Automated revoke | Needs |
|---|:---:|---|
| GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) | yes | nothing; batched through the credential revocation API |
| Slack bot and user tokens | yes | nothing; the token revokes itself |
| Google OAuth tokens | yes | nothing |
| Google API keys | yes | `CUTOFF_GOOGLE_ADMIN_TOKEN` |
| OpenAI project, service account and admin keys | yes | `OPENAI_ADMIN_KEY` |
| Anthropic API keys | yes | `ANTHROPIC_ADMIN_KEY` |
| AWS access keys and role sessions | yes | the key's own secret, or `CUTOFF_AWS_ADMIN_*` |
| Telegram, xAI, Z.ai, Context7, Perplexity, OpenRouter, others | manual | Cutoff prints the steps and the provider's key page |

## Gate rules

The gate checks, in order: global or run halt, exhausted budget, then destructive-operation
rules. Rules cover `rm -rf` outside temp and build directories, force pushes, `terraform
destroy`, SQL drops, cloud CLI deletes, `kubectl delete`, raw HTTP `DELETE` calls and GraphQL
delete mutations against infrastructure APIs (Railway, Supabase, Fly, Vercel, Neon and others),
and writes to the agent's own hook, plugin or config files. Commands hidden behind `bash -c`,
`eval`, `find -exec`, `xargs`, loops, variables and base64 are unwrapped first.

Most rule matches answer "ask". Tampering with hooks always answers "deny". Set
`CUTOFF_GATE_ASK=deny` on the control plane to turn every "ask" into "deny".

When the control plane can't answer, runs started with `cutoff run` fail closed and other
sessions fail open with a warning. `CUTOFF_FAIL_MODE=open|closed` overrides it.

## Security model

- Raw secrets stay in memory inside `SecretValue`. Reports, JSON, logs and the registry carry a
  kind, a provider, a 16-hex fingerprint and a short preview.
- The registry stores where a secret lives, not the secret. It is re-read at kill time from
  regular files only and checked against its fingerprint.
- Each agent gets a per-run token. It can ask the gate, report spend, read its own run, register
  subagents that are its own processes and hold its own credentials, and finish subagent runs
  whose processes have exited. Kill, resume and finishing its own run need the admin token.
- Clients send a token only after the server proves it knows it (`GET /healthz?nonce=`).
- Kills keep going when a halt file, the database or the ledger can't be written; errors are
  listed in the report. Halts and revocations run in separate pools with hard deadlines.
- Halts also catch processes that left the process group but still carry the run's
  `CUTOFF_RUN_ID` in their environment.
- The evidence head is signed. Verify with a key you pinned elsewhere
  (`cutoff evidence verify --pubkey FILE` or `CUTOFF_EVIDENCE_PUBKEY`).

> [!CAUTION]
> Cutoff runs as your user, and so do your agents. An agent that wants to can read
> `~/.cutoff/token`, rewrite the evidence ledger with a new key, or write a script that deletes
> files without matching a rule. For a real deployment, run the control plane as a separate OS
> user or on another host, keep `CUTOFF_HOME` and the hook files read-only to the agent, and pin
> the evidence public key somewhere the agent can't write.

## Known limits

- A process that clears its environment and double-forks can escape a halt. Closing that needs
  cgroups.
- OpenAI, Anthropic and Google API keys need an admin credential to revoke.
- Refresh and OAuth tokens without a probe endpoint (GitHub and Google refresh tokens, Anthropic
  and xAI OAuth) can be revoked but not proven closed. The report marks them.
- Budgets move only when something reports spend: the OpenCode plugin or `cutoff spend`.
- The control plane speaks plain HTTP on localhost. No TLS yet.
- Tested on Linux only.

## Roadmap

- [x] Scan seven agents and the host, with a deep transcript scan
- [x] Revoke adapters for GitHub, Slack, Google, OpenAI, Anthropic and AWS
- [x] Control plane, per-run tokens, hierarchical budgets, signed evidence
- [x] Hooks for OpenCode, Hermes, Copilot CLI and Claude Code
- [ ] Per-run credential minting (GitHub App installation tokens, tagged AWS STS sessions)
- [ ] cgroup-based process tracking
- [ ] Hooks for Codex, Cursor and Gemini CLI
- [ ] macOS support
- [ ] Evidence anchored in a public transparency log
- [ ] Hosted control plane with Slack `/halt` and scheduled drills

## Development

```sh
uv sync
uv run pytest -q          # about 1,100 tests, 2 minutes
uv run ruff check src tests examples
./examples/demo.sh        # end-to-end fleet demo
```

[`docs/architecture.md`](docs/architecture.md) describes the internals: the control plane API,
gate rules, kill order, evidence format and destructive-operation rules. The test suite includes
security, robustness, install and live-agent regression tests. The live-agent tests run the
installed OpenCode, Copilot CLI and Hermes Agent and are opt-in with `CUTOFF_LIVE_AGENT_TESTS=1`.
Brand assets are in [`docs/brand`](docs/brand/README.md).
The landing page is plain HTML and CSS in [`site/`](site/index.html), served at
[labs.anaskhan.me/cutoff](https://labs.anaskhan.me/cutoff/).

## License

[Apache-2.0](LICENSE)
