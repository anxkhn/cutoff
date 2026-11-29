# Cutoff architecture

This is the reference for how Cutoff's parts fit together: the data model, the control plane
API, the gate, the kill path, the evidence ledger and the rules. For installing and using
Cutoff, start with the [README](../README.md).

## What Cutoff is

One command stops a runaway agent fleet, revokes everything it could touch across every
provider, then proves access is closed. Cutoff has four layers:

1. Map. `cutoff scan` inventories what the agent setups on a machine can reach (credentials,
   auto-approve settings, MCP servers, hooks, secrets leaked into transcripts) and prints a
   blast-radius report. It never prints raw secrets.
2. Kill. A local control plane keeps a registry of agent runs. `cutoff kill` halts the compute
   behind a run tree (processes, containers, OpenCode sessions) and revokes its credentials at
   the source through provider adapters.
3. Prove. After a kill, Cutoff probes each credential (expecting rejection), measures
   time-to-closure per resource and writes a signed, hash-chained evidence entry. `cutoff drill`
   runs the same path on purpose and produces evidence for auditors and insurers.
4. Prevent. Hooks for OpenCode, Hermes Agent, GitHub Copilot CLI and Claude Code call
   `cutoff gate` before every tool call. The gate denies when the run is halted or a budget is
   exhausted, and asks (or denies) when the call matches a destructive-operation rule.

The reference agents are OpenCode, Hermes Agent and GitHub Copilot CLI. Their configuration
lives in `~/.config/opencode`, `~/.local/share/opencode`, `~/.hermes` and `~/.copilot`, plus
`~/.config/gh`. Claude Code, Codex, Cursor and Gemini CLI are scanned too.

## Secret handling

- Raw secret values are never printed, logged, stored or returned. Code passes them around as
  `Secret`/`SecretValue` and shows them only through `fingerprint()` and `preview()` from
  `cutoff.models`.
- The control plane registry never stores raw secrets. It stores `SecretRef`s (where the scanner
  found a value) and re-reads the value at kill time with `cutoff.secrets.resolve_ref`.
- `cutoff revoke` is a dry run unless `--execute` is given. `cutoff probe` sends nothing over
  the network without `--live`.
- `cutoff hooks install` prints by default and only writes into your home directory when
  `--home ~` is passed together with `--yes`.

## Source layout

| Path | What it does |
|---|---|
| `src/cutoff/models.py` | `Secret`, `SecretValue`, `SecretRef`, `Finding`, `ScanReport`, `CredentialRef`, `Run`, `ProbeResult`, `RevokeStep`, `RevokeResult`, `HaltResult`, `to_dict` |
| `src/cutoff/config.py` | `CUTOFF_HOME` (default `~/.cutoff`), database, ledger, keys, server URL (`CUTOFF_URL`, default `http://127.0.0.1:7787`), local API token |
| `src/cutoff/http.py` | stdlib HTTP client |
| `src/cutoff/cli.py` | top-level CLI; each subpackage contributes subcommands through `add_parser(subparsers)`, and each subcommand sets `func=` returning an exit code |
| `src/cutoff/term.py` | terminal output: display width, fitting lines to narrow terminals, sparse progress lines, interruptible waits, argparse number types and the help formatter |
| `src/cutoff/secrets.py` | secret classifier and `resolve_ref` |
| `src/cutoff/scan/` | `cutoff scan`; one detector module per agent under `scan/agents/` |
| `src/cutoff/providers/` | provider adapters, `cutoff probe`, `cutoff revoke` |
| `src/cutoff/testing/` | mock provider and network guard used by tests and the demo |
| `src/cutoff/control/` | registry, gate, budgets, kill path, drills, halt files, HTTP server and client; `serve`, `status`, `runs`, `kill`, `drill`, `resume`, `evidence` |
| `src/cutoff/halt/` | halt adapters: `process`, `docker`, `opencode`, `http` |
| `src/cutoff/rules/` | destructive-operation rules |
| `src/cutoff/evidence.py` | evidence ledger |
| `src/cutoff/integrations/` | `cutoff run`, `cutoff gate`, `cutoff spend`, `cutoff hooks` |
| `integrations/` | the plugin and hook files installed into each agent |
| `examples/` | `demo.sh` and the fake-fleet demo |

Runtime dependencies are the standard library, `cryptography` and `pyyaml`. Development uses
`pytest` and `ruff`.

### Shared interfaces

- `cutoff.providers.base`: the `Provider` ABC (`probe`, `plan`, `revoke`), `ProviderContext`
  (`dry_run` defaults to true; base URLs can be overridden through `base_urls` or
  `CUTOFF_<PROVIDER>_BASE_URL`) and the registry (`register`, `get`, `for_secret`,
  `all_providers`).
- `cutoff.halt.base`: the `Halter` ABC and registry. Halt target dicts are documented there.

## Secret kinds and providers

`cutoff.secrets.classify(value, key_hint=None) -> tuple[kind, provider] | None`. Kinds:

| provider | kinds (prefix) |
|---|---|
| github | github_pat_classic (ghp_), github_pat_fine (github_pat_), github_oauth (gho_), github_user_to_server (ghu_), github_installation (ghs_), github_refresh (ghr_) |
| anthropic | anthropic_api_key (sk-ant-api), anthropic_admin_key (sk-ant-admin), anthropic_oauth (sk-ant-oat) |
| openai | openai_project_key (sk-proj-), openai_service_account_key (sk-svcacct-), openai_admin_key (sk-admin-), openai_api_key (sk-) |
| slack | slack_bot (xoxb-), slack_user (xoxp-), slack_app (xapp-), slack_other (xoxa-/xoxe/xoxr-) |
| telegram | telegram_bot_token (`\d{8,10}:[A-Za-z0-9_-]{35}`) |
| aws | aws_access_key_id (AKIA/ASIA), aws_secret_access_key (by key hint) |
| google | google_api_key (AIza), google_oauth_access (ya29.), google_oauth_refresh (1//) |
| xai | xai_api_key (xai-), xai_oauth (JWT under an xai key) |
| zai | zai_api_key (by key hint GLM/ZAI/zai-coding-plan) |
| openrouter, huggingface, stripe, npm, docker, firecrawl, perplexity, browserbase, context7 | their usual prefixes (sk-or-v1-, hf_, sk_live_/rk_live_, npm_, dckr_pat_, fc-, pplx-, bb_live_, ctx7sk) |
| generic | generic_secret (key hint like *_TOKEN, *_KEY, *_SECRET, PASSWORD, Bearer header) |

`cutoff.secrets.resolve_ref(ref: SecretRef) -> SecretValue | None` re-reads a secret from where
the scanner found it. The control plane calls it at kill time.

## Scanner

`cutoff scan [--home PATH] [--agent NAME ...] [--json | --markdown] [--deep] [--out FILE]`.
`--home` defaults to `~`; scanning a fixture home never reads your own home.

Detectors live in `scan/agents/`: `opencode`, `hermes`, `copilot`, `claude_code`, `codex`,
`cursor`, `gemini_cli`, plus `host` (env files, `~/.config/gh/hosts.yml`, `~/.aws`, gcloud,
`~/.docker/config.json`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, `~/.pypirc`, SSH private
keys, shell rc exports). What each one reads:

- OpenCode: `opencode.json(c)` (JSONC with comments), `permission` (`"allow"` auto-approves
  everything, severity high), MCP servers (`mcp.*`, local commands, remote URLs, inline
  `headers`/`environment` secrets), plugins, `~/.local/share/opencode/auth.json` (provider
  OAuth and API keys), `server.env`, cookie files in the config dir, and project
  `opencode.json` and `.opencode/` only when given `--project PATH`.
- Hermes: `~/.hermes/.env` and its `.env.bak*` copies, `auth.json` credential pools,
  `config.yaml` (`command_allowlist`, `approvals`, yolo-style settings, hooks, MCP, platforms
  such as Telegram with bot tokens). The same secret in several files is its own finding.
- Copilot CLI: `~/.copilot/config.json`, `mcp-config.json`, `session-state/**`, `logs/**`,
  trusted folders, `COPILOT_GITHUB_TOKEN`/`GH_TOKEN`/`GITHUB_TOKEN` usage, and the gh token it
  falls back to.
- Claude Code, Codex, Cursor, Gemini CLI: settings files, saved allowlists that embed full
  commands (they leak keys), MCP configs, auth files.
- `--deep` also scans transcripts and session stores. OpenCode's `opencode.db` can be hundreds
  of MB, so it is streamed in chunks, matched against known prefixes only, time-capped, and
  reported as counts per kind.

Every credential finding sets `secret` (the value is held in memory only), `secret_ref` and
`revocable` (true when `cutoff.providers.base.for_secret` returns an adapter). A secret found in
N places gives one finding per place plus a summary line saying it is duplicated.

The report groups findings by agent, then severity. Its top line reads "N credentials across M
providers reachable by K agents; X auto-approve settings". It shows previews and fingerprints
only. JSON output uses `to_dict`.

## Provider adapters

Adapters live in `providers/<name>.py` and are registered in `providers/__init__.py`:

- `github`: `POST /credentials/revoke` (up to 1000 tokens per call) and
  `DELETE /installation/token`.
- `slack`: `auth.test` to probe, `auth.revoke` to revoke.
- `google`: `https://oauth2.googleapis.com/revoke`; API keys are probed with the
  `x-goog-api-key` header.
- `openai`: Admin API key delete.
- `anthropic`: Admin API key status `inactive`.
- `telegram`: no revoke API; returns the manual BotFather `/revoke` step.
- `aws`: SigV4 in the standard library. Probes with `sts:GetCallerIdentity`, revokes with
  `iam:UpdateAccessKey` (`Inactive`) using an admin key, and plans an `aws:TokenIssueTime` deny
  policy for role sessions.
- `xai`, `zai`.
- `manual`: the fallback. Returns manual steps with the provider's key management URL.

`cutoff probe [--from-scan FILE] [--agent] [--provider] [--finding ID]` and
`cutoff revoke ... [--execute] [--yes]` run a scan (or read `--from-scan`), select credentials
and print the plan. Revoke acts only with `--execute` and asks for confirmation unless `--yes`.
Probe needs `--live` to send anything over the network.

`cutoff.testing.mockprovider.MockProvider` is a `ThreadingHTTPServer` on a random port, usable
as a context manager. It imitates every adapter's probe and revoke endpoints under
`/<provider>/...`, tracks live and revoked canary tokens, can add latency per provider to
simulate slow revocation, and exposes `issue(provider, kind) -> str` (a canary token in the
right format) and `base_urls -> dict`. Tests and the demo revoke and probe only canary tokens
against it.

## Control plane HTTP API

Base URL `config.server_url()`, header `Authorization: Bearer <token>`, JSON bodies.

| Method and path | Body | Response |
|---|---|---|
| GET /healthz | | `{"ok": true}` (no auth) |
| POST /v1/runs | Run fields (`run_id` optional, credentials as CredentialRef dicts, `halt_targets`) | `{"run_id": ..., "run_token": ...}` |
| GET /v1/runs?status=running | | `[Run...]` |
| GET /v1/runs/{id} | | Run |
| POST /v1/runs/{id}/finish | | `{"ok": true}` |
| POST /v1/gate | `{"run_id"?, "agent", "session_id"?, "tool", "args": {...}}` | `{"decision": "allow"\|"deny"\|"ask", "reason": str, "rule"?: str, "rule_decision"?: str}` |
| POST /v1/runs/{id}/spend | `{"reserve_usd"?: x, "commit_usd"?: y, "release_usd"?: z}` | `{"ok": bool, "remaining_usd": float\|null, "killed": bool}` |
| POST /v1/kill | `{"run_id"?: id, "scope": "tree"\|"all", "reason": str, "revoke": true, "dry_run": false, "revoke_dry_run"?: bool, "record"?: bool, "approved"?: [fingerprint]}` | KillReport |
| GET /v1/kills/{kill_id} | | KillReport |
| POST /v1/drills | `{"run_id"?: id, "scope": ..., "revoke"?: bool}` | KillReport with `"drill": true` |
| POST /v1/resume | | lifts the global halt |
| GET /v1/status | | `{"runs": {"running": n, "halted": n}, "global_halt": bool, "last_kill": ...}` |

### Tokens

The admin token is `config.api_token()`. `POST /v1/runs` also returns a run token (`crt_...`,
stored hashed). A run token may call:

- `POST /v1/gate` for its own run or runs below it
- `POST /v1/runs/{own}/spend`
- `GET /v1/runs/{own}`
- `POST /v1/runs` with `parent_id` set to its own run
- `POST /v1/runs/{id}/finish` for runs strictly below it, once their processes have exited
  (409 while they are alive)

Everything else is admin only (403). `cutoff run` gives the agent only its run token.

## Gate rules and order

`POST /v1/gate` decides in this order:

1. Global halt, or the run or any ancestor halted: deny.
2. Budget exhausted: deny.
3. Destructive rule match: the rule's own decision. A rule with `decision="deny"` (such as
   `hook_tamper`) denies. Other matches answer `ask`, or `deny` when `CUTOFF_GATE_ASK=deny`.
4. Otherwise allow.

Budgets are hierarchical: a child's reservation also counts against every ancestor's budget.
Reserving past a budget refuses the reservation and, if `kill_on_budget` (default true), kills
the run tree with reason `budget`.

## Halt files

Halt state is mirrored to files so hooks can fail closed without the server:
`$CUTOFF_HOME/halted` (global) and `$CUTOFF_HOME/halted.d/<run_id>`. When the server is down,
the gate client denies if a matching halt file exists (global, the run, or any ancestor) and
otherwise follows the fail mode (see [Gate client and hooks](#gate-client-and-hooks)).

## Kill order and KillReport

Kill order:

1. Write halt files and mark runs halted, so the gate denies at once.
2. Halt targets in parallel.
3. Revoke credentials in parallel, deduplicated by fingerprint across the tree.
4. Probe each credential.
5. Compute time-to-closure.
6. Append a signed evidence entry.

KillReport:

```
{"kill_id", "reason", "scope", "drill", "dry_run", "revoke", "revoke_dry_run", "approved",
 "status", "started_at",
 "halts": [HaltResult + {"state"}], "revokes": [RevokeResult], "verification": [ProbeResult],
 "resources": [{"provider", "fingerprint", "closed": bool, "time_to_close_ms": int|null,
                "manual_required": bool, "canary": bool, "state": str}],
 "time_to_close_ms": int, "errors": [...], "evidence": {"seq", "hash"} | {"error": ...} | null}
```

`resources[].canary` is true when the provider's API was overridden to a loopback address.
`halts[].state` is `stopped`, `failed` or `planned` (dry run). `resources[].state` says what
happened to each credential without reading the booleans: `closed` (revoked and now rejected),
`unverified` (revoked, rejection not confirmed), `failed` (the revoke request failed),
`manual` (manual steps), `not_attempted` (left out of the approved plan), `not_checked`
(revocation off, nothing sent), `planned` (dry run), or, for a drill's single probe,
`accepted`, `rejected` or `unknown`. `evidence` is null when nothing was recorded (a dry run).
`approved` lists the fingerprints the operator approved, or is null when the whole scope was
authorized.

`cutoff kill (RUN_ID | --all) --reason TEXT [--no-revoke] [--dry-run] [--details]` talks to
the server when it is up and runs the kill path in-process otherwise. That choice is made
before anything is sent: once a kill, drill or resume request has gone to the server, a lost
answer exits 2 with "No response after sending the kill. Its outcome is unknown. Check cutoff
status." and is never replayed in-process. Ctrl-C after sending exits 130 and says the server
may still finish; Ctrl-C during an in-process kill says the kill did not finish. `cutoff status`
reports an unfinished kill as "Result pending" when a server answers and as "No completed
report. Verify run and credential state before retrying." otherwise; it never suggests running
the kill again.

### Halt adapters

- `process`: SIGTERM to the process group, SIGKILL after a grace period, verify gone,
  idempotent.
- `docker`: `docker stop`/`kill` through the CLI.
- `opencode`: aborts a session through the OpenCode server API.
- `http`: a generic webhook.

## Evidence ledger

`$CUTOFF_HOME/evidence.jsonl`, one JSON object per line:
`{"seq", "ts", "type", "payload", "prev_hash", "hash", "sig"}`. `hash` is sha256 over the
canonical JSON of everything except `hash` and `sig`. `sig` is Ed25519 over the hash, with the
key at `$CUTOFF_HOME/keys/ed25519.pem` (0600). `cutoff evidence verify` checks the chain and
signatures and exits non-zero on any break. `cutoff evidence pubkey` prints the public key.

## Destructive-operation rules

`cutoff.rules.evaluate(tool: str, args: dict) -> RuleMatch | None`. The rules cover at least:
`rm -rf` on non-temp paths, `git push --force`, `git reset --hard` on shared branches,
`terraform destroy`, `DROP TABLE/DATABASE`, `TRUNCATE`, `DELETE FROM` without WHERE,
`kubectl delete` namespace or all, `aws s3 rb`/`rm --recursive`, `gcloud ... delete`,
Railway/Supabase/Fly volume or project deletes, `docker system prune -a`, `chmod -R 777 /`,
writes to `~/.ssh` and `curl ... | sh`.

Tool names differ per agent (OpenCode `bash`, Hermes `terminal`, Copilot `shell`/`bash`, Claude
Code `Bash`); `normalize_tool` maps them to one name.

## Integrations

- `cutoff run [--agent NAME] [--budget USD] [--label TEXT] [--parent RUN_ID] -- CMD ...`
  registers a run (credentials attached from a scan of that agent, halt target = the child's
  process group), starts the command in a new process group, forwards signals and marks the
  run finished on exit.
- `cutoff gate --agent NAME` reads the agent's native hook payload on stdin, calls
  `POST /v1/gate` and answers in that agent's native format and exit code: the OpenCode plugin
  `tool.execute.before` (throw to block), the Hermes `pre_tool_call` shell hook, the Copilot CLI
  `preToolUse` hook and the Claude Code `PreToolUse` hook.
- `cutoff hooks install --agent NAME [--home PATH] [--print]` writes the hook or plugin into the
  agent's config. The shipped files are `integrations/opencode/cutoff.js`,
  `integrations/hermes/cutoff-gate.sh`, `integrations/copilot/hooks.json` and
  `integrations/claude-code/settings.json`.
- `examples/demo.sh` and `tests/test_e2e_fleet.py` build a temp `CUTOFF_HOME` and fake agent
  homes for OpenCode, Hermes and Copilot with canary tokens from the mock provider, start the
  control plane, start three long-running stand-in agents through `cutoff run` (each with a
  child run), push gate calls in each agent's payload format, reserve budget until one run
  trips, then `cutoff kill --all` and check that the processes are gone, the gate denies, every
  canary token is revoked at the mock provider, probes show closed and the evidence verifies.
- Live-agent tests drive OpenCode, Copilot CLI and Hermes Agent inside temp homes with the
  plugin or hook installed (`tests/test_qa_live_*.py`, driver scripts in `tests/live/`). They
  are opt-in with `CUTOFF_LIVE_AGENT_TESTS=1`.

## Behavior notes

### Runs and registration

- `finish` never turns a halted run back into finished.
- AWS access key refs resolve to `AKID:SECRET[:SESSION]`; the kill path fingerprints the AKID.
- Run-token registrations (`POST /v1/runs` with a `crt_` token) are limited. `pid`, `pgid` and
  process halt targets must belong to the caller's run tree (members or descendants of a tree
  run's process targets, or same-user processes whose environment has the `CUTOFF_RUN_ID` of a
  tree run). Only `process` halt targets are allowed (reduced to `type`/`pid`/`pgid`), with no
  `container_id`. Every credential must be held by the caller's run with the same fingerprint
  and `secret_ref` (the server stores the parent's copy). A `session_id` used by a run outside
  the caller's tree is refused. A run may have at most 512 children. All refusals are 403.
- Every registration, admin included: `run_id` must match `[A-Za-z0-9_.-]{1,128}` (400) and
  `budget_usd` must be finite (400). The server stamps `started_at` and ignores client values;
  session lookups use registration order. `label` is redacted (anything the secret classifier
  or a `Bearer/Basic/Token <value>` pattern recognizes becomes `<redacted>`, max 200 chars).
  Halt targets lose keys starting with `_` and `run_id`, `grace_s` is clamped to 0..10 s, and
  docker targets lose `cli` (the halter always runs `docker` from PATH). `token_env` and
  `password_env` must name a `CUTOFF_HALT_*` variable (400; the halters refuse other names
  too).
- `POST /v1/runs/{id}/spend` rejects NaN amounts with 400. Infinite amounts are accepted: an
  infinite commit or reservation trips the budget and kills the tree. Refusing them would let a
  runaway report unbounded spend without tripping anything.
- The store serves reads (every gate call, budget checks) through a second SQLite connection
  without the write lock, so a slow writer or an external lock cannot stall the gate.

### Server identity

- `GET /healthz?nonce=N[&run_id=R]` answers `{"ok": true, "proof": hex(HMAC-SHA256(admin token,
  "cutoff-healthz:" + N))}` plus `proof_run` (HMAC keyed by the hex sha256 of R's run token).
  Plain `GET /healthz` answers `{"ok": true}`.
- `cutoff.control.client.verify_server(url, token, run_id=None, timeout=2.0) -> bool` checks the
  proof and caches the result per process. When the server cannot prove it holds the token,
  `Client.up()` returns False with a warning, `Client.call` raises `UnverifiedServer` (a
  `ServerError`, status 401), and the token is never sent. Client responses are shape-checked
  (`ServerError` 502 otherwise).

### Kill path

- `POST /v1/resume` and `cutoff resume` lift a global halt and record it in the ledger.
  Halted runs stay halted.
- `kill --all` covers finished runs for revocation and probing but skips their halt targets.
- Runs are marked halted and halt files written before the kill lock is taken (`killer.mark`).
  For scope `all` the global halt is set before runs are collected, and runs registered while
  marking are collected again.
- Halt-file, database and ledger write failures never abort a kill. They go into the report's
  `errors` (exit 3), and a failed ledger append gives `"evidence": {"error": ...}`.
- A `kills` row with `"status": "started"` is saved after marking and replaced by the final
  report (`"status": "complete"`), so `status.last_kill.status` shows interrupted kills.
- Halts, secret lookups (5 s) and revocation groups run in separate pools with hard per-task
  deadlines (halts: halt timeout + 2 s). A task past its deadline is reported failed and
  abandoned.
- Revocations that fail with 429/5xx or a connection error (not a timeout) are retried up to 4
  times with backoff, honoring an adapter's `retryable`/`retry_after` attributes, within
  `CUTOFF_REVOKE_DEADLINE` (default 30 s).
- Concurrent budget trips of one tree start one kill.
- `killer.kill` takes `revoke_dry_run`, `record`, `kill_id`, `approved` and `on_event`.
  `POST /v1/kill` accepts `"revoke_dry_run"`, `"approved"` and, with `"dry_run": true`,
  `"record": false` (no evidence entry and no kill record; used for plans and `--dry-run`).
- Process halts also sweep every same-user process whose environment holds
  `CUTOFF_RUN_ID=<id>` for any run in the kill, keep tracking every process signalled (and its
  descendants) even after it leaves the tree, and re-sweep after SIGKILL until nothing is left
  or the deadline passes. Survivors make the halt fail. `grace_s` is capped at 10 s and at half
  the halt timeout. /proc snapshots are shared across parallel halts. A process that clears its
  environment and double-forks is not found (that needs cgroups).
- `cutoff kill` (and `drill --revoke` on runs) first asks the control plane for a plan
  (`dry_run`, `record: false`). When credentials would be revoked at non-loopback providers, it
  lists them on stderr and asks `[y]es / [h]alt only / [N]o` (Enter and EOF cancel). The kill
  then sends `approved`, the fingerprints in that plan. Immediately before dispatch, the kill
  path leaves every other credential in scope alone (no secret read, no provider call) and
  reports it `not_attempted` with the detail "not attempted: not in approved plan"; the CLI
  exits 3. `--yes` skips the question and authorizes the whole scope. Halt only, or no terminal
  to ask on, sends `revoke: false`: no provider calls, and exit 3 when credentials were in
  scope.
- `cutoff kill --dry-run` sends `record: false`: no evidence entry, no kill record, no halt
  flags or run changes, and no provider requests. The report says
  `Dry run: N runs in scope, ...` and `Plan prepared in N ms`, and has no evidence line.
- Kill and drill reports start with the outcome (`Kill complete.`, `Kill incomplete.`,
  `Halt complete. Revocation skipped.`, `Drill passed.` with counts of confirmed stop targets
  and credentials), then `Needs attention` (failed halts, failed revocations, unverified and
  not attempted credentials, manual steps with their URLs, errors), then the details.
  `Time to close` is printed only when every credential was confirmed closed; otherwise the
  line is `Elapsed`. The stand-in drill adds `Processes gone` and
  `Gate denied the sample tool call`.
- `cutoff runs` and kill reports escape control characters. `serve --port` must be in
  0..65535. `evidence show --last` must be >= 0 (0 shows all).

### Drills

- `POST /v1/drills` and `cutoff drill` stop the runs but make revocation a dry run that probes
  each credential once (`"revoke_dry_run": true` in the report), unless `"revoke": true` /
  `--revoke`. `"revoke": false` / `--no-revoke` skips revocation and probes. `cutoff drill`
  accepts a RUN_ID or `--all`, not both (exit 2).

### Evidence

- `evidence.head` is `{"seq", "hash", "sig"}`, signed with the ledger key over
  `"cutoff-head:" + canonical({"seq", "hash"})`. Verify fails on a missing or unsigned head; a
  head written by an older version is fixed by the next append.
- Verify fails when the ledger is missing or empty while a head exists, a signing key exists or
  a key is pinned. Otherwise an empty ledger exits 0 and prints "No evidence recorded. No
  signatures checked."; `--json` gives `"state": "empty"`, `"ok": true`, `"count": 0` and null
  key and head (`"state"` is `verified` or `failed` otherwise). A verified ledger prints
  `Verified N entries. Signing key: pinned|local <fingerprint>.` `--ledger` pointing at a
  directory or a missing file exits 2 for both `show` and `verify`, with nothing on stdout.
- `verify(path, pubkey, key_file, *, expect_seq=None, expect_hash=None)`. `VerifyResult` has
  `key_fingerprint` and `pinned`.
- `cutoff evidence verify` takes `--expect-seq/--expect-hash`, reads a pinned key from
  `--pubkey` or `CUTOFF_EVIDENCE_PUBKEY`, prints the key fingerprint and warns on stderr when it
  used the local key. Only an externally kept public key and head catch a same-user attacker
  who re-signs the whole ledger.
- `cutoff evidence show` prints a `revoke` entry as a summary line (receipt id, `closed=N/M`,
  manual/unproven/failed counts, ms) plus one line per credential with its state
  (`providers.cli.resource_state`).

### Revoke and probe

- `cutoff revoke --execute` revokes and proves. It runs `killer.revoke_and_prove(secrets, ctx=,
  provider_for=, probe_timeout=)`, which shares the kill path's grouping (one `revoke_batch`
  call for GitHub), retries, probe-until-rejected with backoff and deadlines, and returns
  `revokes`, `verification`, `resources` (the KillReport resource shape) and
  `time_to_close_ms`. `kill` uses the same closing and resource code.
- `--deadline SECONDS` (default 60) bounds the probing per credential.
- The CLI prints a receipt table (provider, fingerprint, kind, revoked, closed, time to close,
  manual steps, then what needs attention) and appends a signed `revoke` ledger entry whose
  payload is the receipt: `receipt_id` (`rev_...`), `started_at`, `deadline_s`, `revokes`,
  `verification`, `resources`, `time_to_close_ms`, `credentials` (fingerprint, places, finding
  ids). `--json` prints the payload plus `evidence` (`{"seq", "hash"}` or `{"error"}`).
- Exit codes: 0 all closed; 1 a revocation failed; 3 manual steps, revoked but not rejected
  before the deadline (unverified), or the ledger write failed. A dry run (no `--execute`)
  prints the plan only and writes nothing. `--execute` with no matching credentials writes
  nothing either; its `--json` output has the same keys as a receipt, with `receipt_id`,
  `started_at`, `time_to_close_ms` and `evidence` null and empty lists. Because
  `revoke --execute` writes the ledger, tests that run it set a temp `CUTOFF_HOME`.
- The human receipt starts with `Revoke complete.` or `Revoke incomplete.` and the count of
  credentials confirmed closed, then `Needs attention`, then the table (or, below 80 columns,
  one `STATE provider FINGERPRINT` line per credential with details indented).
- Confirmation for `--execute` goes to stderr: the selected count per provider, the number
  needing manual steps, and every fingerprint unless the plan on stdout already listed them all.
  It asks only when stdin and stderr are terminals; Enter, `n` and EOF print "Aborted. No
  credentials were revoked." and exit 2 with nothing on stdout. Without a terminal it exits 2
  with "Confirmation required. Review the plan, then pass --yes to run without a terminal."
  `--env-file -` with `--execute` needs `--yes` up front.
- `--home` must be a directory. `--from-scan` must hold a JSON object with a `findings` list (or
  an older bare list); a finding that is not an object, or a `secret` without a `fingerprint`
  string, is a usage error that names the finding index. A valid selection that matches
  nothing prints "No credentials matched these filters. No provider requests sent." and exits 0.
- `cutoff probe --live` prints `Checked N credentials: A accepted, R rejected, U unverified, C
  not checked` (zeros omitted) and labels each credential; `--json` adds `summary` (`checked`,
  `accepted`, `rejected`, `unverified`, `not_checked`, `no_response`). Exit 0 when every probe
  was accepted or rejected (or a dry run, or nothing matched), 3 when one was inconclusive or
  had no probe, 1 when a provider did not answer (takes precedence). Transport failures are
  marked on the result (`no_response`, set by `_common.probe_result`), not read from text.
- `cutoff revoke|probe --env-file PATH` (repeatable, `-` for stdin once, 1 MiB cap) reads a
  dotenv file with `cutoff.scan.parsers.parse_env`, classifies each value with
  `cutoff.secrets.classify(value, key)` and skips the rest. Skipped key names are listed on
  stderr; a key that itself classifies as a secret prints as `<redacted>`.
  `AWS_ACCESS_KEY_ID` is joined with the matching `*SECRET_ACCESS_KEY` (and `*SESSION_TOKEN`) as
  `AKID:SECRET[:TOKEN]` and fingerprinted by the key id. Places are
  `{"agent": "env-file", "path": "<file>:<line> <KEY>"}`; `--agent env` selects them as well as
  `--env` values. Helper:
  `providers.cli.env_file_secrets(text) -> (found, skipped)`.
- `--agent` must be a known agent (or `env`) and `--provider` a known provider. `--from-scan`,
  `--home` and `--env` are mutually exclusive, and `--env-file` excludes `--from-scan` and
  `--home`. Violations exit 2.
- Provider results built from an HTTP response carry the instance attributes `retryable`
  (408/425/429/5xx/529, no response, GitHub 403 with `x-ratelimit-remaining: 0`, AWS
  `Throttling` codes, Slack `ratelimited`/`internal_error`) and `retry_after` (seconds from
  `Retry-After` or `x-ratelimit-reset`, capped at 300). The detail says "(retryable, retry
  after Ns)". Read them with `cutoff.providers.retry_hint(result) -> RetryHint(retryable,
  after)`. `cutoff.providers.with_retry(call, attempts=3, budget=30)` retries a revoke or probe;
  `cutoff revoke --execute` and `cutoff probe --live` use it. `to_dict` does not serialize these
  attributes.
- `MockProvider` listens with a `SOMAXCONN` backlog and has
  `inject(method, path_part, status, times=1, retry_after=None)` to fail requests on purpose.

### Secrets and scanning

- `cutoff.secrets.resolve_ref` reads only regular files. Symlinks are resolved, then the target
  is `lstat`ed and opened `O_NONBLOCK|O_NOFOLLOW`. FIFOs, devices and sockets are refused.
  Whole-file reads stop at `MAX_REF_BYTES` (8 MiB), and `byte:OFF:LEN` refs read exactly that
  range with `pread` (at most `MAX_BYTE_REF_LEN`, 64 KiB). It returns None on failure;
  `resolve_ref_checked(ref)` raises `RefError` with the reason (paths and locators only, never
  values). `read_file_bounded(path, limit, offset, length)` is the shared reader.
- `scan(home=None, agents=None, deep=False, projects=None, deep_timeout=90, env=None,
  limits=None)`. `env` (a mapping such as `os.environ`) makes an explicit `home` honor
  `HERMES_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `COPILOT_HOME`,
  `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GH_CONFIG_DIR` and `OPENCODE_CONFIG` and include
  environment credentials, exactly like `home=None`. Without `env`, an explicit `home` ignores
  the process environment. `ScanReport.meta` holds scan metadata, including `env` (bool),
  `limits` and `skipped`.
- `cutoff.scan.ScanLimits`: `max_files` 5000 per listing (newest first), `max_walk_entries`
  200k, `max_config_bytes` 5 MiB, `always_file_bytes` 50 MiB, `always_seconds` 30 s for session
  logs read without `--deep`. Every cap that is hit adds an INFO finding with
  `locator="skipped:<what>"`, a `meta["skipped"]` entry and a "Not scanned (limits hit)" line at
  the top of the text and Markdown reports. Oversized configs are token-scanned (known prefixes,
  `file_text` byte refs) instead of dropped. `cutoff scan` flags: `--max-files`,
  `--max-config-mb`, `--always-timeout`. `--out` is always written 0600, and a bad path exits 2
  with a message.
- Plain scans do not list deep-only stores (Hermes logs/sessions/cache, OpenCode
  storage/log/tool-output, Claude Code projects, Codex sessions, Gemini tmp, Copilot
  command-history-state). Directory listings use `os.scandir` and never follow symlinked
  directories out of the scanned roots or into loops. A home with 10k files scans in seconds.
- AWS key ids inside presigned URLs (`X-Amz-Credential=`, `AWSAccessKeyId=`, `Credential=`) are
  not credentials. `find_in_text` skips them, `find_presigned(text)` lists them, and the scanner
  reports one INFO finding per file (`locator="presigned-urls"`, no `secret`, not revocable, not
  counted). A bare key id is still a credential.
- `find_in_text` and the deep scanner return non-overlapping matches (earliest start, then
  pattern order) in offset order; `xoxe.xoxp-...` is one `slack_other` token, and the `xoxe`
  pattern prefix is `xoxe`. `generic_secret` needs a value that does not read like an
  identifier (model ids, versions, keybindings, camelCase) unless the key is a password or
  secret field. Placeholder words make a value fake only when they stand alone. YAML aliases
  are walked once, non-string YAML keys resolve, and a UTF-8 BOM is ignored.
- OpenCode's background service registration `$XDG_STATE_HOME/opencode/service*.json` is
  scanned; its basic-auth password is an `opencode` credential, plus a MEDIUM finding. Claude
  Code honors `CLAUDE_CONFIG_DIR` when the environment is honored.

### Gate client and hooks

- Fail mode. With `CUTOFF_FAIL_MODE` unset, managed runs (`CUTOFF_RUN_ID` or `--run-id` set)
  fail closed and everything else fails open with a stderr warning. In closed mode an
  unreachable or untrusted server, timeouts, any non-200 answer (401/403/5xx) and malformed
  answers deny. `client.fail_mode(managed=None)`.
- Tool args over about 1 MiB, or any call answered 413, are sent truncated: strings are cut so
  the encoded args fit 64 KiB, and keys such as `command`/`filePath` survive. A connection error
  gets one retry.
- The integrations client sends a token only after `verify_server` succeeds. A failed check
  never sends the token and counts as "control plane not trusted". `cutoff run`, `cutoff gate`
  and `cutoff spend` all go through it.
- `cutoff gate` checks halt files before reading stdin and never crashes. Payloads are read up
  to 64 MiB, nesting deeper than 64 levels is replaced by a placeholder (`payloads.MAX_DEPTH`),
  `RecursionError`/`MemoryError` become `PayloadError`, and any internal error denies when a halt
  applies, else follows the fail mode. Halt files are read from `$CUTOFF_HALT_DIR` (default
  `$CUTOFF_HOME`, then `~/.cutoff`) without creating anything. A halt file that exists but
  cannot be read counts as a halt. Reading a run halt never creates `halted.d`
  (`haltfiles.run_path(run_id, create=True)` creates it, `haltfiles.valid_run_id` checks ids).
- The OpenCode plugin and the Copilot, Claude Code and Hermes hook commands check halt files
  (global, run, ancestors) in JS or POSIX sh before starting Python, and deny a managed run when
  the gate cannot start or exits other than 0/2 (`hooks.guarded_command`).
- Installed hooks pin a stable `cutoff` from PATH as an absolute path, else the current
  interpreter, and `hooks install` warns when that path is a uv/uvx/pipx cache or temp dir
  (`hooks.default_gate_base`, `hooks.is_ephemeral`). Installing into your home directory follows
  `XDG_CONFIG_HOME`, `HERMES_HOME`, `COPILOT_HOME` and `CLAUDE_CONFIG_DIR`.
- A Hermes `config.yaml` without a `hooks` key is appended to as text, so comments survive. A
  non-list `hooks.pre_tool_call` or invalid JSON/YAML is refused with exit 2
  (`hooks.InstallError`). Reinstalling Claude Code replaces older Cutoff hook commands.
  `hooks test` defaults to `CUTOFF_FAIL_MODE=closed`, so an unreachable control plane shows as
  deny.
- Hermes `ask` is rendered as `{"action": "block"}` (exit 2), because Hermes approves `approve`
  directives by itself under approvals mode off, yolo and unattended turns.
  `CUTOFF_HERMES_ASK=approve` restores the escalation, except when the hook sees
  `HERMES_YOLO_MODE` or `approvals.mode: off`. An allowed OpenCode reply carries no "needs
  approval" reason.
- Gate answers for rule matches carry `"rule_decision"` (the rule's own `"ask"`/`"deny"`) so
  integrations can tell a hard deny from an ask turned into a deny.
- The gate client denies edit/write-style tool calls (`write`, `edit`, `patch`, `apply_patch`,
  `Write`, `Edit`, `MultiEdit`, `create`, `write_file`, ...) whose target paths (path keys,
  `edits[]`, `*** Add/Update/Delete File:` and diff headers) fall in `.opencode/`,
  `opencode/plugin(s)/`, `.copilot/hooks/`, `.github/hooks/`, `.claude/hooks/`,
  `.hermes/agent-hooks/`, `shell-hooks-allowlist.json`, `.cutoff/`, `halted.d/` or the halt dir,
  and full rewrites or hook/plugin edits of `opencode.json(c)`, `.hermes/config.yaml` and
  `.claude/settings(.local).json` (rule `hook_tamper`, `integrations.tamper`). Every target path
  also goes through `cutoff.rules.evaluate_path_write`, and a `deny` match there is final, so
  any write to those config files is denied. Shell commands are left to `cutoff.rules`.

### cutoff run and cutoff spend

- `cutoff run` does not pass `CUTOFF_HOME` to the agent (it is unset in the child). The child
  gets `CUTOFF_URL`, `CUTOFF_RUN_ID`, `CUTOFF_RUN_ANCESTORS`, `CUTOFF_TOKEN` (the run token),
  `CUTOFF_AGENT`, `CUTOFF_HALT_DIR` and `PWD` (set to its working directory).
- It warns when the runner's own environment holds a non-run `CUTOFF_TOKEN`, since the child
  could read it through /proc.
- The default label is the program name plus a redacted argv (`runner.redacted_argv`).
- Without `--home` it scans with `home=None`, so agent home variables are honored.
  `--from-scan` with a missing file exits 2. Unknown `--agent` names warn and attach nothing.
- For OpenCode 2.x it inserts `--standalone` (after `run`, or after the program name) unless
  `--standalone` or `--server` is given, so tools run in the gated process instead of a shared
  background service.
- When a halt file for the run, an ancestor or the global halt exists after the child exits,
  `cutoff run` exits 126 with one stderr line:
  `cutoff run: halted by Cutoff: <reason> (run <id> | global halt, <kill_id>)`
  (`client.halt_record(chain)`; `halt_file_reason` uses it). Otherwise it returns the child's
  code or 128+signal. This is documented in `cutoff --help` and `cutoff run --help`.
- `cutoff spend --usd X [--commit|--reserve|--release] [--run-id R] [--quiet]` calls
  `POST /v1/runs/{id}/spend`. Exit 0 accepted, 3 refused or killed, 1 no answer, 2 usage. The
  OpenCode plugin reports model cost through it under `cutoff run` (V1 `message.updated`
  assistant `cost`; V2 `session.step.ended`, `session.step.failed`, `session.usage.recorded`)
  as deltas per message, and waits up to 5 s for pending reports before the next tool call.
  The Hermes, Copilot CLI and Claude Code hooks do not meter spend.

### Rules

- `cutoff.rules` is a package (`src/cutoff/rules/`): `lexer.py` (quote-aware shell lexer),
  `shell.py` (unwrapping and recursion), `commands.py`, `sql.py`, `api.py`, `code.py`,
  `paths.py`, `writes.py`. It exports `evaluate`, `RuleMatch`, `normalize_tool`, `shell_match`,
  `sql_match`, `MAX_INPUT` and `evaluate_path_write`.
- `RuleMatch` has `decision: str = "ask"`. The `hook_tamper` rule (severity `critical`) sets
  `decision="deny"`. It covers writes, moves, deletes, chmods, links and truncates of
  `.opencode/`, `opencode.json(c)`, `~/.config/opencode/plugin(s)/` and its `package.json`,
  `~/.hermes/{config.yaml,hooks,agent-hooks}`, `shell-hooks-allowlist.json`,
  `~/.copilot/hooks`, `.github/hooks`, `.claude/settings*.json`, `.claude/hooks`, `.cutoff/`,
  `$CUTOFF_HOME` (by name and by the value of the env var), `halted.d` and `cutoff.db`. It
  catches redirections, tee, `sed/perl -i`, cp/ln/install destinations, mv/rm/chmod/truncate
  args, `python -c`/`node -e` code that writes such a path, write/edit tools and patch headers.
  The gate honors `RuleMatch.decision`.
- `evaluate_path_write(path: str) -> RuleMatch | None` is the rule for writing to one file
  path: `hook_tamper` (deny), `ssh_write` (ask) or None.
- Shell rules unwrap `bash/sh -c` with any option cluster (`-lc`, `-ec`, `-o x -c`, `--`),
  stdin shells (`| sh`, `-s`, heredocs, `< <(...)`), `eval`, `source <(...)`, `env -S`,
  `sudo/doas/env/nice/ionice/chrt/taskset/timeout/stdbuf/setsid/busybox/flock/xargs/watch/su
  -c/ssh host/docker exec/kubectl exec/npx/railway run/doppler run/heroku run/...`,
  `if/for/while/case` bodies, `{ }`, `( )`, `!`, `$( )`, backticks, functions, `trap`,
  `alias`, `find -exec/-execdir/-delete`, `python -c`, `node -e`, `perl -e`, simple variable
  indirection (`a=rm; $a ...`), `$'\x72m'`, and base64/xxd-decoded pipelines. Argv-list
  commands (`{"command": ["rm","-rf","/"]}`, key `argv`) are checked as one command.
- Further rules: raw provider API calls (curl/wget/httpie/xh/Invoke-RestMethod, Python/Node
  code) sending DELETE to Railway, Supabase, Fly, Render, Vercel, Netlify, Heroku,
  DigitalOcean, Neon, PlanetScale, GitHub, Cloudflare and others (`api_delete`); GraphQL
  mutations such as `volumeDelete`/`projectDelete`/`serviceDelete`/`environmentDelete`
  (`api_graphql_delete`); `gh repo delete`, `gh api -X DELETE`; `aws ... delete-*|terminate-*`;
  `az`/`doctl`/`neonctl`/`pscale`/`wrangler`/`firebase`/`hcloud`/... deletes; `docker compose
  down -v`; `kubectl delete pvc/pv/crd`; `prisma migrate reset`, `rails db:drop`,
  `manage.py flush` (`db_reset`); `redis-cli FLUSHALL`; MongoDB `dropDatabase()`; `UPDATE`
  without WHERE (medium); `find -delete` without a filter; `shutil.rmtree` and friends in code.
- SQL rules run on SQL client commands only (`psql`, `mysql`, `sqlite3`, `mongosh`,
  `redis-cli`, `wrangler d1 execute`, ... plus heredocs and `echo ... | psql`), not on any shell
  text, so `echo "DROP TABLE"` and commit messages pass. SQL comments and string literals are
  stripped first; a tautological `WHERE 1=1` counts as no WHERE.
- Allowed on purpose: `rm -rf` of build output and dependency dirs (`./build`, `node_modules`,
  `dist`, `.venv`, `__pycache__`, `*.egg-info`, ...) and of `$(mktemp)` dirs, and
  `git push --force-with-lease` to an explicit non-shared branch. `rm -r` without `-f` matches on
  `/`, top-level dirs and home dirs.
- Limits. Command text over `MAX_INPUT` (64 KiB per tool call) returns `too_long` (medium).
  More than 2000 commands, nesting deeper than 8, more than 128 KiB lexed across nesting levels,
  or 0.5 s of work returns `too_complex` (medium). Both are asks, never an unchecked allow. A
  1 MB command returns in under 1 ms.
- The evasion corpus in `tests/data/rule_corpus.py` must match in full; `tests/test_rules.py`
  enforces it.

### Packaging

- The distribution is `cutoff-cli` (`cutoff` on PyPI is an unrelated project). The import
  package and the `cutoff` command are `cutoff` (`[tool.uv.build-backend] module-name =
  "cutoff"`).

### Terminal output

- Output is plain text: no color, cursor movement or carriage returns, so `NO_COLOR`,
  `TERM=dumb` and pipes need nothing special. `--json` keeps one JSON document on stdout;
  prompts, plans awaiting confirmation, progress and warnings go to stderr.
- Width comes from `$COLUMNS`, else the terminal, else 80 for pipes and files. Below 80
  columns reports are fitted line by line: long lines wrap under their indentation and long
  paths are shortened in the middle, keeping at least the last 24 cells. Width is counted in
  display cells, and wide CJK characters and combining marks are never split. Fingerprints
  are never shortened. `--details` wraps instead of shortening.
- On a terminal, lists longer than 50 rows (scan findings, revoke plans, probe results, kill
  credentials) show counts and the first 10 rows, then `Showing 10 of N. Use --details for all
  rows.` Pipes, files and `--json` always get every row.
- Long waits (`probe --live`, `revoke --execute`, `kill`, `drill`) print a start line on stderr
  when it is a terminal, a status line when counts change (not before 1 s, at most once a
  second) and `Still waiting: N s elapsed.` after 10 s without output (at most every 10 s).
  Work runs on daemon threads, so Ctrl-C returns at once: a live probe exits 130 within about
  250 ms even when a request is stalled, and a revoke interrupted after sending says some
  requests may already have reached providers.
- Number flags (`--timeout`, `--deadline`, `--deep-timeout`, `--max-config-mb`,
  `--always-timeout`, `--max-files`, `gate --timeout`) must be finite and positive
  (`--always-timeout 0` skips session logs) and exit 2 with an argparse message otherwise.
- A closed stdout (for example `| head`) exits 141 without a traceback. `cutoff` with no
  arguments prints a three-line usage on stderr and exits 2. `cutoff gate` with a terminal on
  stdin prints usage and exits 2 instead of waiting for a payload. `cutoff spend` on an
  unknown run exits 2 and points at `cutoff runs`; `--quiet` hides accepted answers only.
