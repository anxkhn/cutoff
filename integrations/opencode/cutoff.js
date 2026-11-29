// Cutoff gate plugin for OpenCode.
//
// Before every tool call it checks the halt files itself (global, this run, every ancestor),
// then runs `cutoff gate --agent opencode`, which asks the Cutoff control plane whether the call
// may run (run halted, budget exhausted, destructive operation). A denied call is rejected by
// throwing, which OpenCode turns into a failed tool call. When the gate cannot run, a managed
// run (CUTOFF_RUN_ID set) is denied; set CUTOFF_FAIL_MODE=open or closed to override.
//
// Under `cutoff run` it also reports model spend: after each assistant step it runs
// `cutoff spend --usd <delta>` with the cost OpenCode recorded. That posts
// {"commit_usd": delta} to POST /v1/runs/{CUTOFF_RUN_ID}/spend after checking the server's
// identity, so run budgets trip and the next tool call is denied.
//
// Hook contracts, verified 2026-11-28:
// - OpenCode 2.x: default export {id, setup(ctx)}; ctx.tool.hook("execute.before", cb) gets
//   {tool, sessionID, agent, messageID, id, input}; a throw rejects that one call.
//   opencode@dev packages/plugin/src/promise/tool.ts (ToolHooks),
//   packages/plugin/src/promise/adapter.ts (adaptToolHook, toolError),
//   services/site/src/docs/content/build/plugins/migrate-v1.mdx ("Support V1 and V2 from one package").
//   Spend: ctx.event.subscribe({types}) yields "session.step.ended" / "session.step.failed"
//   {data: {assistantMessageID, cost}} and "session.usage.recorded" {id, data: {cost}}.
//   packages/plugin/src/promise/event.ts, packages/schema/src/session-event.ts (Step.Ended,
//   UsageRecorded).
// - OpenCode 1.18.29+: server() returns {"tool.execute.before"(input {tool, sessionID, callID},
//   output {args})}; throw to block. services/site/src/docs/v1/content/plugins.mdx (".env
//   protection"), @opencode-ai/plugin 1.18.34 dist/index.d.ts (Hooks). Spend: the `event` hook
//   gets "message.updated" with properties.info {id, role: "assistant", cost} (cost is the
//   message total so far). packages/schema/src/v1/session.ts (Assistant, MessageUpdated).
// Install: ~/.config/opencode/plugins/cutoff.js (global) or .opencode/plugins/cutoff.js.
import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"

const DEFAULT_GATE_CMD = ["cutoff", "gate", "--agent", "opencode"] // cutoff:gate-cmd
const TIMEOUT_MS = 15000
const SPEND_WAIT_MS = 5000
const RUN_ID = /^[A-Za-z0-9_.-]{1,128}$/

function gateCommand() {
  const raw = process.env.CUTOFF_GATE_CMD
  if (raw) {
    try {
      const value = JSON.parse(raw)
      if (Array.isArray(value) && value.length > 0) return value.map(String)
    } catch {}
  }
  return DEFAULT_GATE_CMD
}

function cutoffCommand(sub, extra) {
  const cmd = gateCommand()
  const i = cmd.indexOf("gate")
  return [...(i > 0 ? cmd.slice(0, i) : ["cutoff"]), sub, ...extra]
}

function failClosed() {
  const mode = (process.env.CUTOFF_FAIL_MODE || "").trim().toLowerCase()
  if (mode === "open") return false
  if (mode === "") return Boolean(process.env.CUTOFF_RUN_ID)
  return true
}

function runChain() {
  const ids = [process.env.CUTOFF_RUN_ID || "", ...(process.env.CUTOFF_RUN_ANCESTORS || "").split(":")]
  return ids.filter((id, i) => RUN_ID.test(id) && id !== "." && id !== ".." && ids.indexOf(id) === i)
}

function haltReason() {
  const dir = process.env.CUTOFF_HALT_DIR || process.env.CUTOFF_HOME || join(homedir(), ".cutoff")
  try {
    if (existsSync(join(dir, "halted"))) return "Cutoff: global halt"
    for (const id of runChain()) {
      if (existsSync(join(dir, "halted.d", id))) return `Cutoff: run ${id} halted`
    }
  } catch {}
  return null
}

function runCutoff(argv, input) {
  return new Promise((resolve) => {
    const [cmd, ...args] = argv
    let out = ""
    let err = ""
    let settled = false
    let timer
    const finish = (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ code, out, err })
    }
    let child
    try {
      child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] })
    } catch (e) {
      err = String(e)
      return finish(-1)
    }
    timer = setTimeout(() => {
      err = `cutoff ${args[0] || ""} timed out`
      child.kill("SIGKILL")
      finish(-1)
    }, TIMEOUT_MS)
    child.stdout.on("data", (d) => (out += d))
    child.stderr.on("data", (d) => (err += d))
    child.on("error", (e) => {
      err = String(e)
      finish(-1)
    })
    child.on("close", (code) => finish(code ?? -1))
    child.stdin.on("error", () => {})
    child.stdin.end(input)
  })
}

const reported = new Map()
let pendingSpend = Promise.resolve()

function reportCost(key, cost) {
  if (!process.env.CUTOFF_RUN_ID) return
  if (typeof cost !== "number" || !Number.isFinite(cost) || cost <= 0) return
  const delta = cost - (reported.get(key) || 0)
  if (delta <= 1e-9) return
  reported.set(key, cost)
  const argv = cutoffCommand("spend", ["--usd", delta.toFixed(9), "--quiet"])
  pendingSpend = pendingSpend
    .then(() => runCutoff(argv, ""))
    .then((r) => {
      if (r.code !== 0 && r.code !== 3) console.warn(`cutoff: spend not recorded (${r.err.trim().slice(0, 200)})`)
    })
    .catch(() => {})
}

async function check(payload) {
  // Let spend from the last step land first, so an exhausted budget denies this call.
  await Promise.race([pendingSpend, new Promise((r) => setTimeout(r, SPEND_WAIT_MS).unref?.())])
  const halted = haltReason()
  if (halted) throw new Error(halted)
  let input
  try {
    input = JSON.stringify(payload)
  } catch {
    input = null
  }
  const result = input === null ? { code: -1, out: "", err: "cannot encode tool call" } : await runGate(input)
  if (result.code === 0) return
  let verdict = null
  try {
    verdict = JSON.parse(result.out.trim())
  } catch {}
  if (result.code === 2) {
    throw new Error(verdict?.reason || "Cutoff: tool call denied")
  }
  if (failClosed()) {
    throw new Error(`Cutoff: gate unavailable, failing closed (${result.err.trim().slice(0, 200)})`)
  }
  console.warn(`cutoff: gate unavailable, allowing (${result.err.trim().slice(0, 200)})`)
}

function runGate(input) {
  return runCutoff(gateCommand(), input)
}

async function watchSpend(events) {
  const types = ["session.step.ended", "session.step.failed", "session.usage.recorded"]
  for await (const event of events.subscribe({ types })) {
    const data = event?.data || {}
    if (event.type === "session.usage.recorded") reportCost(`usage:${event.id}`, data.cost)
    else if (types.includes(event.type)) reportCost(`step:${data.assistantMessageID}`, data.cost)
  }
}

const CutoffPlugin = {
  id: "cutoff.gate",
  async setup(ctx) {
    if (process.env.CUTOFF_RUN_ID && typeof ctx.event?.subscribe === "function") {
      watchSpend(ctx.event).catch(() => {})
    }
    await ctx.tool.hook("execute.before", async (event) => {
      await check({
        tool: event.tool,
        sessionID: event.sessionID,
        callID: event.id,
        agent: event.agent,
        args: event.input,
      })
    })
  },
  async server() {
    return {
      "tool.execute.before": async (input, output) => {
        await check({
          tool: input.tool,
          sessionID: input.sessionID,
          callID: input.callID,
          args: output.args,
        })
      },
      event: async ({ event }) => {
        const info = event?.type === "message.updated" ? event.properties?.info : null
        if (info?.role === "assistant") reportCost(`message:${info.id}`, info.cost)
      },
    }
  },
}

export default CutoffPlugin
