import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from cutoff.integrations import emulate, hooks, payloads
from tests.test_integrations_gate_run import TOKEN, Stub

REPO = Path(__file__).resolve().parents[1]


def test_shipped_files_match_renderers():
    assert (REPO / "integrations/opencode/cutoff.js").read_text() == hooks.render_opencode_plugin()
    assert (REPO / "integrations/hermes/cutoff-gate.sh").read_text() == hooks.render_hermes_script()
    assert (REPO / "integrations/copilot/hooks.json").read_text() == hooks.render_copilot_hooks()
    assert (
        REPO / "integrations/claude-code/settings.json"
    ).read_text() == hooks.render_claude_settings()
    assert os.access(REPO / "integrations/hermes/cutoff-gate.sh", os.X_OK)


def test_opencode_plugin_gate_command_is_substituted():
    js = hooks.render_opencode_plugin(
        ["/opt/py", "-m", "cutoff.cli", "gate", "--agent", "opencode"]
    )
    assert 'const DEFAULT_GATE_CMD = ["/opt/py", "-m", "cutoff.cli"' in js
    assert js.count(hooks.GATE_CMD_MARKER) == 1


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def _cli(*args, env=None):
    return subprocess.run(
        [sys.executable, "-m", "cutoff.cli", *args],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, **(env or {})},
    )


def test_install_refuses_real_home_without_yes(fake_home):
    assert hooks.is_real_home(fake_home)
    r = _cli("hooks", "install", "--agent", "copilot", "--home", str(fake_home))
    assert r.returncode == 2 and "--yes" in r.stderr
    assert not (fake_home / ".copilot").exists()
    r = _cli("hooks", "install", "--agent", "copilot", "--home", str(fake_home), "--yes")
    assert r.returncode == 0
    assert (fake_home / ".copilot/hooks/cutoff.json").exists()


def test_install_without_home_only_prints(fake_home):
    r = _cli("hooks", "install", "--agent", "all")
    assert r.returncode == 0
    assert "cutoff.js" in r.stdout and "preToolUse" in r.stdout
    assert list(fake_home.iterdir()) == []


def test_print_mode_does_not_dump_existing_config(tmp_path):
    home = tmp_path / "h"
    (home / ".hermes").mkdir(parents=True)
    (home / ".hermes/config.yaml").write_text(
        "telegram:\n  bot_token: 123456789:CANARYnotarealtokenvalue0000000000\n"
    )
    r = _cli("hooks", "install", "--agent", "hermes", "--home", str(home), "--print")
    assert "CANARY" not in r.stdout
    assert "pre_tool_call" in r.stdout


def test_install_all_agents(tmp_path):
    home = tmp_path / "agents"
    r = _cli("hooks", "install", "--agent", "all", "--home", str(home), "--trust")
    assert r.returncode == 0, r.stderr
    plugin = home / ".config/opencode/plugins/cutoff.js"
    assert hooks.default_gate_base()[0][0] in plugin.read_text()
    script = home / ".hermes/agent-hooks/cutoff-gate.sh"
    assert script.stat().st_mode & stat.S_IXUSR
    cfg = yaml.safe_load((home / ".hermes/config.yaml").read_text())
    (entry,) = cfg["hooks"]["pre_tool_call"]
    assert entry == {"command": str(script), "timeout": 15, "fail_closed": True}
    allow = json.loads((home / ".hermes/shell-hooks-allowlist.json").read_text())
    assert [(a["event"], a["command"]) for a in allow["approvals"]] == [
        ("pre_tool_call", str(script))
    ]
    copilot = json.loads((home / ".copilot/hooks/cutoff.json").read_text())
    (h,) = copilot["hooks"]["preToolUse"]
    assert copilot["version"] == 1 and h["type"] == "command"
    assert "gate --agent copilot;" in h["bash"] and "halted" in h["bash"]
    claude = json.loads((home / ".claude/settings.json").read_text())
    (group,) = claude["hooks"]["PreToolUse"]
    assert group["matcher"] == "*" and group["hooks"][0]["type"] == "command"


def test_install_merges_and_is_idempotent(tmp_path):
    home = tmp_path / "h"
    (home / ".hermes").mkdir(parents=True)
    (home / ".hermes/config.yaml").write_text(
        "model:\n  default: x\nhooks:\n  post_tool_call:\n  - command: /bin/true\n"
        "  pre_tool_call:\n  - command: /usr/local/bin/other\n"
    )
    (home / ".hermes/config.yaml").chmod(0o640)
    (home / ".claude").mkdir()
    (home / ".claude/settings.json").write_text(
        json.dumps(
            {
                "model": "opus",
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}
                    ]
                },
            }
        )
    )
    for _ in range(2):
        assert (
            _cli(
                "hooks",
                "install",
                "--agent",
                "hermes",
                "--agent",
                "claude-code",
                "--home",
                str(home),
            ).returncode
            == 0
        )
    cfg = yaml.safe_load((home / ".hermes/config.yaml").read_text())
    assert cfg["model"] == {"default": "x"}
    assert cfg["hooks"]["post_tool_call"] == [{"command": "/bin/true"}]
    assert [e["command"] for e in cfg["hooks"]["pre_tool_call"]] == [
        "/usr/local/bin/other",
        str(home / ".hermes/agent-hooks/cutoff-gate.sh"),
    ]
    assert (home / ".hermes/config.yaml").stat().st_mode & 0o777 == 0o640
    assert list((home / ".hermes").glob("config.yaml.bak-cutoff-*"))
    claude = json.loads((home / ".claude/settings.json").read_text())
    assert claude["model"] == "opus"
    commands = [h["command"] for g in claude["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert commands[0] == "x" and len(commands) == 2


@pytest.fixture
def gated_home(tmp_path, monkeypatch):
    s = Stub()
    monkeypatch.setenv("CUTOFF_URL", s.url)
    monkeypatch.setenv("CUTOFF_TOKEN", TOKEN)
    monkeypatch.setenv("CUTOFF_HOME", str(tmp_path / "cutoff-home"))
    monkeypatch.delenv("CUTOFF_RUN_ID", raising=False)
    monkeypatch.delenv("CUTOFF_FAIL_MODE", raising=False)
    monkeypatch.delenv("CUTOFF_HERMES_ASK", raising=False)
    home = tmp_path / "agents"
    for agent in payloads.AGENTS:
        hooks.apply(hooks.plan_install(agent, home))
    yield home, s
    s.close()


NATIVE = [a for a in payloads.AGENTS if a != "opencode"]


@pytest.mark.parametrize("agent", NATIVE)
def test_installed_hook_allows_and_denies_like_the_agent(gated_home, agent):
    home, stub = gated_home
    payload = payloads.sample_payload(agent, "git push --force")
    assert emulate.invoke(agent, home, payload).decision == "allow"
    stub.gate_answer = {"decision": "ask", "reason": "force push", "rule": "git_force_push"}
    v = emulate.invoke(agent, home, payload)
    assert v.decision == ("deny" if agent == "hermes" else "ask") and "force push" in v.reason
    stub.gate_answer = {"decision": "deny", "reason": "run halted", "rule": "halt"}
    v = emulate.invoke(agent, home, payload)
    assert v.decision == "deny" and "run halted" in v.reason
    assert [r[1] for r in stub.requests] == ["/v1/gate"] * 3


@pytest.mark.parametrize("agent", NATIVE)
def test_installed_hook_denies_on_halt_file_with_server_down(gated_home, agent, monkeypatch):
    home, stub = gated_home
    monkeypatch.setenv("CUTOFF_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_x")
    payload = payloads.sample_payload(agent)
    v = emulate.invoke(agent, home, payload)
    assert v.decision == "deny" and "unreachable" in v.reason  # managed runs fail closed
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    assert emulate.invoke(agent, home, payload).decision == "allow"
    halted = Path(os.environ["CUTOFF_HOME"]) / "halted.d"
    halted.mkdir(parents=True, exist_ok=True)
    (halted / "run_x").write_text("")
    v = emulate.invoke(agent, home, payload)
    assert v.decision == "deny" and "run_x" in v.reason


@pytest.mark.skipif(emulate.node_binary() is None, reason="node is not installed")
@pytest.mark.parametrize("mode", ["v1", "v2"])
def test_opencode_plugin_blocks_by_throwing(gated_home, mode):
    home, stub = gated_home
    payload = payloads.sample_payload("opencode", "rm -rf /srv")
    assert emulate.invoke_opencode(home, payload, mode).decision == "allow"
    stub.gate_answer = {"decision": "deny", "reason": "budget exhausted", "rule": "budget"}
    v = emulate.invoke_opencode(home, payload, mode)
    assert v.decision == "deny" and "budget exhausted" in v.reason
    stub.gate_answer = {"decision": "ask", "reason": "destructive"}
    assert emulate.invoke_opencode(home, payload, mode).decision == "deny"
    (_, _, body) = stub.requests[-1]
    assert body["agent"] == "opencode" and body["tool"] == "bash"
    assert body["args"]["command"] == "rm -rf /srv" and body["session_id"] == "ses_cutoff_demo"


@pytest.mark.skipif(emulate.node_binary() is None, reason="node is not installed")
def test_opencode_plugin_fail_mode_when_gate_cannot_run(gated_home, monkeypatch):
    home, _ = gated_home
    monkeypatch.setenv("CUTOFF_GATE_CMD", json.dumps(["/nonexistent/cutoff"]))
    payload = payloads.sample_payload("opencode")
    assert emulate.invoke_opencode(home, payload, "v2").decision == "allow"
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "closed")
    assert emulate.invoke_opencode(home, payload, "v2").decision == "deny"


def test_hooks_test_cli(gated_home):
    home, stub = gated_home
    r = _cli("hooks", "test", "--agent", "copilot", "--home", str(home))
    assert r.returncode == 0 and json.loads(r.stdout)["decision"] == "allow"
    stub.gate_answer = {"decision": "deny", "reason": "halted"}
    r = _cli("hooks", "test", "--agent", "copilot", "--home", str(home), "--run-id", "run_1")
    assert r.returncode == 3 and json.loads(r.stdout)["decision"] == "deny"
    assert stub.requests[-1][2]["run_id"] == "run_1"
    r = _cli("hooks", "test", "--agent", "hermes", "--home", str(home / "missing"))
    assert r.returncode == 1


def test_hermes_hook_fails_closed_when_gate_is_broken(tmp_path):
    home = tmp_path / "h"
    hooks.apply(hooks.plan_install("hermes", home, gate_cmd=["/nonexistent/cutoff"]))
    v = emulate.invoke("hermes", home, payloads.sample_payload("hermes"))
    assert v.decision == "deny"


GONE = ["/nonexistent/venv/bin/python", "-m", "cutoff.cli"]


@pytest.mark.parametrize("agent", NATIVE)
def test_shell_guard_without_python(tmp_path, monkeypatch, agent):
    """The hook command checks halt files itself and denies a managed run when the gate
    interpreter is gone; an unmanaged session keeps the agent's own error handling."""
    home = tmp_path / "h"
    halts = tmp_path / "halts"
    hooks.apply(hooks.plan_install(agent, home, gate_cmd=GONE))
    for k in ("CUTOFF_RUN_ID", "CUTOFF_RUN_ANCESTORS", "CUTOFF_FAIL_MODE", "CUTOFF_HOME"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CUTOFF_HALT_DIR", str(halts))
    payload = payloads.sample_payload(agent)
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_m")
    v = emulate.invoke(agent, home, payload)
    assert v.decision == "deny" and "gate failed" in v.reason
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    if agent == "claude-code":  # Hermes (fail_closed) and Copilot deny on any hook error
        assert emulate.invoke(agent, home, payload).decision == "allow"
    (halts / "halted.d").mkdir(parents=True)
    (halts / "halted.d" / "run_p").write_text("")
    monkeypatch.setenv("CUTOFF_RUN_ANCESTORS", "run_p")
    v = emulate.invoke(agent, home, payload)
    assert v.decision == "deny" and "run_p halted" in v.reason


def test_default_gate_base_prefers_a_stable_cutoff(tmp_path, monkeypatch):
    stable = tmp_path / "bin"
    stable.mkdir()
    exe = stable / "cutoff"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    cache = tmp_path / "cache"
    monkeypatch.setattr(hooks, "_ephemeral_roots", lambda: [cache])
    cached = cache / "archive-v0" / "x" / "bin"
    cached.mkdir(parents=True)
    (cached / "cutoff").write_text("#!/bin/sh\n")
    (cached / "cutoff").chmod(0o755)
    monkeypatch.setenv("PATH", f"{cached}{os.pathsep}{stable}")
    assert hooks.default_gate_base() == ([str(exe)], None)
    assert hooks.is_ephemeral(cached / "cutoff") and not hooks.is_ephemeral(exe)
    monkeypatch.setenv("PATH", str(cached))
    monkeypatch.setattr(sys, "executable", str(cached / "python"))
    base, warning = hooks.default_gate_base()
    assert base[0] == str(cached / "python") and "temporary" in warning


def test_hermes_install_keeps_comments_and_refuses_odd_shapes(tmp_path):
    home = tmp_path / "h"
    cfg = home / ".hermes/config.yaml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("# my settings\nmodel:\n  default: x  # pinned\n")
    hooks.apply(hooks.plan_install("hermes", home))
    text = cfg.read_text()
    assert "# my settings" in text and "# pinned" in text
    assert yaml.safe_load(text)["hooks"]["pre_tool_call"][0]["fail_closed"] is True
    cfg.write_text("hooks:\n  pre_tool_call: /bin/true\n")
    with pytest.raises(hooks.InstallError):
        hooks.plan_install("hermes", home)
    cfg.write_text("hooks: [\n")
    r = _cli("hooks", "install", "--agent", "hermes", "--home", str(home))
    assert r.returncode == 2 and "not valid YAML" in r.stderr and "Traceback" not in r.stderr


def test_install_into_real_home_follows_agent_home_variables(fake_home, tmp_path, monkeypatch):
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "cop"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "her"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "cla"))
    r = _cli("hooks", "install", "--agent", "all", "--home", str(fake_home), "--yes")
    assert r.returncode == 0, r.stderr
    for p in ("cop/hooks/cutoff.json", "her/config.yaml", "xdg/opencode/plugins/cutoff.js",
              "cla/settings.json"):  # fmt: skip
        assert (tmp_path / p).exists(), p
    assert list(fake_home.iterdir()) == []
    other = tmp_path / "fixture-home"
    hooks.apply(hooks.plan_install("copilot", other))
    assert (other / ".copilot/hooks/cutoff.json").exists()


def test_claude_reinstall_replaces_the_old_cutoff_hook(tmp_path):
    home = tmp_path / "h"
    (home / ".claude").mkdir(parents=True)
    old = {"type": "command", "command": "/old/py -m cutoff.cli gate --agent claude-code"}
    (home / ".claude/settings.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [old]}]}})
    )
    hooks.apply(hooks.plan_install("claude-code", home))
    data = json.loads((home / ".claude/settings.json").read_text())
    (group,) = data["hooks"]["PreToolUse"]
    (h,) = group["hooks"]
    assert "/old/py" not in h["command"] and "halted" in h["command"]


_SPEND_HARNESS = r"""
import { pathToFileURL } from "node:url"
const [plugin, mode] = process.argv.slice(1)
const def = (await import(pathToFileURL(plugin).href)).default
const call = { tool: "bash", sessionID: "s", callID: "c", args: { command: "ls" } }
let out = "allow"
try {
  if (mode === "v1") {
    const hooks = await def.server({})
    const info = (id, cost) => ({ type: "message.updated",
      properties: { info: { id, role: "assistant", cost } } })
    await hooks.event({ event: info("m1", 0.5) })
    await hooks.event({ event: info("m1", 0.75) })
    await hooks.event({ event: info("m1", 0.75) })
    const user = { type: "message.updated", properties: { info: { id: "u", role: "user" } } }
    await hooks.event({ event: user })
    await hooks["tool.execute.before"](call, { args: call.args })
  } else {
    let hook
    const events = [
      { type: "session.step.ended", data: { assistantMessageID: "a1", cost: 0.5 } },
      { type: "session.usage.recorded", id: "e1", data: { cost: 0.25 } },
    ]
    const event = { subscribe: () => (async function* () { for (const e of events) yield e })() }
    await def.setup({ event, tool: { hook: async (n, cb) => { hook = cb } } })
    await new Promise((r) => setTimeout(r, 50))
    await hook({ tool: "bash", sessionID: "s", id: "c", input: call.args })
  }
} catch (e) { out = "deny: " + e.message }
console.log(out)
"""


@pytest.mark.skipif(emulate.node_binary() is None, reason="node is not installed")
@pytest.mark.parametrize("mode", ["v1", "v2"])
def test_opencode_plugin_reports_spend_and_waits_for_it(gated_home, monkeypatch, mode):
    home, stub = gated_home
    stub.run_tokens["crt_rs"] = "run_rs"
    monkeypatch.setenv("CUTOFF_TOKEN", "crt_rs")
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_rs")
    plugin = home / ".config/opencode/plugins/cutoff.js"
    r = subprocess.run(
        [emulate.node_binary(), "--input-type=module", "-e", _SPEND_HARNESS, str(plugin), mode],
        capture_output=True, text=True, timeout=60, env=dict(os.environ),
    )  # fmt: skip
    assert r.stdout.strip() == "allow", r.stderr
    commits = [b["commit_usd"] for rid, b in stub.spends if rid == "run_rs"]
    assert sum(commits) == pytest.approx(0.75)
    paths = [p for _, p, _ in stub.requests]
    assert paths.index("/v1/gate") > max(i for i, p in enumerate(paths) if p.endswith("/spend"))


@pytest.mark.skipif(emulate.node_binary() is None, reason="node is not installed")
def test_opencode_plugin_checks_halt_files_without_python(gated_home, monkeypatch, tmp_path):
    home, _ = gated_home
    monkeypatch.setenv("CUTOFF_GATE_CMD", json.dumps(["/nonexistent/cutoff"]))
    payload = payloads.sample_payload("opencode")
    assert emulate.invoke_opencode(home, payload, "v1").decision == "allow"  # unmanaged
    monkeypatch.setenv("CUTOFF_RUN_ID", "run_o")
    v = emulate.invoke_opencode(home, payload, "v1")
    assert v.decision == "deny" and "failing closed" in v.reason
    halts = tmp_path / "halts"
    (halts / "halted.d").mkdir(parents=True)
    (halts / "halted.d" / "run_o").write_text("")
    monkeypatch.setenv("CUTOFF_HALT_DIR", str(halts))
    monkeypatch.setenv("CUTOFF_FAIL_MODE", "open")
    v = emulate.invoke_opencode(home, payload, "v2")
    assert v.decision == "deny" and "run_o halted" in v.reason
