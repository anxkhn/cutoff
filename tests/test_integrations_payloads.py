import json

import pytest

from cutoff.integrations import payloads
from cutoff.integrations.payloads import Decision, GateCall, PayloadError, parse, render


@pytest.mark.parametrize("agent", payloads.AGENTS)
def test_sample_payload_round_trips(agent):
    call = parse(agent, json.dumps(payloads.sample_payload(agent, "rm -rf /srv/data")))
    assert call.agent == agent
    assert call.is_tool_event
    assert call.args["command"] == "rm -rf /srv/data"
    assert call.session_id == "ses_cutoff_demo"


def test_opencode_v1_and_v2_shapes():
    v1 = parse(
        "opencode", '{"tool":"read","sessionID":"s1","callID":"c1","args":{"filePath":"/x"}}'
    )
    assert (v1.tool, v1.call_id, v1.args) == ("read", "c1", {"filePath": "/x"})
    v2 = parse("opencode", '{"tool":"edit","sessionID":"s2","id":"c2","input":{"filePath":"/y"}}')
    assert (v2.tool, v2.session_id, v2.call_id, v2.args) == ("edit", "s2", "c2", {"filePath": "/y"})


def test_hermes_payload_fields():
    raw = {
        "hook_event_name": "pre_tool_call",
        "tool_name": "write_file",
        "tool_input": {"path": "/tmp/a", "content": "x"},
        "session_id": "sess_abc",
        "cwd": "/w",
        "profile": "default",
        "extra": {"task_id": "t", "tool_call_id": "tc_1"},
    }
    call = parse("hermes", json.dumps(raw))
    assert call.tool == "write_file"
    assert call.call_id == "tc_1"
    assert call.cwd == "/w"


def test_hermes_non_tool_event_is_not_gated():
    call = parse("hermes", '{"hook_event_name":"pre_llm_call","tool_name":null,"tool_input":null}')
    assert not call.is_tool_event


def test_copilot_camel_case_with_string_args():
    raw = {
        "sessionId": "s",
        "timestamp": 1,
        "cwd": "/",
        "toolName": "bash",
        "toolArgs": '{"command":"ls"}',
    }
    call = parse("copilot", json.dumps(raw))
    assert (call.tool, call.args, call.event) == ("bash", {"command": "ls"}, "preToolUse")


def test_copilot_pascal_case_vscode_format():
    raw = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "timestamp": "2026-11-28T00:00:00Z",
        "cwd": "/",
        "tool_name": "Bash",
        "tool_input": {"command": "ls"},
    }
    call = parse("copilot", json.dumps(raw))
    assert (call.tool, call.event) == ("Bash", "PreToolUse")


def test_copilot_unparseable_tool_args_kept_raw():
    call = parse("copilot", '{"toolName":"bash","toolArgs":"not json"}')
    assert call.args == {"raw": "not json"}


def test_claude_code_payload():
    call = parse("claude-code", json.dumps(payloads.sample_payload("claude-code")))
    assert (call.tool, call.call_id, call.event) == ("Bash", "toolu_demo", "PreToolUse")


def test_bad_payloads():
    with pytest.raises(PayloadError):
        parse("hermes", "not json")
    with pytest.raises(PayloadError):
        parse("hermes", "[1]")
    with pytest.raises(PayloadError):
        parse("opencode", '{"sessionID":"x"}')
    with pytest.raises(PayloadError):
        parse("cursor", "{}")


def test_agent_aliases():
    assert payloads.normalize_agent("Claude") == "claude-code"
    assert payloads.normalize_agent("copilot-cli") == "copilot"


ALLOW = Decision("allow")
DENY = Decision("deny", "run run_1 is halted", rule="halt")
ASK = Decision("ask", "destructive command", rule="rm_rf")


def test_render_opencode():
    r = render("opencode", ALLOW)
    assert r.exit_code == 0 and json.loads(r.stdout)["decision"] == "allow"
    r = render("opencode", DENY)
    assert r.exit_code == 2
    assert "run run_1 is halted" in json.loads(r.stdout)["reason"]
    assert render("opencode", ASK).exit_code == 2


def test_render_hermes(monkeypatch, tmp_path):
    monkeypatch.delenv("CUTOFF_HERMES_ASK", raising=False)
    monkeypatch.delenv("HERMES_YOLO_MODE", raising=False)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    (tmp_path / "config.yaml").write_text("approvals:\n  mode: manual\n")
    assert (render("hermes", ALLOW).stdout, render("hermes", ALLOW).exit_code) == ("{}", 0)
    r = render("hermes", DENY)
    body = json.loads(r.stdout)
    assert r.exit_code == 2 and body["action"] == "block" and "halted" in body["message"]
    # Hermes auto-approves "approve" under approvals.mode off or --yolo, so ask blocks by default
    r = render("hermes", ASK)
    body = json.loads(r.stdout)
    assert r.exit_code == 2 and body["action"] == "block" and "rm_rf" in body["message"]
    monkeypatch.setenv("CUTOFF_HERMES_ASK", "approve")
    r = render("hermes", ASK)
    body = json.loads(r.stdout)
    assert r.exit_code == 0
    assert body == {"action": "approve", "message": body["message"], "rule_key": "cutoff:rm_rf"}
    # opted in, but Hermes would approve it by itself
    (tmp_path / "config.yaml").write_text("approvals:\n  mode: 'off'\n")
    assert json.loads(render("hermes", ASK).stdout)["action"] == "block"
    (tmp_path / "config.yaml").write_text("approvals:\n  mode: manual\n")
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    assert json.loads(render("hermes", ASK).stdout)["action"] == "block"


def test_allow_reply_does_not_claim_approval():
    body = json.loads(render("opencode", Decision("allow", source="local")).stdout)
    assert "approval" not in body["reason"]


def test_deeply_nested_args_are_bounded():
    deep = {"tool": "bash", "args": {"command": "ls", "x": json.loads("[" * 500 + "]" * 500)}}
    call = parse("opencode", json.dumps(deep))
    assert call.args["command"] == "ls"
    assert payloads.TOO_DEEP in json.dumps(call.args)


def test_render_copilot():
    r = render("copilot", ALLOW)
    assert (r.stdout, r.exit_code) == ("{}", 0)
    body = json.loads(render("copilot", DENY).stdout)
    assert body["permissionDecision"] == "deny"
    assert body["permissionDecisionReason"].startswith("Cutoff:")
    assert json.loads(render("copilot", ASK).stdout)["permissionDecision"] == "ask"
    pascal = GateCall("copilot", "Bash", event="PreToolUse")
    body = json.loads(render("copilot", DENY, pascal).stdout)
    assert body["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_render_claude_code_never_emits_allow():
    r = render("claude-code", ALLOW)
    assert (r.stdout, r.exit_code) == ("", 0)
    out = json.loads(render("claude-code", DENY).stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "deny"
    out = json.loads(render("claude-code", ASK).stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "rm_rf" in out["permissionDecisionReason"]
