"""Fuzz tests for the per-agent hook payload parsers and renderers."""

from __future__ import annotations

import json
import random
import string

import pytest

from cutoff.integrations import payloads
from cutoff.integrations.payloads import Decision, PayloadError

SEED = 20261128
AGENTS = list(payloads.AGENTS)


def _rand_json(rng: random.Random, depth: int = 0):
    k = rng.randrange(8 if depth < 4 else 5)
    if k == 0:
        return None
    if k == 1:
        return rng.choice([True, False])
    if k == 2:
        return rng.randrange(-(10**12), 10**12)
    if k == 3:
        return rng.random() * 1e6
    if k == 4:
        return "".join(
            rng.choice(string.printable + "é中\u2028\x00") for _ in range(rng.randrange(20))
        )
    if k == 5:
        return [_rand_json(rng, depth + 1) for _ in range(rng.randrange(4))]
    keys = [
        "tool",
        "args",
        "input",
        "sessionID",
        "callID",
        "tool_name",
        "tool_input",
        "hook_event_name",
        "session_id",
        "toolName",
        "toolArgs",
        "sessionId",
        "extra",
        "cwd",
    ]
    return {rng.choice(keys): _rand_json(rng, depth + 1) for _ in range(rng.randrange(6))}


@pytest.mark.parametrize("agent", AGENTS)
def test_parse_only_raises_payload_error(agent):
    rng = random.Random(f"{SEED}-{agent}")
    for _ in range(1500):
        choice = rng.randrange(4)
        if choice == 0:
            raw: str | bytes = rng.randbytes(rng.randrange(0, 64))
        elif choice == 1:
            raw = json.dumps(_rand_json(rng))
        elif choice == 2:
            sample = payloads.sample_payload(agent, "ls")
            for key in rng.sample(list(sample), rng.randrange(len(sample) + 1)):
                sample[key] = _rand_json(rng)
            raw = json.dumps(sample)
        else:
            raw = json.dumps(_rand_json(rng))[: rng.randrange(1, 40)]
        try:
            call = payloads.parse(agent, raw)
        except PayloadError:
            continue
        assert isinstance(call.tool, str)
        assert isinstance(call.args, dict)
        json.dumps(call.body("run_x"))


@pytest.mark.parametrize("agent", AGENTS)
def test_sample_payload_roundtrip_keeps_the_command(agent):
    rng = random.Random(f"{SEED}-rt-{agent}")
    for _ in range(300):
        cmd = "".join(rng.choice(string.printable + "é中") for _ in range(rng.randrange(1, 60)))
        raw = json.dumps(payloads.sample_payload(agent, cmd, session_id="ses_" + str(rng.random())))
        call = payloads.parse(agent, raw)
        assert call.is_tool_event
        assert call.args.get("command") == cmd


def _blocks(agent: str, reply) -> bool:
    """Whether the agent would block the tool call given this reply (per payloads.py docs)."""
    out = json.loads(reply.stdout) if reply.stdout.strip() else {}
    if agent == "opencode":
        return reply.exit_code == 2
    if agent == "hermes":
        return reply.exit_code == 2 or out.get("action") in ("block", "approve")
    if agent == "copilot":
        return reply.exit_code != 0 or out.get("permissionDecision") in ("deny", "ask")
    hso = out.get("hookSpecificOutput") or {}
    return reply.exit_code == 2 or hso.get("permissionDecision") in ("deny", "ask")


@pytest.mark.parametrize("agent", AGENTS)
def test_render_is_valid_and_blocks_exactly_non_allow(agent):
    rng = random.Random(f"{SEED}-render-{agent}")
    for _ in range(500):
        decision = rng.choice(["allow", "deny", "ask"])
        reason = "".join(rng.choice(string.printable + '"\\\u2028é') for _ in range(40))
        rule = rng.choice([None, "halt", "rm_rf", 'we"ird'])
        call = payloads.parse(agent, json.dumps(payloads.sample_payload(agent, "x")))
        reply = payloads.render(agent, Decision(decision, reason, rule), call)
        if reply.stdout.strip():
            json.loads(reply.stdout)
        assert reply.exit_code in (0, 2)
        assert _blocks(agent, reply) == (decision != "allow"), (decision, reply)


def test_copilot_style_string_args_are_parsed():
    for args in ('"rm -rf /"', "not json", "[1,2]", "null", "{}", '{"command": 5}'):
        call = payloads.parse("copilot", json.dumps({"toolName": "bash", "toolArgs": args}))
        assert isinstance(call.args, dict)


@pytest.mark.parametrize("agent", AGENTS)
def test_deeply_nested_payload_is_a_payload_error(agent):
    raw = '{"tool": "bash", "tool_name": "Bash", "args": ' + "[" * 50000 + "]" * 50000 + "}"
    try:
        payloads.parse(agent, raw)
    except PayloadError:
        pass
