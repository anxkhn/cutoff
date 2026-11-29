"""Tampering with the evidence ledger as the same OS user."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cutoff import config
from cutoff.evidence import (
    Ledger,
    _head_path,
    canonical,
    entry_hash,
    key_path,
    public_key_pem,
    verify,
)
from tests.test_control_support import cutoff_env  # noqa: F401


@pytest.fixture
def ledger(cutoff_env):  # noqa: F811
    led = Ledger()
    for i in range(4):
        led.append("kill" if i == 2 else "drill", {"n": i, "reason": "rt"})
    pinned = public_key_pem()
    assert verify(pubkey_pem=pinned).ok
    return led, pinned


def _lines(led):
    return led.path.read_text().splitlines()


def _write_head(led, entry):
    _head_path(led.path).write_bytes(canonical({"seq": entry["seq"], "hash": entry["hash"]}))


@pytest.mark.parametrize(
    "tamper",
    ["swap", "edit_payload", "drop_middle", "drop_tail_keep_head", "dup", "bad_sig", "junk_line"],
)
def test_detected_tampering(ledger, tamper):
    led, pinned = ledger
    lines = _lines(led)
    if tamper == "swap":
        lines[1], lines[2] = lines[2], lines[1]
    elif tamper == "edit_payload":
        e = json.loads(lines[2])
        e["payload"]["reason"] = "routine"
        lines[2] = json.dumps(e)
    elif tamper == "drop_middle":
        del lines[1]
    elif tamper == "drop_tail_keep_head":
        del lines[-1]
    elif tamper == "dup":
        lines.append(lines[-1])
    elif tamper == "bad_sig":
        e = json.loads(lines[0])
        e["sig"] = base64.b64encode(b"\0" * 64).decode()
        lines[0] = json.dumps(e)
    elif tamper == "junk_line":
        lines.insert(1, "{not json")
    led.path.write_text("\n".join(lines) + "\n")
    assert not verify(pubkey_pem=pinned).ok
    assert not verify().ok


def test_truncation_with_rewritten_head_is_detected(ledger):
    led, pinned = ledger
    lines = _lines(led)
    kept = lines[:2]  # remove the kill entry (seq 3) and everything after it
    led.path.write_text("\n".join(kept) + "\n")
    _write_head(led, json.loads(kept[-1]))
    assert not verify(pubkey_pem=pinned).ok


def test_deleted_ledger_is_detected(ledger):
    led, pinned = ledger
    led.path.unlink()
    _head_path(led.path).unlink()
    assert not verify(pubkey_pem=pinned).ok


@pytest.mark.xfail(
    strict=True,
    reason="QA-RT-17: plain `cutoff evidence verify` trusts the key next to the ledger (it now "
    "warns and points to --pubkey/CUTOFF_EVIDENCE_PUBKEY, but cannot detect this); an "
    "attacker re-signs a rewritten ledger with a fresh key and it verifies",
)
def test_key_swap_is_detected_without_pinned_key(ledger):
    led, pinned = ledger
    new = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    key_path().write_bytes(
        new.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    out, prev = [], "0" * 64
    for line in _lines(led):
        e = json.loads(line)
        if e["type"] == "kill":
            e["payload"]["reason"] = "routine maintenance"
        e["prev_hash"] = prev
        e.pop("hash"), e.pop("sig")
        e["hash"] = entry_hash(e)
        e["sig"] = base64.b64encode(new.sign(e["hash"].encode())).decode()
        prev = e["hash"]
        out.append(canonical(e).decode())
    led.path.write_text("\n".join(out) + "\n")
    last = json.loads(out[-1])
    msg = b"cutoff-head:" + canonical({"seq": last["seq"], "hash": last["hash"]})
    head = {
        "seq": last["seq"],
        "hash": last["hash"],
        "sig": base64.b64encode(new.sign(msg)).decode(),
    }
    _head_path(led.path).write_bytes(canonical(head))  # the attacker re-signs the head too
    assert not verify(pubkey_pem=pinned).ok  # a pinned key catches it
    assert not verify().ok  # the default command does not


def test_ledger_and_key_are_private(ledger):
    led, _ = ledger
    assert led.path.exists()
    assert oct(key_path().stat().st_mode & 0o777) == "0o600"
    assert oct(config.home().stat().st_mode & 0o777) == "0o700"
