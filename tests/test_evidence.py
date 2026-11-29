from __future__ import annotations

import json
import stat
import threading

import pytest

from cutoff import evidence
from cutoff.cli import main
from cutoff.evidence import Ledger, verify
from tests.test_control_support import cutoff_env  # noqa: F401


@pytest.fixture(autouse=True)
def _env(cutoff_env):  # noqa: F811
    return cutoff_env


def _ledger_with(n: int) -> Ledger:
    led = Ledger()
    for i in range(n):
        led.append("kill", {"kill_id": f"k{i}", "resources": [{"closed": True}], "n": i})
    return led


def _lines(led: Ledger) -> list[str]:
    return led.path.read_text().splitlines()


def test_append_chains_and_signs(cutoff_env):  # noqa: F811
    led = _ledger_with(3)
    entries = led.entries()
    assert [e["seq"] for e in entries] == [1, 2, 3]
    assert entries[0]["prev_hash"] == evidence.GENESIS
    assert entries[1]["prev_hash"] == entries[0]["hash"]
    assert set(entries[0]) == {"seq", "ts", "type", "payload", "prev_hash", "hash", "sig"}
    assert all(evidence.entry_hash(e) == e["hash"] for e in entries)
    res = verify()
    assert res.ok and res.count == 3 and not res.errors
    key = cutoff_env / "keys" / "ed25519.pem"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert main(["evidence", "verify"]) == 0


def test_tampered_payload_fails(capsys):
    led = _ledger_with(3)
    lines = _lines(led)
    e = json.loads(lines[1])
    e["payload"]["resources"][0]["closed"] = False
    lines[1] = json.dumps(e)
    led.path.write_text("\n".join(lines) + "\n")
    res = verify()
    assert not res.ok
    assert any("line 2: hash mismatch" in x for x in res.errors)
    assert main(["evidence", "verify"]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_rehashed_forgery_fails_signature():
    led = _ledger_with(2)
    lines = _lines(led)
    e = json.loads(lines[1])
    e["payload"]["reason"] = "nothing happened"
    e["hash"] = evidence.entry_hash(e)
    lines[1] = json.dumps(e)
    led.path.write_text("\n".join(lines) + "\n")
    res = verify()
    assert not res.ok
    assert any("bad signature" in x for x in res.errors)


def test_deleted_line_and_truncated_tail_fail():
    led = _ledger_with(4)
    lines = _lines(led)
    led.path.write_text("\n".join([lines[0], lines[2], lines[3]]) + "\n")
    res = verify()
    assert not res.ok
    assert any("seq" in x for x in res.errors)
    assert any("prev_hash" in x for x in res.errors)

    led.path.write_text("\n".join(lines[:3]) + "\n")
    res = verify()
    assert not res.ok
    assert any("head says seq 4" in x for x in res.errors)


def test_garbage_line_fails():
    led = _ledger_with(2)
    with open(led.path, "a") as f:
        f.write("not json\n")
    assert not verify().ok


def test_verify_with_exported_pubkey(tmp_path, capsys):
    _ledger_with(2)
    assert main(["evidence", "pubkey"]) == 0
    pem = capsys.readouterr().out
    assert pem.startswith("-----BEGIN PUBLIC KEY-----")
    pub = tmp_path / "pub.pem"
    pub.write_text(pem)
    assert main(["evidence", "verify", "--pubkey", str(pub)]) == 0

    other = Ledger(tmp_path / "other.jsonl", key_file=tmp_path / "other.pem")
    other.append("kill", {"x": 1})
    assert not verify(tmp_path / "other.jsonl", pem).ok
    assert verify(tmp_path / "other.jsonl", key_file=tmp_path / "other.pem").ok


def test_concurrent_appends_keep_chain():
    led = Ledger()
    threads = [threading.Thread(target=lambda i=i: led.append("kill", {"i": i})) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    res = verify()
    assert res.ok and res.count == 20


def test_empty_ledger_verifies_and_show(capsys):
    assert verify().ok
    assert main(["evidence", "show"]) == 0
    assert "No evidence recorded." in capsys.readouterr().out
    _ledger_with(2)
    assert main(["evidence", "show", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2
