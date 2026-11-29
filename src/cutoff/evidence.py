"""Append-only, hash-chained, Ed25519-signed evidence ledger.

Each line of ``$CUTOFF_HOME/evidence.jsonl`` is ``{"seq", "ts", "type", "payload",
"prev_hash", "hash", "sig"}``. ``hash`` is sha256 over the canonical JSON of every field
except ``hash`` and ``sig``; ``sig`` is base64 Ed25519 over the hex hash. A signed sidecar
``evidence.head`` (``{"seq", "hash", "sig"}``, the signature over ``"cutoff-head:" +
canonical({"seq", "hash"})``) records the last entry, so dropping the tail or wiping the ledger
is detected too.

All of this lives under ``$CUTOFF_HOME``. Someone who can write there can generate a new key
and re-sign a rewritten ledger, so the local key only proves integrity against accidents. For
an audit, verify against a public key exported earlier and kept elsewhere (``--pubkey`` or
``CUTOFF_EVIDENCE_PUBKEY``), and compare the last seq/hash with a copy kept off the host
(``--expect-seq``/``--expect-hash``).
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cutoff import config

GENESIS = "0" * 64
_LOCK = threading.Lock()


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical(body)).hexdigest()


def key_path() -> Path:
    return config.keys_dir() / "ed25519.pem"


def load_or_create_key(path: Path | None = None) -> Ed25519PrivateKey:
    path = path or key_path()
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return key


def public_key_pem(path: Path | None = None) -> str:
    pub = load_or_create_key(path).public_key()
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_public_key(pem: str | bytes) -> Ed25519PublicKey:
    data = pem.encode() if isinstance(pem, str) else pem
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return key


def _head_path(ledger: Path) -> Path:
    return ledger.with_name(ledger.stem + ".head")


def _head_message(seq: Any, hash_: Any) -> bytes:
    return b"cutoff-head:" + canonical({"seq": seq, "hash": hash_})


def key_fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _last_line(f) -> str | None:
    f.seek(0, os.SEEK_END)
    end = f.tell()
    if end == 0:
        return None
    pos, buf = end, b""
    while pos > 0:
        step = min(4096, pos)
        pos -= step
        f.seek(pos)
        buf = f.read(step) + buf
        lines = buf.rstrip(b"\n").split(b"\n")
        if len(lines) > 1 or pos == 0:
            return lines[-1].decode()
    return None


class Ledger:
    def __init__(self, path: Path | None = None, key_file: Path | None = None):
        self.path = Path(path) if path else config.ledger_path()
        self.key_file = key_file

    def append(self, type_: str, payload: dict[str, Any]) -> dict[str, Any]:
        key = load_or_create_key(self.key_file)
        with _LOCK, open(self.path, "a+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                last = _last_line(f)
                prev = json.loads(last) if last else None
                entry: dict[str, Any] = {
                    "seq": (prev["seq"] + 1) if prev else 1,
                    "ts": time.time(),
                    "type": type_,
                    "payload": json.loads(canonical(payload)),
                    "prev_hash": prev["hash"] if prev else GENESIS,
                }
                entry["hash"] = entry_hash(entry)
                entry["sig"] = base64.b64encode(key.sign(entry["hash"].encode())).decode()
                f.seek(0, os.SEEK_END)
                f.write(canonical(entry) + b"\n")
                f.flush()
                os.fsync(f.fileno())
                head = {"seq": entry["seq"], "hash": entry["hash"]}
                head["sig"] = base64.b64encode(
                    key.sign(_head_message(entry["seq"], entry["hash"]))
                ).decode()
                tmp = _head_path(self.path).with_suffix(".head.tmp")
                tmp.write_bytes(canonical(head))
                os.replace(tmp, _head_path(self.path))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return entry

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text().splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"_invalid": line})
        return out

    def verify(self, pubkey_pem: str | bytes | None = None) -> VerifyResult:
        return verify(self.path, pubkey_pem, self.key_file)


@dataclass
class VerifyResult:
    ok: bool
    count: int
    errors: list[str] = field(default_factory=list)
    head: dict[str, Any] | None = None
    key_fingerprint: str | None = None
    pinned: bool = False


def verify(
    path: Path | None = None,
    pubkey_pem: str | bytes | None = None,
    key_file: Path | None = None,
    *,
    expect_seq: int | None = None,
    expect_hash: str | None = None,
) -> VerifyResult:
    """Check the chain, every signature and the signed head. ``pubkey_pem`` pins the key;
    without it the local key is used, which only someone who cannot write ``$CUTOFF_HOME``
    should trust. ``expect_seq``/``expect_hash`` check against a head recorded elsewhere."""
    path = Path(path) if path else config.ledger_path()
    errors: list[str] = []
    lines = path.read_text().splitlines() if path.exists() else []
    kf = key_file or key_path()
    pinned = pubkey_pem is not None
    if not lines:
        head_file = _head_path(path)
        why = None
        if head_file.exists():
            why = f"{head_file.name} records entries"
        elif pinned:
            why = "a pinned public key was given"
        elif kf.exists():
            why = f"a signing key exists at {kf}"
        elif expect_seq or expect_hash:
            why = "an expected head was given"
        if why is None:
            return VerifyResult(ok=True, count=0)
        state = "is empty" if path.exists() else "does not exist"
        return VerifyResult(False, 0, [f"ledger {path} {state} but {why} (ledger wiped?)"])
    if pinned:
        pub = load_public_key(pubkey_pem)  # type: ignore[arg-type]
    else:
        if not kf.exists():
            return VerifyResult(False, len(lines), [f"signing key {kf} not found"])
        pub = load_or_create_key(kf).public_key()
    prev_hash, expected_seq, last = GENESIS, 1, None
    by_seq: dict[Any, str] = {}
    for n, line in enumerate(lines, 1):
        try:
            e = json.loads(line)
        except ValueError:
            errors.append(f"line {n}: not valid JSON")
            prev_hash, expected_seq = None, expected_seq + 1
            continue
        if not isinstance(e, dict) or not {"seq", "hash", "sig", "prev_hash"} <= e.keys():
            errors.append(f"line {n}: missing fields")
            continue
        if e["seq"] != expected_seq:
            errors.append(f"line {n}: seq {e['seq']} != expected {expected_seq}")
        if prev_hash is not None and e["prev_hash"] != prev_hash:
            errors.append(f"line {n}: prev_hash does not match previous entry")
        if entry_hash(e) != e["hash"]:
            errors.append(f"line {n}: hash mismatch (entry was modified)")
        try:
            pub.verify(base64.b64decode(e["sig"]), str(e["hash"]).encode())
        except (InvalidSignature, ValueError, TypeError):
            errors.append(f"line {n}: bad signature")
        prev_hash, expected_seq, last = e["hash"], e["seq"] + 1, e
        by_seq[e["seq"]] = e["hash"]
    head_file = _head_path(path)
    head = None
    if not head_file.exists():
        errors.append(f"{head_file.name} is missing (entries removed or appended outside cutoff?)")
    else:
        try:
            head = json.loads(head_file.read_text())
        except ValueError:
            errors.append("head file is not valid JSON")
        if not isinstance(head, dict):
            head = None
        elif not _head_signed(head, pub):
            errors.append("head signature is missing or invalid (head rewritten outside cutoff?)")
        if head and last and (head.get("seq"), head.get("hash")) != (last["seq"], last["hash"]):
            errors.append(
                f"head says seq {head.get('seq')} but ledger ends at seq {last['seq']} "
                "(entries removed or appended outside cutoff)"
            )
    if expect_seq is not None and expect_seq not in by_seq:
        errors.append(f"expected entry seq {expect_seq} is not in the ledger")
    if expect_hash is not None:
        if expect_hash not in by_seq.values():
            errors.append(f"expected entry hash {expect_hash[:16]}... is not in the ledger")
        elif expect_seq is not None and by_seq.get(expect_seq) != expect_hash:
            errors.append(f"entry seq {expect_seq} does not have the expected hash")
    return VerifyResult(
        ok=not errors,
        count=len(lines),
        errors=errors,
        head=head,
        key_fingerprint=key_fingerprint(pub),
        pinned=pinned,
    )


def _head_signed(head: dict[str, Any], pub: Ed25519PublicKey) -> bool:
    try:
        sig = base64.b64decode(str(head.get("sig") or ""), validate=True)
        pub.verify(sig, _head_message(head.get("seq"), head.get("hash")))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def append(type_: str, payload: dict[str, Any]) -> dict[str, Any]:
    return Ledger().append(type_, payload)
