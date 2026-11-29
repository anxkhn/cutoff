"""Streaming scan of large transcript and session stores (SQLite files, JSONL logs).

Reads fixed-size chunks with an overlap, looks for the literal prefix of every known
secret format with ``bytes.find`` (fast, C speed), and confirms each hit with the
format's regex. Only known-prefix formats are matched, never key-hint heuristics."""

from __future__ import annotations

import os
import re
import stat
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from cutoff import secrets as sec

CHUNK = 8 * 1024 * 1024
OVERLAP = 4096
_WORD = re.compile(rb"[A-Za-z0-9_+/]")


@dataclass
class Hit:
    raw: str
    kind: str
    provider: str
    first_offset: int
    count: int = 0


@dataclass
class StreamResult:
    path: Path
    size: int
    bytes_scanned: int = 0
    elapsed: float = 0.0
    truncated: bool = False
    counts: Counter = field(default_factory=Counter)
    hits: dict[str, Hit] = field(default_factory=dict)  # raw -> Hit
    presigned: dict[str, Hit] = field(default_factory=dict)  # AWS key ids in presigned URLs
    error: str | None = None


_PREFIXED: list[tuple[bytes, re.Pattern[bytes], sec.Pattern, int]] = []
_UNPREFIXED: list[tuple[re.Pattern[bytes], sec.Pattern, int]] = []
_BY_STEM: dict[bytes, list[tuple[bytes, re.Pattern[bytes], sec.Pattern, int]]] = {}


def _compile() -> None:
    if _PREFIXED or _UNPREFIXED:
        return
    for order, p in enumerate(sec.PATTERNS):
        body = p.body.encode()
        if p.prefix:
            rx = re.compile(body + rb"(?![A-Za-z0-9_])")
            _PREFIXED.append((p.prefix.encode(), rx, p, order))
        else:
            rx = re.compile(rb"(?<![A-Za-z0-9_+/])(?:" + body + rb")(?![A-Za-z0-9_-])")
            _UNPREFIXED.append((rx, p, order))
    for entry in _PREFIXED:
        _BY_STEM.setdefault(entry[0][:2], []).append(entry)


def _scan_buffer(buf: bytes, emit) -> None:
    """Emit non-overlapping matches: earliest start wins, then pattern order, so the tail of
    a rotation token (``xoxe.xoxp-...``) is not reported as a second token."""
    cands: list[tuple[int, int, int, sec.Pattern]] = []
    for stem, entries in _BY_STEM.items():
        if stem not in buf:
            continue
        for prefix, rx, p, order in entries:
            pos = buf.find(prefix)
            while pos != -1:
                if pos == 0 or not _WORD.match(buf, pos - 1):
                    m = rx.match(buf, pos)
                    if m:
                        cands.append((pos, order, m.end(), p))
                pos = buf.find(prefix, pos + 1)
    for rx, p, order in _UNPREFIXED:
        for m in rx.finditer(buf):
            cands.append((m.start(), order, m.end(), p))
    end = -1
    for start, _, stop, p in sorted(cands, key=lambda c: (c[0], c[1])):
        if start < end:
            continue
        end = stop
        emit(start, stop, p)


def _open_regular(path: Path) -> int | None:
    """Open ``path`` read-only without blocking; None unless it is a regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def scan_file(path: Path, deadline: float | None, chunk: int = CHUNK) -> StreamResult:
    """Scan ``path`` until EOF or ``deadline`` (time.monotonic()). Read-only. FIFOs, devices
    and sockets are never opened for reading."""
    _compile()
    started = time.monotonic()
    res = StreamResult(path=path, size=0)
    fd = _open_regular(path)
    if fd is None:
        res.error = "not a readable regular file"
        return res
    with os.fdopen(fd, "rb", buffering=0) as fh:
        try:
            res.size = os.fstat(fd).st_size
        except OSError:
            pass
        chunk = min(chunk, max(res.size + 1, 64 * 1024))
        base = 0  # absolute offset of buf[0]
        tail = b""
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                res.truncated = True
                break
            try:
                data = fh.read(chunk) or b""
            except OSError as e:
                res.error = type(e).__name__
                break
            eof = len(data) < chunk
            buf = tail + data
            tail_len = len(tail)

            def emit(
                start: int, end: int, p: sec.Pattern, buf=buf, base=base, eof=eof, tl=tail_len
            ):
                if end < tl or (end == len(buf) and not eof):
                    return
                raw = buf[start:end].decode("ascii", "replace")
                if sec.looks_fake(raw):
                    return
                store = res.hits
                if p.kind == "aws_access_key_id" and sec.presigned_at(buf, start):
                    store = res.presigned
                else:
                    res.counts[p.kind] += 1
                hit = store.get(raw)
                if hit is None:
                    hit = store[raw] = Hit(raw, p.kind, p.provider, base + start)
                hit.count += 1

            _scan_buffer(buf, emit)
            res.bytes_scanned += len(data)
            if eof:
                break
            keep = min(OVERLAP, len(buf))
            tail = buf[-keep:]
            base += len(buf) - keep
    res.elapsed = time.monotonic() - started
    return res
