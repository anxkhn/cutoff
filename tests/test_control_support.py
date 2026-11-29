"""Shared helpers for the control plane tests (no tests here)."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from cutoff.halt.process import _alive
from cutoff.models import CredentialRef, SecretRef, fingerprint, preview

# parent python process that starts a grandchild in the same process group, then sleeps
TREE_AGENT = (
    "import subprocess, sys, time\n"
    "c = subprocess.Popen([sys.executable, '-c', 'import time\\nwhile True: time.sleep(1)'])\n"
    "print(c.pid, flush=True)\n"
    "while True: time.sleep(1)\n"
)
SLEEPER = "import time\nwhile True: time.sleep(1)\n"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def cutoff_env(tmp_path, monkeypatch):
    home = tmp_path / "cutoff-home"
    monkeypatch.setenv("CUTOFF_HOME", str(home))
    monkeypatch.setenv("CUTOFF_URL", f"http://127.0.0.1:{free_port()}")
    for var in ("CUTOFF_TOKEN", "CUTOFF_GATE_ASK", "CUTOFF_FAIL_MODE", "CUTOFF_PROBE_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)
    return home


@pytest.fixture
def mock(monkeypatch):
    """The real mock provider, with network access limited to loopback and every adapter's
    base URL pointed at it through CUTOFF_<PROVIDER>_BASE_URL."""
    from cutoff.testing.mockprovider import MockProvider
    from cutoff.testing.netguard import local_only

    with local_only(), MockProvider(propagation={"slack": 0.3}) as m:
        for k, v in m.env().items():
            monkeypatch.setenv(k, v)
        yield m


def revoke_calls(m, provider: str) -> list[dict]:
    return [r for r in m.requests if r["provider"] == provider and "revoke" in r["path"]]


class Procs:
    """Processes started by a test. Only these are ever signalled during cleanup."""

    def __init__(self):
        self.started: list[subprocess.Popen] = []
        self.grandchildren: list[int] = []

    def sleeper(self) -> subprocess.Popen:
        p = subprocess.Popen(
            [sys.executable, "-c", SLEEPER],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.started.append(p)
        return p

    def tree_agent(self) -> tuple[subprocess.Popen, int]:
        p = subprocess.Popen(
            [sys.executable, "-c", TREE_AGENT],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.started.append(p)
        child = int(p.stdout.readline().strip())
        self.grandchildren.append(child)
        return p, child

    def cleanup(self) -> None:
        from cutoff.halt.process import _stat

        ours = {p.pid for p in self.started}
        for pid in self.grandchildren:
            st = _stat(pid)
            if st is not None and st[2] in ours and _alive(pid):
                os.kill(pid, signal.SIGKILL)
        for p in self.started:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            if p.stdout:
                p.stdout.close()


@pytest.fixture
def procs():
    ps = Procs()
    yield ps
    ps.cleanup()


def wait_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return not _alive(pid)


def reap(p: subprocess.Popen, timeout: float = 5.0) -> bool:
    try:
        p.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        return False


def env_cred(monkeypatch, var: str, raw: str, provider: str, kind: str) -> dict:
    monkeypatch.setenv(var, raw)
    return {
        "provider": provider,
        "kind": kind,
        "fingerprint": fingerprint(raw),
        "preview": preview(raw),
        "secret_ref": {"kind": "env", "locator": var},
    }


def file_cred(path: Path, var: str, raw: str, provider: str, kind: str) -> CredentialRef:
    path.write_text(f"{var}={raw}\n")
    return CredentialRef(
        provider=provider,
        kind=kind,
        fingerprint=fingerprint(raw),
        preview=preview(raw),
        secret_ref=SecretRef(kind="file_env", path=str(path), locator=var),
    )
