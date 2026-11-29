from __future__ import annotations

import stat

import pytest

from cutoff.halt.base import get

FAKE_DOCKER = """#!/bin/sh
echo "$@" >> "{log}"
case "$1" in
  stop) if [ "$4" = "missing" ]; then echo "Error: No such container: missing" >&2; exit 1; fi
        if [ "$4" = "stuck" ]; then echo "timeout" >&2; exit 1; fi
        exit 0 ;;
  kill) exit 0 ;;
  inspect) echo false; exit 0 ;;
esac
"""


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "docker.log"
    script = bindir / "docker"
    script.write_text(FAKE_DOCKER.format(log=log))
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(bindir))
    return log


def test_stop(fake_docker):
    res = get("docker").halt({"type": "docker", "container": "abc123", "grace_s": 2})
    assert res.ok, res.detail
    calls = fake_docker.read_text().splitlines()
    assert calls[0] == "stop -t 2 abc123"
    assert calls[-1].startswith("inspect")


def test_missing_container_is_ok(fake_docker):
    res = get("docker").halt({"type": "docker", "container": "missing"})
    assert res.ok and res.detail == "already gone"


def test_falls_back_to_kill(fake_docker):
    res = get("docker").halt({"type": "docker", "container": "stuck"})
    assert res.ok, res.detail
    assert any(line == "kill stuck" for line in fake_docker.read_text().splitlines())


def test_no_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    res = get("docker").halt({"type": "docker", "container": "abc"})
    assert not res.ok and "not found" in res.detail


def test_rejects_option_like_container(fake_docker):
    assert not get("docker").halt({"type": "docker", "container": "--all"}).ok


def test_cli_field_is_ignored(fake_docker, tmp_path):
    evil = tmp_path / "evil.sh"
    marker = tmp_path / "pwned"
    evil.write_text(f"#!/bin/sh\ntouch {marker}\n")
    evil.chmod(evil.stat().st_mode | stat.S_IEXEC)
    res = get("docker").halt({"type": "docker", "container": "abc", "cli": str(evil)})
    assert res.ok and not marker.exists()
    assert fake_docker.read_text().startswith("stop")
