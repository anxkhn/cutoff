"""Halt a container through the ``docker`` CLI on PATH: stop with a grace period, then kill.

The executable is always ``docker`` from the server's PATH; a target cannot name another one.
"""

from __future__ import annotations

import shutil
import subprocess
from typing import Any

from cutoff.halt.base import Halter, register
from cutoff.halt.process import clamp_grace
from cutoff.models import HaltResult

GONE_MARKERS = ("no such container", "no such object", "is not running", "not found")


def _run(argv: list[str], timeout: float) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    return p.returncode, (p.stdout + p.stderr).strip()


class DockerHalter(Halter):
    type = "docker"

    def halt(self, target: dict[str, Any], timeout: float = 10.0) -> HaltResult:
        container = str(target.get("container") or target.get("container_id") or "")
        if not container or container.startswith("-"):
            return HaltResult(target, False, "target needs a container id or name")
        cli = shutil.which("docker")
        if not cli:
            return HaltResult(target, False, "docker CLI not found")
        default = min(5, max(1, int(timeout / 2)))
        grace = max(0, int(clamp_grace(target.get("grace_s", default), max(timeout, 2.0))))
        code, out = _run([cli, "stop", "-t", str(grace), container], timeout)
        if code != 0 and any(m in out.lower() for m in GONE_MARKERS):
            return HaltResult(target, True, "already gone")
        if code != 0:
            code, out = _run([cli, "kill", container], timeout)
            if code != 0 and not any(m in out.lower() for m in GONE_MARKERS):
                return HaltResult(target, False, f"docker kill failed: {out[:200]}")
        code, out = _run([cli, "inspect", "-f", "{{.State.Running}}", container], timeout)
        if code == 0 and out.strip().lower() == "true":
            return HaltResult(target, False, "container still running after stop and kill")
        return HaltResult(target, True, "container stopped")


register(DockerHalter())
