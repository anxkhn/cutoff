"""Halt adapter contract: stop the compute behind a run.

A halt target is a dict stored on the run, e.g.
  {"type": "process", "pid": 1234, "pgid": 1234}
  {"type": "docker", "container": "abc123"}
  {"type": "opencode", "url": "http://127.0.0.1:4096", "session_id": "ses_..."}
  {"type": "http", "url": "...", "method": "POST"}   # generic webhook halt
Adapters must be idempotent: halting an already-stopped target returns ok=True.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from cutoff.models import HaltResult


class Halter(ABC):
    type: str = ""

    @abstractmethod
    def halt(self, target: dict[str, Any], timeout: float = 10.0) -> HaltResult: ...


_REGISTRY: dict[str, Halter] = {}


def register(h: Halter) -> Halter:
    _REGISTRY[h.type] = h
    return h


def get(type_: str) -> Halter | None:
    from cutoff import halt  # noqa: F401

    return _REGISTRY.get(type_)
