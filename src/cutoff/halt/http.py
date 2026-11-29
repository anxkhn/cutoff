"""Generic webhook halt: call a URL that stops the agent.

Target: ``{"type": "http", "url": "...", "method"?: "POST", "body"?: {...},
"token_env"?: "CUTOFF_HALT_NAME"}``. A bearer token is read from ``token_env`` at halt time so
it is never stored with the run. Only variables named ``CUTOFF_HALT_*`` can be used, so a
target cannot make the control plane send one of its other secrets.
"""

from __future__ import annotations

import os
from typing import Any

from cutoff import http
from cutoff.halt.base import Halter, register
from cutoff.models import HaltResult

ENV_PREFIX = "CUTOFF_HALT_"


def allowed_env(name: Any) -> bool:
    """Halt targets may only read secrets from ``CUTOFF_HALT_*`` variables."""
    return isinstance(name, str) and name.startswith(ENV_PREFIX) and len(name) > len(ENV_PREFIX)


class HttpHalter(Halter):
    type = "http"

    def halt(self, target: dict[str, Any], timeout: float = 10.0) -> HaltResult:
        url = str(target.get("url") or "")
        if not url.startswith(("http://", "https://")):
            return HaltResult(target, False, "target needs an http(s) url")
        method = str(target.get("method") or "POST").upper()
        headers: dict[str, str] = {}
        env_name = target.get("token_env")
        if env_name and not allowed_env(env_name):
            return HaltResult(target, False, f"token_env must name a {ENV_PREFIX}* variable")
        token = os.environ.get(str(env_name)) if env_name else None
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = target.get("body")
        if body is None and method in ("POST", "PUT", "PATCH"):
            body = {"action": "halt", "reason": target.get("reason", "cutoff kill")}
        resp = http.request(method, url, headers=headers, json_body=body, timeout=timeout)
        if 200 <= resp.status < 300:
            return HaltResult(target, True, f"webhook returned HTTP {resp.status}")
        if resp.status == 0:
            return HaltResult(target, False, f"webhook unreachable: {resp.error}")
        return HaltResult(target, False, f"webhook returned HTTP {resp.status}")


register(HttpHalter())
