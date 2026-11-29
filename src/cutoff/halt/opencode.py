"""Abort an OpenCode session through its server API: ``POST /session/:id/abort``.

Target: ``{"type": "opencode", "url": "http://127.0.0.1:4096", "session_id": "ses_...",
"directory"?: "/path/to/project", "password_env"?: "CUTOFF_HALT_OPENCODE_PASSWORD",
"username"?: "opencode"}``. The password is read from the named environment variable at halt
time so it never lands in the registry. Only ``CUTOFF_HALT_*`` variables can be named.
"""

from __future__ import annotations

import base64
import os
from typing import Any
from urllib.parse import quote

from cutoff import http
from cutoff.halt.base import Halter, register
from cutoff.halt.http import ENV_PREFIX, allowed_env
from cutoff.models import HaltResult


class OpenCodeHalter(Halter):
    type = "opencode"

    def halt(self, target: dict[str, Any], timeout: float = 10.0) -> HaltResult:
        url = str(target.get("url") or "").rstrip("/")
        session = str(target.get("session_id") or "")
        if not url.startswith(("http://", "https://")) or not session:
            return HaltResult(target, False, "target needs url and session_id")
        headers = {"Accept": "application/json"}
        if target.get("directory"):
            headers["x-opencode-directory"] = quote(str(target["directory"]), safe="")
        env_name = target.get("password_env")
        if env_name and not allowed_env(env_name):
            return HaltResult(target, False, f"password_env must name a {ENV_PREFIX}* variable")
        password = os.environ.get(str(env_name)) if env_name else None
        if password:
            user = str(
                target.get("username") or os.environ.get("OPENCODE_SERVER_USERNAME") or "opencode"
            )
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        resp = http.request(
            "POST",
            f"{url}/session/{quote(session, safe='')}/abort",
            headers=headers,
            json_body={},
            timeout=timeout,
        )
        if resp.status == 404:
            return HaltResult(target, True, "session not found (already gone)")
        if 200 <= resp.status < 300:
            body = resp.json()
            if body is False:
                return HaltResult(target, True, "session was not running")
            return HaltResult(target, True, "session aborted")
        if resp.status == 0:
            return HaltResult(target, False, f"opencode server unreachable: {resp.error}")
        return HaltResult(target, False, f"abort returned HTTP {resp.status}")


register(OpenCodeHalter())
