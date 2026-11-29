"""Tiny stdlib HTTP client. Never logs request headers or bodies (they carry secrets)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass
class Response:
    status: int  # 0 means the request never got a response (network error)
    body: bytes
    headers: dict[str, str]
    error: str | None = None

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    form: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 10.0,
) -> Response:
    hdrs = {"User-Agent": "cutoff/0.1", **(headers or {})}
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif form is not None:
        from urllib.parse import urlencode

        data = urlencode(form).encode()
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return Response(resp.status, resp.read(), dict(resp.headers))
    except urllib.error.HTTPError as e:
        return Response(e.code, e.read() or b"", dict(e.headers or {}))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return Response(0, b"", {}, error=type(e).__name__ + ": " + str(getattr(e, "reason", e)))
