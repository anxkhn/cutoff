"""Keep tests off the network: only loopback URLs may be requested through cutoff.http."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from urllib.parse import urlsplit

from cutoff import http

ADMIN_ENV = (
    "OPENAI_ADMIN_KEY",
    "ANTHROPIC_ADMIN_KEY",
    "CUTOFF_GOOGLE_ADMIN_TOKEN",
    "CUTOFF_AWS_ADMIN_ACCESS_KEY_ID",
    "CUTOFF_AWS_ADMIN_SECRET_ACCESS_KEY",
    "CUTOFF_AWS_ADMIN_SESSION_TOKEN",
)


class NetworkBlocked(AssertionError):
    pass


@contextlib.contextmanager
def local_only() -> Iterator[None]:
    """Refuse any cutoff.http request to a non-loopback host and hide admin credentials
    and base URL overrides inherited from the real environment."""
    real = http.request

    def guarded(method: str, url: str, **kw):
        host = urlsplit(url).hostname or ""
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise NetworkBlocked(f"test tried to reach {host}")
        return real(method, url, **kw)

    saved = {
        k: os.environ.pop(k)
        for k in list(os.environ)
        if k in ADMIN_ENV or (k.startswith("CUTOFF_") and k.endswith("_BASE_URL"))
    }
    http.request = guarded
    try:
        yield
    finally:
        http.request = real
        os.environ.update(saved)
