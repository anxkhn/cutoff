"""Provider adapter contract: probe a credential, plan its revocation, revoke it.

Every adapter must:
- default to dry run; ``ProviderContext.dry_run`` is True unless the caller opts in;
- only ever send a credential to its own provider (or the overridden base URL in tests);
- read base URLs from ``ProviderContext.base_url(name, default)`` so tests can point
  every adapter at the local mock provider;
- never put raw secret values into results, details or exceptions.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret


@dataclass
class ProviderContext:
    dry_run: bool = True
    timeout: float = 10.0
    # provider name -> base URL override, e.g. {"github": "http://127.0.0.1:9999/github"}
    base_urls: dict[str, str] = field(default_factory=dict)
    # admin credentials some providers need to revoke other keys, read from env by default
    admin: dict[str, str] = field(default_factory=dict)

    def base_url(self, provider: str, default: str) -> str:
        env = os.environ.get(f"CUTOFF_{provider.upper().replace('-', '_')}_BASE_URL")
        return (self.base_urls.get(provider) or env or default).rstrip("/")

    def admin_key(self, name: str) -> str | None:
        return self.admin.get(name) or os.environ.get(name)


class Provider(ABC):
    name: str = ""
    # secret kinds this adapter handles, as produced by cutoff.secrets.classify
    kinds: tuple[str, ...] = ()

    def handles(self, secret: Secret) -> bool:
        return secret.provider == self.name and (not self.kinds or secret.kind in self.kinds)

    @abstractmethod
    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        """Ask the provider whether the credential is still accepted. Read-only."""

    @abstractmethod
    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        """Describe what revoke() would do, including manual steps where no API exists."""

    @abstractmethod
    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        """Revoke at the source. Must return a dry-run result when ctx.dry_run is True."""


_REGISTRY: dict[str, Provider] = {}


def register(provider: Provider) -> Provider:
    _REGISTRY[provider.name] = provider
    return provider


def get(name: str) -> Provider | None:
    from cutoff import providers  # noqa: F401  (import side effect registers adapters)

    return _REGISTRY.get(name)


def for_secret(secret: Secret) -> Provider | None:
    from cutoff import providers  # noqa: F401

    for p in _REGISTRY.values():
        if p.handles(secret):
            return p
    return None


def all_providers() -> list[Provider]:
    from cutoff import providers  # noqa: F401

    return list(_REGISTRY.values())
