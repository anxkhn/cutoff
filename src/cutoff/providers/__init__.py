"""Provider adapters. Importing this package registers every adapter."""

from __future__ import annotations

from cutoff.models import Secret
from cutoff.providers._common import RetryHint, retry_hint, with_retry
from cutoff.providers.anthropic import AnthropicProvider
from cutoff.providers.aws import AWSProvider
from cutoff.providers.base import Provider, for_secret, register
from cutoff.providers.github import GitHubProvider
from cutoff.providers.google import GoogleProvider
from cutoff.providers.manual import ManualProvider
from cutoff.providers.openai import OpenAIProvider
from cutoff.providers.slack import SlackProvider
from cutoff.providers.telegram import TelegramProvider
from cutoff.providers.xai import XAIProvider
from cutoff.providers.zai import ZaiProvider

for _cls in (
    GitHubProvider,
    SlackProvider,
    GoogleProvider,
    OpenAIProvider,
    AnthropicProvider,
    TelegramProvider,
    AWSProvider,
    XAIProvider,
    ZaiProvider,
    ManualProvider,
):
    register(_cls())

MANUAL = ManualProvider()


def resolve(secret: Secret) -> Provider:
    """The adapter for a secret, or the manual fallback when no adapter handles it."""
    return for_secret(secret) or MANUAL


def can_auto_revoke(secret: Secret) -> bool:
    """True when an adapter can revoke this kind of secret through an API (given the
    admin credential it documents), as opposed to only listing manual steps."""
    p = for_secret(secret)
    if p is None:
        return False
    check = getattr(p, "auto_revocable", None)
    return bool(check(secret) if check else secret.kind in getattr(p, "auto_kinds", ()))


__all__ = ["MANUAL", "RetryHint", "can_auto_revoke", "resolve", "retry_hint", "with_retry"]
