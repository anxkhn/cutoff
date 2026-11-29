"""Fallback for credentials without an adapter: manual steps and the key management page.

This adapter does not claim any secret through ``handles`` (so ``for_secret`` keeps returning
None for unsupported providers and the scanner does not mark them revocable). Use
``cutoff.providers.resolve(secret)`` to get an adapter or this fallback.

Key management pages:
  openrouter  https://openrouter.ai/settings/keys
  huggingface https://huggingface.co/settings/tokens
  stripe      https://dashboard.stripe.com/apikeys
  npm         https://docs.npmjs.com/revoking-access-tokens (``npm token revoke <id>``)
  docker      https://app.docker.com/settings/personal-access-tokens
  firecrawl   https://www.firecrawl.dev/app/api-keys
  perplexity  https://www.perplexity.ai/account/api/keys
  browserbase https://www.browserbase.com/settings
  context7    https://context7.com/dashboard
"""

from __future__ import annotations

from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

KEY_PAGES = {
    "openrouter": "https://openrouter.ai/settings/keys",
    "huggingface": "https://huggingface.co/settings/tokens",
    "stripe": "https://dashboard.stripe.com/apikeys",
    "npm": "https://docs.npmjs.com/revoking-access-tokens",
    "docker": "https://app.docker.com/settings/personal-access-tokens",
    "firecrawl": "https://www.firecrawl.dev/app/api-keys",
    "perplexity": "https://www.perplexity.ai/account/api/keys",
    "browserbase": "https://www.browserbase.com/settings",
    "context7": "https://context7.com/dashboard",
    "openai": "https://platform.openai.com/api-keys",
    "github": "https://github.com/settings/applications",
    "google": "https://myaccount.google.com/permissions",
    "anthropic": "https://console.anthropic.com/settings/keys",
    "slack": "https://api.slack.com/apps",
    "aws": "https://console.aws.amazon.com/iam/home#/users",
    "xai": "https://console.x.ai",
    "zai": "https://z.ai/manage-apikey/apikey-list",
    "telegram": "https://t.me/BotFather",
}


class ManualProvider(Provider):
    name = "manual"
    auto_kinds = ()

    def handles(self, secret: Secret) -> bool:
        return False

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        return ProbeResult(
            provider=secret.provider,
            fingerprint=secret.fingerprint,
            status=ProbeStatus.SKIPPED,
            detail="no probe for this provider",
        )

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        url = KEY_PAGES.get(secret.provider)
        if "cookie" in secret.kind or "session" in secret.kind:
            what = (
                f"Sign out of every {secret.provider} session (account security settings), "
                "then delete the stored cookie or session file"
            )
        elif url:
            what = f"Revoke or rotate the {secret.kind} on {secret.provider}'s key page"
        else:
            what = (
                f"Unknown issuer for this {secret.kind}: find the service it belongs to "
                "(the variable name and file usually tell), revoke it there, then remove it "
                "from the file it was found in"
            )
        return [RevokeStep(what, automated=False, manual_url=url)]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        return c.manual(secret, ctx, steps)
