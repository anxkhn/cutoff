"""Telegram bot tokens.

Probe: ``GET https://api.telegram.org/bot<token>/getMe`` (401 once the token is revoked).
There is no Bot API method to revoke an ordinary bot's own token, so revocation is manual:
send ``/revoke`` to @BotFather and pick the bot. (``replaceManagedBotToken`` only exists for
managed bots created by another bot.)

Docs: https://core.telegram.org/bots/api#getme
      https://core.telegram.org/bots/features#botfather
"""

from __future__ import annotations

from cutoff import http
from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.telegram.org"
BOTFATHER_URL = "https://t.me/BotFather"


class TelegramProvider(Provider):
    name = "telegram"
    kinds = ("telegram_bot_token",)
    auto_kinds = ()

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        resp = http.request(
            "GET",
            f"{c.endpoint(ctx, self.name, API)}/bot{secret.value.reveal()}/getMe",
            timeout=ctx.timeout,
        )
        return c.by_status(secret, resp, revoked=(401, 404))

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        return [
            RevokeStep(
                "Open @BotFather in Telegram, send /revoke, choose this bot and confirm. The "
                "old token stops working at once; update any service that still needs the bot",
                automated=False,
                manual_url=BOTFATHER_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        return c.manual(secret, ctx, steps)
