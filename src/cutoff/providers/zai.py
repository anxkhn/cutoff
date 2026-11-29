"""Z.ai (GLM) API keys, including GLM Coding Plan keys.

Probe: ``GET https://api.z.ai/api/paas/v4/models`` with a Bearer key. The official reference
documents only paid endpoints (chat, images, tokenizer); this OpenAI-style model list is what
common clients use and costs nothing. Z.ai has no key management API, so revocation is manual
on the API Keys page.

Docs: https://docs.z.ai/api-reference/introduction
      https://docs.z.ai/devpack/notice/api-key-management
"""

from __future__ import annotations

from cutoff import http
from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.z.ai"
KEYS_URL = "https://z.ai/manage-apikey/apikey-list"


class ZaiProvider(Provider):
    name = "zai"
    kinds = ("zai_api_key",)
    auto_kinds = ()

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        resp = http.request(
            "GET",
            c.endpoint(ctx, self.name, API) + "/api/paas/v4/models",
            headers={"Authorization": f"Bearer {secret.value.reveal()}"},
            timeout=ctx.timeout,
        )
        return c.by_status(secret, resp, revoked=(401,))

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        return [
            RevokeStep(
                "Delete the key on the Z.ai API Keys page (standard API and GLM Coding Plan "
                "keys are listed separately)",
                automated=False,
                manual_url=KEYS_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        return c.manual(secret, ctx, steps)
