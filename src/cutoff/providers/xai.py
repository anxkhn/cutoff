"""xAI API keys.

Probe: ``GET https://api.x.ai/v1/api-key`` returns the key's own status, including
``api_key_blocked`` and ``api_key_disabled``. Revocation is manual from the xAI Console. The
Management API (``DELETE https://management-api.x.ai/auth/api-keys/{apiKeyId}``) can delete
keys but needs a separate management key, so Cutoff lists it as a manual step for now.
OAuth sessions (xai_oauth) are signed out from the Console.

Docs: https://docs.x.ai/developers/rest-api-reference/inference/other
      https://docs.x.ai/developers/rest-api-reference/management/auth
"""

from __future__ import annotations

from cutoff import http
from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.x.ai"
KEYS_URL = "https://console.x.ai/team/default/api-keys"
MANAGEMENT_API = "https://management-api.x.ai"


class XAIProvider(Provider):
    name = "xai"
    kinds = ("xai_api_key", "xai_oauth")
    auto_kinds = ()

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        if secret.kind != "xai_api_key":
            return c.unsupported_probe(secret, "no documented probe for xAI OAuth tokens")
        resp = http.request(
            "GET",
            c.endpoint(ctx, self.name, API) + "/v1/api-key",
            headers={"Authorization": f"Bearer {secret.value.reveal()}"},
            timeout=ctx.timeout,
        )
        body = resp.json() if resp.status == 200 else None
        if isinstance(body, dict):
            flags = [
                k for k in ("api_key_blocked", "api_key_disabled", "team_blocked") if body.get(k)
            ]
            if flags:
                return c.probe_result(secret, ProbeStatus.REVOKED, resp, ", ".join(flags))
            return c.probe_result(secret, ProbeStatus.LIVE, resp, "accepted")
        return c.by_status(secret, resp, revoked=(400, 401, 403))

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        if secret.kind == "xai_oauth":
            return [
                RevokeStep(
                    "Sign out of xAI on this host and end the session from the xAI Console",
                    automated=False,
                    manual_url="https://console.x.ai",
                )
            ]
        return [
            RevokeStep(
                "Delete or disable the key in the xAI Console (API Keys). With a management "
                f"key you can also call DELETE {MANAGEMENT_API}/auth/api-keys/{{apiKeyId}}",
                automated=False,
                manual_url=KEYS_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        return c.manual(secret, ctx, steps)
