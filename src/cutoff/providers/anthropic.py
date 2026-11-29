"""Anthropic API keys.

Probe: ``GET https://api.anthropic.com/v1/models`` with ``x-api-key`` (admin keys:
``GET /v1/organizations/api_keys?limit=1``). Revoke an API key through the Admin API with an
admin key (``ANTHROPIC_ADMIN_KEY``, ``sk-ant-admin...``): page through
``GET /v1/organizations/api_keys``, match ``partial_key_hint`` against the raw key, then
``POST /v1/organizations/api_keys/{api_key_id}`` with ``{"status": "inactive"}`` (reversible;
``archived`` is permanent). Admin keys are only managed in the Console, and Claude
subscription OAuth tokens (sk-ant-oat) are signed out from claude.ai, so both are manual.

Docs: https://docs.anthropic.com/en/api/admin-api/apikeys/update-api-key
      https://docs.anthropic.com/en/api/admin-api/apikeys/list-api-keys
      https://docs.anthropic.com/en/api/models-list
"""

from __future__ import annotations

from urllib.parse import urlencode

from cutoff import http
from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.anthropic.com"
VERSION = "2023-06-01"
ADMIN_ENV = "ANTHROPIC_ADMIN_KEY"
KEYS_URL = "https://console.anthropic.com/settings/keys"
ADMIN_KEYS_URL = "https://console.anthropic.com/settings/admin-keys"
OAUTH_URL = "https://claude.ai/settings"
MAX_PAGES = 50


class AnthropicProvider(Provider):
    name = "anthropic"
    kinds = ("anthropic_api_key", "anthropic_admin_key", "anthropic_oauth")
    auto_kinds = ("anthropic_api_key",)

    def _headers(self, key: str) -> dict[str, str]:
        return {"x-api-key": key, "anthropic-version": VERSION}

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        if secret.kind == "anthropic_oauth":
            return c.unsupported_probe(secret, "no documented probe for subscription OAuth tokens")
        path = "/v1/models?limit=1"
        if secret.kind == "anthropic_admin_key":
            path = "/v1/organizations/api_keys?limit=1"
        resp = http.request(
            "GET",
            c.endpoint(ctx, self.name, API) + path,
            headers=self._headers(secret.value.reveal()),
            timeout=ctx.timeout,
        )
        return c.by_status(secret, resp, revoked=(401,))

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        base = c.endpoint(ctx, self.name, API)
        if secret.kind == "anthropic_admin_key":
            return [
                RevokeStep(
                    "Delete the admin key in the Claude Console (Settings > Admin keys)",
                    automated=False,
                    manual_url=ADMIN_KEYS_URL,
                )
            ]
        if secret.kind == "anthropic_oauth":
            return [
                RevokeStep(
                    "Sign out the Claude Code session: claude.ai Settings > sign out of all "
                    "sessions, and run `claude /logout` on the host",
                    automated=False,
                    manual_url=OAUTH_URL,
                )
            ]
        if not ctx.admin_key(ADMIN_ENV):
            return [
                RevokeStep(
                    f"Disable the key in the Claude Console (or set {ADMIN_ENV})",
                    automated=False,
                    manual_url=KEYS_URL,
                )
            ]
        return [
            RevokeStep(
                "Find the key id by its partial key hint",
                automated=True,
                method=f"GET {base}/v1/organizations/api_keys",
            ),
            RevokeStep(
                "Set the key status to inactive",
                automated=True,
                method=f"POST {base}/v1/organizations/api_keys/{{api_key_id}}",
                manual_url=KEYS_URL,
            ),
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        if not any(s.automated for s in steps):
            return c.manual(secret, ctx, steps)
        if not secret.value:
            return c.failed(secret, ctx, steps, "secret value not available")
        raw = secret.value.reveal()
        base = c.endpoint(ctx, self.name, API)
        headers = self._headers(ctx.admin_key(ADMIN_ENV) or "")
        matches: list[str] = []
        after = None
        for _ in range(MAX_PAGES):
            q = {"limit": "1000", **({"after_id": after} if after else {})}
            resp = http.request(
                "GET",
                f"{base}/v1/organizations/api_keys?{urlencode(q)}",
                headers=headers,
                timeout=ctx.timeout,
            )
            body = resp.json()
            if resp.status != 200 or not isinstance(body, dict):
                return c.failed(secret, ctx, steps, "listing API keys failed", resp)
            data = [d for d in body.get("data") or [] if isinstance(d, dict)]
            matches += [d["id"] for d in data if c.match_redacted(raw, d.get("partial_key_hint"))]
            after = body.get("last_id")
            if not body.get("has_more") or not after:
                break
        if len(matches) != 1:
            what = "no key matched" if not matches else f"{len(matches)} keys matched"
            return c.failed(secret, ctx, steps, f"{what} the key hint; disable it manually")
        resp = http.request(
            "POST",
            f"{base}/v1/organizations/api_keys/{matches[0]}",
            headers=headers,
            json_body={"status": "inactive"},
            timeout=ctx.timeout,
        )
        body = resp.json()
        if resp.status == 200 and isinstance(body, dict) and body.get("status") == "inactive":
            return c.result(secret, ctx, steps, True, "status set to inactive", resp)
        return c.failed(secret, ctx, steps, "status update", resp)
