"""Google OAuth tokens and API keys.

OAuth access and refresh tokens: probe ``GET https://oauth2.googleapis.com/tokeninfo``
(access tokens only), revoke ``POST https://oauth2.googleapis.com/revoke`` with ``token=``.
Revoking an access token also revokes its refresh token. No admin credential needed.

API keys (AIza): probe ``GET https://generativelanguage.googleapis.com/v1beta/models`` with the
``x-goog-api-key`` header (most agent machines hold Gemini keys; a 403 means the key exists
but that API is not enabled for it, reported as unknown). Revoke through the API Keys API:
``GET https://apikeys.googleapis.com/v2/keys:lookupKey?keyString=`` then
``DELETE https://apikeys.googleapis.com/v2/{name}``. Needs an OAuth access token with the
cloud-platform scope and ``apikeys.keys.lookup`` + ``apikeys.keys.delete`` on the project, in
``CUTOFF_GOOGLE_ADMIN_TOKEN`` (for example from ``gcloud auth print-access-token``).

Docs: https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke
      https://cloud.google.com/api-keys/docs/reference/rest/v2/keys/lookupKey
      https://cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys/delete
      https://ai.google.dev/api/models
"""

from __future__ import annotations

from urllib.parse import quote, urlencode

from cutoff import http
from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

OAUTH = "https://oauth2.googleapis.com"
GEMINI = "https://generativelanguage.googleapis.com"
APIKEYS = "https://apikeys.googleapis.com"
ADMIN_ENV = "CUTOFF_GOOGLE_ADMIN_TOKEN"
KEYS_URL = "https://console.cloud.google.com/apis/credentials"
PERMISSIONS_URL = "https://myaccount.google.com/permissions"


class GoogleProvider(Provider):
    name = "google"
    kinds = ("google_api_key", "google_oauth_access", "google_oauth_refresh")
    auto_kinds = kinds

    def _url(self, ctx: ProviderContext, service: str) -> str:
        default = {"oauth2": OAUTH, "generativelanguage": GEMINI, "apikeys": APIKEYS}[service]
        return c.endpoint(ctx, self.name, default, service)

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        raw = secret.value.reveal()
        if secret.kind == "google_oauth_refresh":
            return c.unsupported_probe(secret, "refresh tokens need the OAuth client secret")
        if secret.kind == "google_oauth_access":
            resp = http.request(
                "GET",
                self._url(ctx, "oauth2") + "/tokeninfo?" + urlencode({"access_token": raw}),
                timeout=ctx.timeout,
            )
            return c.by_status(secret, resp, revoked=(400, 401))
        resp = http.request(
            "GET",
            self._url(ctx, "generativelanguage") + "/v1beta/models?pageSize=1",
            headers={"x-goog-api-key": raw},
            timeout=ctx.timeout,
        )
        if resp.status in (400, 401) and "API_KEY_INVALID" in resp.text:
            return c.probe_result(secret, ProbeStatus.REVOKED, resp, "API_KEY_INVALID")
        if resp.status == 403:
            return c.probe_result(
                secret, ProbeStatus.UNKNOWN, resp, "key not permitted for the Gemini API"
            )
        return c.by_status(secret, resp, revoked=(401,))

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        if secret.kind != "google_api_key":
            return [
                RevokeStep(
                    "Revoke the OAuth grant at Google's revocation endpoint",
                    automated=True,
                    method=f"POST {self._url(ctx, 'oauth2')}/revoke",
                    manual_url=PERMISSIONS_URL,
                )
            ]
        api = self._url(ctx, "apikeys")
        if not ctx.admin_key(ADMIN_ENV):
            return [
                RevokeStep(
                    f"Delete the API key in the Cloud console (or set {ADMIN_ENV} to an OAuth "
                    "token with apikeys.keys.lookup and apikeys.keys.delete)",
                    automated=False,
                    manual_url=KEYS_URL,
                )
            ]
        return [
            RevokeStep(
                "Find the key's resource name",
                automated=True,
                method=f"GET {api}/v2/keys:lookupKey",
            ),
            RevokeStep(
                "Delete the key (recoverable for 30 days)",
                automated=True,
                method=f"DELETE {api}/v2/{{name}}",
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
        if secret.kind == "google_api_key":
            return self._delete_api_key(secret, ctx, steps)
        resp = http.request(
            "POST",
            self._url(ctx, "oauth2") + "/revoke",
            form={"token": secret.value.reveal()},
            timeout=ctx.timeout,
        )
        if resp.status == 200:
            return c.result(secret, ctx, steps, True, "revoked", resp)
        if resp.status == 400 and c.error_text(resp) == "invalid_token":
            return c.result(secret, ctx, steps, True, "token already invalid", resp)
        return c.failed(secret, ctx, steps, "oauth revoke", resp)

    def _delete_api_key(
        self, secret: Secret, ctx: ProviderContext, steps: list[RevokeStep]
    ) -> RevokeResult:
        api = self._url(ctx, "apikeys")
        auth = {"Authorization": f"Bearer {ctx.admin_key(ADMIN_ENV)}"}
        query = urlencode({"keyString": secret.value.reveal()})
        resp = http.request(
            "GET", f"{api}/v2/keys:lookupKey?{query}", headers=auth, timeout=ctx.timeout
        )
        body = resp.json() if resp.status == 200 else None
        name = body.get("name") if isinstance(body, dict) else None
        if not name:
            return c.failed(secret, ctx, steps, "lookupKey found no key", resp)
        resp = http.request(
            "DELETE", f"{api}/v2/{quote(name, safe='/')}", headers=auth, timeout=ctx.timeout
        )
        if resp.status == 200:
            return c.result(secret, ctx, steps, True, f"deleted {name}", resp)
        return c.failed(secret, ctx, steps, "API key delete", resp)
