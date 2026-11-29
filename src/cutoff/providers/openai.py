"""OpenAI API keys.

Probe: ``GET https://api.openai.com/v1/models`` (admin keys:
``GET /v1/organization/admin_api_keys?limit=1``). Revoke through the Admin API with an admin
key (``OPENAI_ADMIN_KEY``, an ``sk-admin-`` key with api_keys write): list projects
(``GET /v1/organization/projects``), list each project's keys
(``GET /v1/organization/projects/{project_id}/api_keys?owner_project_access=any``), match the
``redacted_value`` hint against the raw key, then
``DELETE /v1/organization/projects/{project_id}/api_keys/{api_key_id}`` (also covers
service-account keys). Admin keys: ``GET /v1/organization/admin_api_keys`` then
``DELETE /v1/organization/admin_api_keys/{key_id}``; a leaked admin key can delete itself.

Docs: https://platform.openai.com/docs/api-reference/project-api-keys
      https://platform.openai.com/docs/api-reference/admin-api-keys
      https://platform.openai.com/docs/api-reference/projects/list
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from urllib.parse import urlencode

from cutoff import http
from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.openai.com/v1"
ADMIN_ENV = "OPENAI_ADMIN_KEY"
KEYS_URL = "https://platform.openai.com/api-keys"
ADMIN_KEYS_URL = "https://platform.openai.com/settings/organization/admin-keys"
MAX_PAGES = 50


class _ListError(Exception):
    def __init__(self, path: str, resp: http.Response):
        super().__init__(path)
        self.path, self.resp = path, resp


class OpenAIProvider(Provider):
    name = "openai"
    kinds = (
        "openai_project_key",
        "openai_service_account_key",
        "openai_admin_key",
        "openai_api_key",
    )
    auto_kinds = kinds

    def _admin(self, secret: Secret, ctx: ProviderContext) -> str | None:
        key = ctx.admin_key(ADMIN_ENV)
        if not key and secret.kind == "openai_admin_key" and secret.value:
            key = secret.value.reveal()
        return key

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        path = "/models"
        if secret.kind == "openai_admin_key":
            path = "/organization/admin_api_keys?limit=1"
        resp = http.request(
            "GET",
            c.endpoint(ctx, self.name, API) + path,
            headers={"Authorization": f"Bearer {secret.value.reveal()}"},
            timeout=ctx.timeout,
        )
        return c.by_status(secret, resp)

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        base = c.endpoint(ctx, self.name, API)
        if not self._admin(secret, ctx):
            return [
                RevokeStep(
                    f"Delete the key in the OpenAI dashboard (or set {ADMIN_ENV} to an admin "
                    "key with API key write access)",
                    automated=False,
                    manual_url=KEYS_URL,
                )
            ]
        if secret.kind == "openai_admin_key":
            return [
                RevokeStep(
                    "Find the admin key by its redacted value",
                    automated=True,
                    method=f"GET {base}/organization/admin_api_keys",
                ),
                RevokeStep(
                    "Delete the admin key",
                    automated=True,
                    method=f"DELETE {base}/organization/admin_api_keys/{{key_id}}",
                    manual_url=ADMIN_KEYS_URL,
                ),
            ]
        return [
            RevokeStep(
                "Find the key's project and id by its redacted value",
                automated=True,
                method=f"GET {base}/organization/projects/{{project_id}}/api_keys",
            ),
            RevokeStep(
                "Delete the project API key",
                automated=True,
                method=f"DELETE {base}/organization/projects/{{project_id}}/api_keys/{{key_id}}",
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
        auth = {"Authorization": f"Bearer {self._admin(secret, ctx)}"}
        try:
            candidates = self._candidates(secret, ctx, auth)
        except _ListError as e:
            return c.failed(secret, ctx, steps, f"listing {e.path} failed", e.resp)
        matches = [p for p, hint in candidates if c.match_redacted(raw, hint)]
        if len(matches) != 1:
            what = "no key matched" if not matches else f"{len(matches)} keys matched"
            return c.failed(secret, ctx, steps, f"{what} the redacted value; delete it manually")
        resp = http.request("DELETE", base + matches[0], headers=auth, timeout=ctx.timeout)
        body = resp.json()
        if resp.status == 200 and isinstance(body, dict) and body.get("deleted"):
            return c.result(secret, ctx, steps, True, "deleted", resp)
        return c.failed(secret, ctx, steps, "delete", resp)

    def _candidates(
        self, secret: Secret, ctx: ProviderContext, auth: dict[str, str]
    ) -> list[tuple[str, str | None]]:
        if secret.kind == "openai_admin_key":
            path = "/organization/admin_api_keys"
            return [
                (f"{path}/{k['id']}", k.get("redacted_value")) for k in self._list(ctx, auth, path)
            ]
        out = []
        for project in self._list(ctx, auth, "/organization/projects"):
            path = f"/organization/projects/{project['id']}/api_keys"
            for k in self._list(ctx, auth, path, owner_project_access="any"):
                out.append((f"{path}/{k['id']}", k.get("redacted_value")))
        return out

    def _list(
        self, ctx: ProviderContext, auth: dict[str, str], path: str, **params: str
    ) -> Iterator[dict[str, Any]]:
        base = c.endpoint(ctx, self.name, API)
        after = None
        for _ in range(MAX_PAGES):
            q = {"limit": "100", **params, **({"after": after} if after else {})}
            resp = http.request(
                "GET", f"{base}{path}?{urlencode(q)}", headers=auth, timeout=ctx.timeout
            )
            body = resp.json()
            if resp.status != 200 or not isinstance(body, dict):
                raise _ListError(path, resp)
            data = body.get("data") or []
            yield from (d for d in data if isinstance(d, dict) and d.get("id"))
            after = body.get("last_id") or (data[-1].get("id") if data else None)
            if not body.get("has_more") or not after:
                return
