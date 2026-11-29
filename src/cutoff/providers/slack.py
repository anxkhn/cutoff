"""Slack tokens.

Probe: ``POST https://slack.com/api/auth.test``. Slack answers HTTP 200 with
``{"ok": false, "error": "invalid_auth" | "token_revoked" | ...}`` for dead tokens.
Revoke: ``POST https://slack.com/api/auth.revoke`` authenticated with the token itself
(no scopes, no admin credential). Revoking a bot token deactivates the bot user.
App-level tokens (xapp-) and refresh tokens are revoked from the app settings page.

Docs: https://docs.slack.dev/reference/methods/auth.revoke
      https://docs.slack.dev/reference/methods/auth.test
"""

from __future__ import annotations

from cutoff import http
from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://slack.com/api"
APPS_URL = "https://api.slack.com/apps"
DEAD_ERRORS = {
    "invalid_auth",
    "token_revoked",
    "token_expired",
    "account_inactive",
    "not_authed",
}
TRANSIENT_ERRORS = {
    "ratelimited",
    "internal_error",
    "fatal_error",
    "service_unavailable",
    "request_timeout",
}


def _revocable_by_api(secret: Secret) -> bool:
    if secret.kind in ("slack_bot", "slack_user"):
        return True
    raw = secret.value.reveal() if secret.value else ""
    return secret.kind == "slack_other" and raw.startswith(("xoxe.xoxb-", "xoxe.xoxp-"))


class SlackProvider(Provider):
    name = "slack"
    kinds = ("slack_bot", "slack_user", "slack_app", "slack_other")
    auto_kinds = ("slack_bot", "slack_user")

    def auto_revocable(self, secret: Secret) -> bool:
        return _revocable_by_api(secret)

    def _call(self, method: str, secret: Secret, ctx: ProviderContext) -> http.Response:
        return http.request(
            "POST",
            f"{c.endpoint(ctx, self.name, API)}/{method}",
            headers={"Authorization": f"Bearer {secret.value.reveal()}"},
            form={},
            timeout=ctx.timeout,
        )

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        resp = self._call("auth.test", secret, ctx)
        body = resp.json() if resp.status == 200 else None
        if isinstance(body, dict):
            if body.get("ok"):
                return c.probe_result(secret, ProbeStatus.LIVE, resp, "auth.test ok")
            err = str(body.get("error", ""))[:60]
            if err in DEAD_ERRORS:
                return c.probe_result(secret, ProbeStatus.REVOKED, resp, err)
            res = c.probe_result(secret, ProbeStatus.UNKNOWN, resp, err or "not ok")
            return c.mark(res, resp, retryable=err in TRANSIENT_ERRORS) if err else res
        return c.by_status(secret, resp, live=(), revoked=())

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        if _revocable_by_api(secret):
            return [
                RevokeStep(
                    "Revoke the token with auth.revoke, authenticated as itself",
                    automated=True,
                    method=f"POST {c.endpoint(ctx, self.name, API)}/auth.revoke",
                )
            ]
        return [
            RevokeStep(
                "Open the app at api.slack.com/apps, then Basic Information > App-Level "
                "Tokens (xapp-) or OAuth & Permissions > Revoke tokens, and revoke it",
                automated=False,
                manual_url=APPS_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        if not any(s.automated for s in steps):
            return c.manual(secret, ctx, steps)
        if not secret.value:
            return c.failed(secret, ctx, steps, "secret value not available")
        resp = self._call("auth.revoke", secret, ctx)
        body = resp.json() if resp.status == 200 else None
        if isinstance(body, dict) and body.get("ok") and body.get("revoked"):
            return c.result(secret, ctx, steps, True, "revoked", resp)
        if isinstance(body, dict) and body.get("error") in DEAD_ERRORS:
            return c.result(secret, ctx, steps, True, "token already invalid", resp)
        err = str(body.get("error", ""))[:60] if isinstance(body, dict) else ""
        transient = True if err in TRANSIENT_ERRORS else None
        return c.failed(
            secret, ctx, steps, f"auth.revoke failed {err}".strip(), resp, retryable=transient
        )
