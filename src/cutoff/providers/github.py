"""GitHub tokens.

Probe: ``GET /user`` for user tokens, ``GET /installation/repositories`` for installation
tokens (ghs_). Revoke: ``POST /credentials/revoke`` (unauthenticated, up to 1000 tokens per
call, accepts ghp_, github_pat_, gho_, ghu_, ghr_; authenticated calls get 403) and
``DELETE /installation/token`` authenticated with the ghs_ token itself. No admin credential
is needed. Revocation through the credentials API is permanent and owners are notified.

Docs: https://docs.github.com/en/rest/credentials/revoke
      https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token
"""

from __future__ import annotations

from cutoff import http
from cutoff.models import ProbeResult, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

API = "https://api.github.com"
KEYS_URL = "https://github.com/settings/tokens"
HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
BATCH_LIMIT = 1000
CREDENTIALS_API_KINDS = (
    "github_pat_classic",
    "github_pat_fine",
    "github_oauth",
    "github_user_to_server",
    "github_refresh",
)


class GitHubProvider(Provider):
    name = "github"
    kinds = (*CREDENTIALS_API_KINDS, "github_installation")
    auto_kinds = kinds

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        if secret.kind == "github_refresh":
            return c.unsupported_probe(secret, "refresh tokens need the app's client secret")
        path = "/installation/repositories?per_page=1"
        if secret.kind != "github_installation":
            path = "/user"
        resp = http.request(
            "GET",
            c.endpoint(ctx, self.name, API) + path,
            headers={**HEADERS, "Authorization": f"Bearer {secret.value.reveal()}"},
            timeout=ctx.timeout,
        )
        return c.by_status(secret, resp)

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        base = c.endpoint(ctx, self.name, API)
        if secret.kind == "github_installation":
            return [
                RevokeStep(
                    "Revoke the installation token using the token itself",
                    automated=True,
                    method=f"DELETE {base}/installation/token",
                )
            ]
        return [
            RevokeStep(
                "Submit the token to GitHub's credential revocation API (permanent)",
                automated=True,
                method=f"POST {base}/credentials/revoke",
                manual_url=KEYS_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        return self.revoke_batch([secret], ctx)[0]

    def revoke_batch(self, secrets: list[Secret], ctx: ProviderContext) -> list[RevokeResult]:
        """Revoke many tokens with one credentials API call per 1000 tokens."""
        out: dict[int, RevokeResult] = {}
        batch: list[int] = []
        for i, s in enumerate(secrets):
            steps = self.plan(s, ctx)
            if ctx.dry_run:
                out[i] = c.dry_run(s, ctx, steps)
            elif not s.value:
                out[i] = c.failed(s, ctx, steps, "secret value not available")
            elif s.kind == "github_installation":
                out[i] = self._revoke_installation(s, ctx, steps)
            else:
                batch.append(i)
        for start in range(0, len(batch), BATCH_LIMIT):
            chunk = batch[start : start + BATCH_LIMIT]
            resp = http.request(
                "POST",
                c.endpoint(ctx, self.name, API) + "/credentials/revoke",
                headers=HEADERS,
                json_body={"credentials": [secrets[i].value.reveal() for i in chunk]},
                timeout=ctx.timeout,
            )
            for i in chunk:
                s = secrets[i]
                if resp.status == 202:
                    out[i] = c.result(s, ctx, self.plan(s, ctx), True, "accepted", resp)
                else:
                    out[i] = c.failed(s, ctx, self.plan(s, ctx), "credentials API", resp)
        return [out[i] for i in range(len(secrets))]

    def _revoke_installation(
        self, secret: Secret, ctx: ProviderContext, steps: list[RevokeStep]
    ) -> RevokeResult:
        resp = http.request(
            "DELETE",
            c.endpoint(ctx, self.name, API) + "/installation/token",
            headers={**HEADERS, "Authorization": f"Bearer {secret.value.reveal()}"},
            timeout=ctx.timeout,
        )
        if resp.status == 204:
            return c.result(secret, ctx, steps, True, "installation token revoked", resp)
        if resp.status == 401:
            return c.result(secret, ctx, steps, True, "token already invalid", resp)
        return c.failed(secret, ctx, steps, "installation token revoke", resp)
