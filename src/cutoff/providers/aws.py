"""AWS access keys, signed with SigV4 using only the standard library.

Probe: STS ``GetCallerIdentity`` (needs no permissions; an inactive or deleted key gets
``InvalidClientTokenId``). The secret value may be ``AKID``, ``AKID:SECRET`` or
``AKID:SECRET:SESSION_TOKEN``; probing needs the secret half.

Revoke a long-term key (AKIA): with admin credentials, IAM ``GetAccessKeyLastUsed`` finds the
owning user, then ``UpdateAccessKey Status=Inactive`` (reversible). Without admin credentials
but with the key's own secret, the key tries to deactivate itself (works only if its policy
allows ``iam:UpdateAccessKey`` on itself).

Revoke temporary credentials (ASIA): ``GetCallerIdentity`` with the session finds the role or
user, then ``PutRolePolicy``/``PutUserPolicy`` attaches the ``AWSRevokeOlderSessions`` deny
policy with an ``aws:TokenIssueTime`` condition, like the console's "Revoke active sessions".

Admin credentials: ``CUTOFF_AWS_ADMIN_ACCESS_KEY_ID``, ``CUTOFF_AWS_ADMIN_SECRET_ACCESS_KEY``
and optionally ``CUTOFF_AWS_ADMIN_SESSION_TOKEN``, needing ``iam:GetAccessKeyLastUsed``,
``iam:UpdateAccessKey``, ``iam:PutRolePolicy`` and ``iam:PutUserPolicy``.

Docs: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
      https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html
      https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccessKeyLastUsed.html
      https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html
      https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from cutoff import http
from cutoff.models import ProbeResult, ProbeStatus, RevokeResult, RevokeStep, Secret
from cutoff.providers import _common as c
from cutoff.providers.base import Provider, ProviderContext

STS = "https://sts.amazonaws.com"
IAM = "https://iam.amazonaws.com"
REGION = "us-east-1"
CONSOLE_URL = "https://console.aws.amazon.com/iam/home#/users"
ROLES_URL = "https://console.aws.amazon.com/iam/home#/roles"
ADMIN_ID = "CUTOFF_AWS_ADMIN_ACCESS_KEY_ID"
ADMIN_SECRET = "CUTOFF_AWS_ADMIN_SECRET_ACCESS_KEY"
ADMIN_TOKEN = "CUTOFF_AWS_ADMIN_SESSION_TOKEN"
REVOKE_POLICY = "AWSRevokeOlderSessions"
THROTTLE_CODES = {
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "ServiceUnavailable",
}
DEAD_CODES = {
    "InvalidClientTokenId",
    "ExpiredToken",
    "InvalidAccessKeyId",
    "UnrecognizedClientException",
}


def _q(s: str) -> str:
    return quote(s, safe="-_.~")


def sign(
    method: str,
    url: str,
    *,
    service: str,
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None = None,
    region: str = REGION,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    amz_date: str | None = None,
) -> dict[str, str]:
    """Return request headers with an AWS Signature Version 4 ``Authorization``."""
    parts = urlsplit(url)
    amz_date = amz_date or dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out = dict(headers or {})
    out["X-Amz-Date"] = amz_date
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    canon = {k.lower(): " ".join(v.split()) for k, v in out.items()}
    canon["host"] = parts.netloc
    signed = ";".join(sorted(canon))
    query = "&".join(
        f"{k}={v}"
        for k, v in sorted(
            (_q(k), _q(v)) for k, v in parse_qsl(parts.query, keep_blank_values=True)
        )
    )
    canonical = "\n".join(
        [
            method.upper(),
            quote(parts.path or "/", safe="/-_.~"),
            query,
            "".join(f"{k}:{canon[k]}\n" for k in sorted(canon)),
            signed,
            hashlib.sha256(body).hexdigest(),
        ]
    )
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = ("AWS4" + secret_access_key).encode()
    for part in (amz_date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, "
        f"SignedHeaders={signed}, Signature={sig}"
    )
    return out


@dataclass
class Creds:
    access_key_id: str
    secret_access_key: str | None = None
    session_token: str | None = None


def parse_value(raw: str) -> Creds:
    akid, _, rest = raw.partition(":")
    secret, _, token = rest.partition(":")
    return Creds(akid.strip(), secret.strip() or None, token.strip() or None)


def _xml(text: str, tag: str) -> str | None:
    m = re.search(rf"<{tag}>([^<]*)</{tag}>", text)
    return m.group(1) if m else None


def _throttled(resp: http.Response) -> bool | None:
    """AWS reports throttling as HTTP 400 with a Throttling code; None defers to status."""
    return True if _xml(resp.text, "Code") in THROTTLE_CODES else None


class AWSProvider(Provider):
    name = "aws"
    kinds = ("aws_access_key_id", "aws_secret_access_key", "aws_session_token")
    auto_kinds = ("aws_access_key_id",)

    def _url(self, ctx: ProviderContext, service: str) -> str:
        return c.endpoint(ctx, self.name, STS if service == "sts" else IAM, service) + "/"

    def _admin(self, ctx: ProviderContext) -> Creds | None:
        akid, secret = ctx.admin_key(ADMIN_ID), ctx.admin_key(ADMIN_SECRET)
        if akid and secret:
            return Creds(akid, secret, ctx.admin_key(ADMIN_TOKEN))
        return None

    def _call(
        self, ctx: ProviderContext, service: str, creds: Creds, params: dict[str, str]
    ) -> http.Response:
        url = self._url(ctx, service)
        version = "2011-06-15" if service == "sts" else "2010-05-08"
        body = urlencode({**params, "Version": version}).encode()
        headers = sign(
            "POST",
            url,
            service=service,
            access_key_id=creds.access_key_id,
            secret_access_key=creds.secret_access_key or "",
            session_token=creds.session_token,
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        )
        return http.request("POST", url, headers=headers, data=body, timeout=ctx.timeout)

    def _creds(self, secret: Secret) -> Creds | None:
        if not secret.value or secret.kind != "aws_access_key_id":
            return None
        return parse_value(secret.value.reveal())

    def probe(self, secret: Secret, ctx: ProviderContext) -> ProbeResult:
        if not secret.value:
            return c.no_value(secret)
        creds = self._creds(secret)
        if not creds or not creds.secret_access_key:
            return c.unsupported_probe(secret, "probing needs both the access key id and secret")
        resp = self._call(ctx, "sts", creds, {"Action": "GetCallerIdentity"})
        if resp.status == 200:
            return c.probe_result(secret, ProbeStatus.LIVE, resp, _xml(resp.text, "Arn"))
        code = _xml(resp.text, "Code") or ""
        if code in DEAD_CODES:
            return c.probe_result(secret, ProbeStatus.REVOKED, resp, code)
        res = c.probe_result(secret, ProbeStatus.UNKNOWN, resp, code or f"HTTP {resp.status}")
        if code in THROTTLE_CODES and not getattr(res, "retryable", False):
            c.mark(res, resp, retryable=True)
        return res

    def plan(self, secret: Secret, ctx: ProviderContext) -> list[RevokeStep]:
        creds = self._creds(secret)
        admin = self._admin(ctx)
        iam = self._url(ctx, "iam")
        if not creds:
            what = (
                "secret access key" if secret.kind == "aws_secret_access_key" else "session token"
            )
            return [
                RevokeStep(
                    f"A {what} alone cannot be traced to its key id: find the matching access "
                    "key in the IAM console (Users > Security credentials) and deactivate it, or "
                    "revoke the role's active sessions",
                    automated=False,
                    manual_url=CONSOLE_URL,
                )
            ]
        if creds.access_key_id.startswith("ASIA"):
            if admin and creds.secret_access_key and creds.session_token:
                return [
                    RevokeStep(
                        "Find the role or user behind the session",
                        automated=True,
                        method=f"POST {self._url(ctx, 'sts')} GetCallerIdentity",
                    ),
                    RevokeStep(
                        f"Attach the {REVOKE_POLICY} deny policy (aws:TokenIssueTime) to it",
                        automated=True,
                        method=f"POST {iam} PutRolePolicy|PutUserPolicy",
                        manual_url=ROLES_URL,
                    ),
                ]
            return [
                RevokeStep(
                    "Temporary credentials: in the IAM console open the role, choose Revoke "
                    f"sessions > Revoke active sessions (needs the session token and {ADMIN_ID} "
                    "to automate)",
                    automated=False,
                    manual_url=ROLES_URL,
                )
            ]
        if admin:
            return [
                RevokeStep(
                    "Find the IAM user that owns the key",
                    automated=True,
                    method=f"POST {iam} GetAccessKeyLastUsed",
                ),
                RevokeStep(
                    "Deactivate the key (reversible)",
                    automated=True,
                    method=f"POST {iam} UpdateAccessKey Status=Inactive",
                    manual_url=CONSOLE_URL,
                ),
            ]
        if creds.secret_access_key:
            return [
                RevokeStep(
                    "Ask the key to deactivate itself (needs iam:UpdateAccessKey on itself)",
                    automated=True,
                    method=f"POST {iam} UpdateAccessKey Status=Inactive",
                    manual_url=CONSOLE_URL,
                )
            ]
        return [
            RevokeStep(
                f"Deactivate the key in the IAM console (or set {ADMIN_ID} and {ADMIN_SECRET})",
                automated=False,
                manual_url=CONSOLE_URL,
            )
        ]

    def revoke(self, secret: Secret, ctx: ProviderContext) -> RevokeResult:
        steps = self.plan(secret, ctx)
        if ctx.dry_run:
            return c.dry_run(secret, ctx, steps)
        if not any(s.automated for s in steps):
            return c.manual(secret, ctx, steps)
        creds = self._creds(secret)
        admin = self._admin(ctx)
        if creds.access_key_id.startswith("ASIA"):
            return self._revoke_sessions(secret, ctx, steps, creds, admin)
        params = {"Action": "UpdateAccessKey", "AccessKeyId": creds.access_key_id}
        signer = creds
        if admin:
            resp = self._call(
                ctx,
                "iam",
                admin,
                {"Action": "GetAccessKeyLastUsed", "AccessKeyId": creds.access_key_id},
            )
            user = _xml(resp.text, "UserName") if resp.status == 200 else None
            if not user:
                return c.failed(
                    secret,
                    ctx,
                    steps,
                    "GetAccessKeyLastUsed found no owner",
                    resp,
                    retryable=_throttled(resp),
                )
            params["UserName"] = user
            signer = admin
        resp = self._call(ctx, "iam", signer, {**params, "Status": "Inactive"})
        if resp.status == 200:
            return c.result(secret, ctx, steps, True, "access key set to Inactive", resp)
        return c.failed(
            secret,
            ctx,
            steps,
            f"UpdateAccessKey {_xml(resp.text, 'Code') or ''}".strip(),
            resp,
            retryable=_throttled(resp),
        )

    def _revoke_sessions(
        self,
        secret: Secret,
        ctx: ProviderContext,
        steps: list[RevokeStep],
        creds: Creds,
        admin: Creds,
    ) -> RevokeResult:
        resp = self._call(ctx, "sts", creds, {"Action": "GetCallerIdentity"})
        arn = _xml(resp.text, "Arn") if resp.status == 200 else None
        if not arn:
            return c.failed(
                secret,
                ctx,
                steps,
                "could not identify the session's principal",
                resp,
                retryable=_throttled(resp),
            )
        kind, _, rest = arn.split(":", 5)[-1].partition("/")
        cutoff_at = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=30)
        policy = {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {"aws:TokenIssueTime": cutoff_at.strftime("%Y-%m-%dT%H:%M:%SZ")}
                },
            },
        }
        if kind == "assumed-role":
            params = {"Action": "PutRolePolicy", "RoleName": rest.split("/")[0]}
        elif kind == "user":
            params = {"Action": "PutUserPolicy", "UserName": rest.split("/")[-1]}
        else:
            return c.failed(secret, ctx, steps, f"cannot revoke sessions for a {kind} principal")
        params |= {"PolicyName": REVOKE_POLICY, "PolicyDocument": json.dumps(policy)}
        resp = self._call(ctx, "iam", admin, params)
        if resp.status == 200:
            target = params.get("RoleName") or params.get("UserName")
            return c.result(secret, ctx, steps, True, f"{REVOKE_POLICY} attached to {target}", resp)
        return c.failed(secret, ctx, steps, params["Action"], resp, retryable=_throttled(resp))
