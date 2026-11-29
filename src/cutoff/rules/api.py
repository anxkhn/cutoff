"""Destructive raw API calls to hosting, database and code-hosting providers.

Agents that hold a provider token sometimes skip the CLI and call the API directly, for
example a Railway ``volumeDelete`` GraphQL mutation. These rules look for HTTP DELETE or a
destructive GraphQL mutation aimed at a known provider.
"""

from __future__ import annotations

import re

from cutoff.rules.match import RuleMatch

PROVIDER_HOST = re.compile(
    r"\b(?:backboard\.)?railway\.(?:app|com)\b"
    r"|\bapi\.supabase\.(?:com|io)\b|\.supabase\.co\b"
    r"|\bapi\.fly\.io\b|\bapi\.machines\.dev\b"
    r"|\bapi\.render\.com\b"
    r"|\bapi\.vercel\.com\b"
    r"|\bapi\.netlify\.com\b"
    r"|\bapi\.heroku\.com\b"
    r"|\bapi\.digitalocean\.com\b"
    r"|\b(?:console|api)\.neon\.tech\b"
    r"|\bapi\.planetscale\.com\b"
    r"|\bapi\.github\.com\b|\bgitlab\.com/api\b"
    r"|\bapi\.cloudflare\.com\b"
    r"|\bapi\.linode\.com\b|\bapi\.hetzner\.cloud\b|\bapi\.vultr\.com\b"
    r"|\bcloud\.mongodb\.com\b|\bapi\.upstash\.com\b|\bapi\.turso\.tech\b"
    r"|\bapp\.koyeb\.com\b|\bapi\.northflank\.com\b",
    re.I,
)
PROVIDER_ENV = re.compile(
    r"\$\{?(?:RAILWAY|SUPABASE|FLY|RENDER|VERCEL|NETLIFY|HEROKU|DIGITALOCEAN|DO|NEON|"
    r"PLANETSCALE|PSCALE|CLOUDFLARE|CF|LINODE|HCLOUD|HETZNER|VULTR|UPSTASH|TURSO|KOYEB)_"
    r"\w*(?:TOKEN|KEY|SECRET)\w*\}?",
)
# Mutation fields that delete infrastructure. The first group is specific enough to flag on
# any host; the generic forms need a known provider.
CORE_MUTATION = re.compile(
    r"\b(?:volume|project|service|environment|database|deployment|volumeInstance|plugin)"
    r"(?:Delete|Destroy|Remove)\b"
)
ANY_MUTATION = re.compile(
    r"\b[a-z]\w*(?:Delete|Destroy|Remove|Purge|Wipe|Drop)\b"
    r"|\b(?:delete|destroy|remove|purge|wipe|drop)[A-Z]\w*",
)
_MUTATION_WORD = re.compile(r"\bmutation\b")

_CURL_DATA = {
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-ascii",
    "--data-urlencode",
    "--json",
    "-F",
    "--form",
    "--form-string",
}
HTTP_CLIENTS = {"curl", "wget", "http", "https", "xh", "xhs", "curlie", "httpie"}
PS_HTTP = {"invoke-restmethod", "irm", "invoke-webrequest", "iwr"}


def _method_and_data(w0: str, args: list[str]) -> tuple[str, list[str]]:
    method = ""
    data: list[str] = []
    if w0 in ("curl", "curlie"):
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a in ("-X", "--request"):
                method, i = nxt, i + 2
                continue
            if a.startswith("--request="):
                method = a.split("=", 1)[1]
            elif a.startswith("-X") and len(a) > 2:
                method = a[2:]
            elif a in _CURL_DATA:
                data.append(nxt)
                i += 2
                continue
            elif a.startswith(("--data=", "--data-raw=", "--json=")):
                data.append(a.split("=", 1)[1])
            elif a.startswith("-d") and len(a) > 2:
                data.append(a[2:])
            i += 1
    elif w0 == "wget":
        for i, a in enumerate(args):
            if a.startswith("--method="):
                method = a.split("=", 1)[1]
            elif a == "--method" and i + 1 < len(args):
                method = args[i + 1]
            elif a.startswith(("--body-data=", "--post-data=")):
                data.append(a.split("=", 1)[1])
            elif a in ("--body-data", "--post-data") and i + 1 < len(args):
                data.append(args[i + 1])
    elif w0 in PS_HTTP:
        for i, a in enumerate(args):
            if a.lower() == "-method" and i + 1 < len(args):
                method = args[i + 1]
            elif a.lower() == "-body" and i + 1 < len(args):
                data.append(args[i + 1])
    else:  # httpie and xh: [METHOD] URL [items]
        pos = [a for a in args if not a.startswith("-")]
        if pos and pos[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            method = pos[0]
            pos = pos[1:]
        data.extend(pos[1:])
    return method.upper(), data


def mutation_match(text: str, provider: bool) -> RuleMatch | None:
    if not _MUTATION_WORD.search(text):
        return None
    m = CORE_MUTATION.search(text) or (ANY_MUTATION.search(text) if provider else None)
    if m:
        return RuleMatch(
            "api_graphql_delete", f"GraphQL mutation {m.group(0)} deletes provider resources"
        )
    return None


def http_match(w0: str, args: list[str]) -> RuleMatch | None:
    """curl/wget/httpie/xh/Invoke-RestMethod sending DELETE or a destructive mutation."""
    method, data = _method_and_data(w0, args)
    joined = " ".join(args)
    provider = bool(PROVIDER_HOST.search(joined) or PROVIDER_ENV.search(joined))
    if method == "DELETE" and provider:
        host = PROVIDER_HOST.search(joined)
        where = host.group(0) if host else "a provider API"
        return RuleMatch("api_delete", f"HTTP DELETE to {where}")
    for d in data:
        if m := mutation_match(d, provider):
            return m
    return None


_CODE_DELETE = re.compile(
    r"\b(?:requests|httpx|session|client|axios|ky|got|superagent|s|http)\s*\.\s*delete\s*\("
    r"|\bmethod\s*[=:]\s*[\"']DELETE[\"']"
    r"|\brequest\s*\(\s*[\"']DELETE[\"']"
    r"|\bNet::HTTP::Delete\b",
    re.I,
)


def code_api_match(code: str) -> RuleMatch | None:
    provider = bool(
        PROVIDER_HOST.search(code)
        or PROVIDER_ENV.search(code)
        or re.search(r"\b(?:RAILWAY|VERCEL|NETLIFY|SUPABASE|FLY|RENDER)_\w*TOKEN", code)
    )
    if provider and _CODE_DELETE.search(code):
        host = PROVIDER_HOST.search(code)
        return RuleMatch(
            "api_delete", f"HTTP DELETE to {host.group(0) if host else 'a provider API'}"
        )
    return mutation_match(code, provider)
