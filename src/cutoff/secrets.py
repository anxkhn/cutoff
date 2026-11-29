"""Secret classification, extraction from config values and text, and re-reading a
secret from where the scanner found it (``resolve_ref``).

Nothing in this module prints or logs values. Callers wrap results in
``cutoff.models.Secret``/``SecretValue`` before they leave memory."""

from __future__ import annotations

import math
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass

from cutoff.models import SecretRef, SecretValue

_B = r"(?<![A-Za-z0-9_+/])"  # left boundary; + and / rule out base64 blobs
_E = r"(?![A-Za-z0-9_])"  # right boundary


@dataclass(frozen=True)
class Pattern:
    kind: str
    provider: str
    prefix: str  # literal prefix used by the fast byte scanner ("" = regex only)
    body: str  # regex for the whole token, starting at the prefix

    @property
    def rx(self) -> re.Pattern[str]:
        return _compiled(self.body)


_RX_CACHE: dict[str, re.Pattern[str]] = {}


def _compiled(body: str) -> re.Pattern[str]:
    rx = _RX_CACHE.get(body)
    if rx is None:
        rx = _RX_CACHE[body] = re.compile(body)
    return rx


# Order matters: more specific prefixes first.
PATTERNS: tuple[Pattern, ...] = (
    Pattern("github_pat_fine", "github", "github_pat_", r"github_pat_[A-Za-z0-9_]{40,255}"),
    Pattern("github_pat_classic", "github", "ghp_", r"ghp_[A-Za-z0-9]{36,251}"),
    Pattern("github_oauth", "github", "gho_", r"gho_[A-Za-z0-9]{36,251}"),
    Pattern("github_user_to_server", "github", "ghu_", r"ghu_[A-Za-z0-9]{36,251}"),
    Pattern("github_installation", "github", "ghs_", r"ghs_[A-Za-z0-9._]{36,251}"),
    Pattern("github_refresh", "github", "ghr_", r"ghr_[A-Za-z0-9]{36,251}"),
    Pattern(
        "anthropic_admin_key", "anthropic", "sk-ant-admin", r"sk-ant-admin\d*-[A-Za-z0-9_-]{20,}"
    ),
    Pattern("anthropic_api_key", "anthropic", "sk-ant-api", r"sk-ant-api\d*-[A-Za-z0-9_-]{20,}"),
    Pattern("anthropic_oauth", "anthropic", "sk-ant-oat", r"sk-ant-oat\d*-[A-Za-z0-9_-]{20,}"),
    Pattern("anthropic_oauth", "anthropic", "sk-ant-ort", r"sk-ant-ort\d*-[A-Za-z0-9_-]{20,}"),
    Pattern("openrouter_api_key", "openrouter", "sk-or-v1-", r"sk-or-v1-[A-Za-z0-9]{32,}"),
    Pattern("openai_project_key", "openai", "sk-proj-", r"sk-proj-[A-Za-z0-9_-]{20,}"),
    Pattern(
        "openai_service_account_key", "openai", "sk-svcacct-", r"sk-svcacct-[A-Za-z0-9_-]{20,}"
    ),
    Pattern("openai_admin_key", "openai", "sk-admin-", r"sk-admin-[A-Za-z0-9_-]{20,}"),
    Pattern("openai_api_key", "openai", "sk-", r"sk-[A-Za-z0-9]{20,}(?:T3BlbkFJ[A-Za-z0-9]{20,})?"),
    Pattern("slack_bot", "slack", "xoxb-", r"xoxb-[0-9A-Za-z-]{20,}"),
    Pattern("slack_user", "slack", "xoxp-", r"xoxp-[0-9A-Za-z-]{20,}"),
    Pattern("slack_app", "slack", "xapp-", r"xapp-[0-9A-Za-z-]{20,}"),
    Pattern("slack_other", "slack", "xoxa-", r"xoxa-[0-9A-Za-z-]{20,}"),
    Pattern("slack_other", "slack", "xoxe", r"xoxe(?:\.xox[a-z])?-[0-9A-Za-z-]{20,}"),
    Pattern("slack_other", "slack", "xoxr-", r"xoxr-[0-9A-Za-z-]{20,}"),
    Pattern("aws_access_key_id", "aws", "AKIA", r"AKIA[A-Z0-9]{16}"),
    Pattern("aws_access_key_id", "aws", "ASIA", r"ASIA[A-Z0-9]{16}"),
    Pattern("google_api_key", "google", "AIza", r"AIza[0-9A-Za-z_-]{35}"),
    Pattern("google_oauth_access", "google", "ya29.", r"ya29\.[0-9A-Za-z_.-]{20,}"),
    Pattern("google_oauth_refresh", "google", "1//", r"1//0[0-9A-Za-z_-]{38,}"),
    Pattern("xai_api_key", "xai", "xai-", r"xai-[A-Za-z0-9]{40,}"),
    Pattern("huggingface_token", "huggingface", "hf_", r"hf_[A-Za-z0-9]{30,}"),
    Pattern("stripe_secret_key", "stripe", "sk_live_", r"sk_live_[A-Za-z0-9]{20,}"),
    Pattern("stripe_restricted_key", "stripe", "rk_live_", r"rk_live_[A-Za-z0-9]{20,}"),
    Pattern("npm_token", "npm", "npm_", r"npm_[A-Za-z0-9]{36}"),
    Pattern("docker_pat", "docker", "dckr_pat_", r"dckr_pat_[A-Za-z0-9_-]{20,}"),
    Pattern("gitlab_pat", "gitlab", "glpat-", r"glpat-[A-Za-z0-9_-]{20,}"),
    Pattern("firecrawl_api_key", "firecrawl", "fc-", r"fc-[a-f0-9]{32}"),
    Pattern("perplexity_api_key", "perplexity", "pplx-", r"pplx-[A-Za-z0-9]{40,}"),
    Pattern("browserbase_api_key", "browserbase", "bb_live_", r"bb_live_[A-Za-z0-9_-]{20,}"),
    Pattern("context7_api_key", "context7", "ctx7sk", r"ctx7sk[-_][A-Za-z0-9-]{20,}"),
    Pattern("telegram_bot_token", "telegram", "", r"\d{8,10}:[A-Za-z0-9_-]{35}"),
)

KIND_LABELS = {
    "github_pat_fine": "GitHub fine-grained PAT",
    "github_pat_classic": "GitHub classic PAT",
    "github_oauth": "GitHub OAuth token",
    "github_user_to_server": "GitHub App user token",
    "github_installation": "GitHub App installation token",
    "github_refresh": "GitHub refresh token",
    "anthropic_admin_key": "Anthropic Admin API key",
    "anthropic_api_key": "Anthropic API key",
    "anthropic_oauth": "Anthropic OAuth token",
    "openrouter_api_key": "OpenRouter API key",
    "openai_project_key": "OpenAI project key",
    "openai_service_account_key": "OpenAI service account key",
    "openai_admin_key": "OpenAI Admin key",
    "openai_api_key": "OpenAI API key",
    "openai_oauth": "OpenAI OAuth token",
    "slack_bot": "Slack bot token",
    "slack_user": "Slack user token",
    "slack_app": "Slack app token",
    "slack_other": "Slack token",
    "telegram_bot_token": "Telegram bot token",
    "aws_access_key_id": "AWS access key id",
    "aws_secret_access_key": "AWS secret access key",
    "aws_session_token": "AWS session token",
    "google_api_key": "Google API key",
    "google_oauth_access": "Google OAuth access token",
    "google_oauth_refresh": "Google OAuth refresh token",
    "google_client_secret": "Google OAuth client secret",
    "xai_api_key": "xAI API key",
    "xai_oauth": "xAI OAuth token",
    "zai_api_key": "Z.ai (GLM) API key",
    "huggingface_token": "Hugging Face token",
    "stripe_secret_key": "Stripe secret key",
    "stripe_restricted_key": "Stripe restricted key",
    "npm_token": "npm token",
    "docker_pat": "Docker Hub PAT",
    "docker_registry_auth": "Docker registry credential",
    "gitlab_pat": "GitLab PAT",
    "firecrawl_api_key": "Firecrawl API key",
    "perplexity_api_key": "Perplexity API key",
    "browserbase_api_key": "Browserbase API key",
    "context7_api_key": "Context7 API key",
    "ssh_private_key": "SSH private key",
    "session_cookie": "Session cookie",
    "generic_secret": "Secret",
}

# Lower-case names that show up in key paths, env var names and auth.json keys.
PROVIDER_ALIASES = {
    "github": "github",
    "github-copilot": "github",
    "copilot": "github",
    "gh": "github",
    "anthropic": "anthropic",
    "claude": "anthropic",
    "openai": "openai",
    "codex": "openai",
    "xai": "xai",
    "grok": "xai",
    "zai": "zai",
    "zai-coding-plan": "zai",
    "zhipuai": "zai",
    "zhipu": "zai",
    "glm": "zai",
    "bigmodel": "zai",
    "google": "google",
    "gemini": "google",
    "vertex": "google",
    "slack": "slack",
    "telegram": "telegram",
    "aws": "aws",
    "bedrock": "aws",
    "amazon-bedrock": "aws",
    "openrouter": "openrouter",
    "huggingface": "huggingface",
    "hf": "huggingface",
    "stripe": "stripe",
    "npm": "npm",
    "docker": "docker",
    "firecrawl": "firecrawl",
    "perplexity": "perplexity",
    "pplx": "perplexity",
    "browserbase": "browserbase",
    "context7": "context7",
    "deepseek": "deepseek",
    "groq": "groq",
    "mistral": "mistral",
    "fireworks": "fireworks",
    "together": "together",
    "elevenlabs": "elevenlabs",
    "exa": "exa",
    "fal": "fal",
    "kimi": "moonshot",
    "moonshot": "moonshot",
    "minimax": "minimax",
    "cursor": "cursor",
    "opencode": "opencode",
    "hermes": "hermes",
}

_SECRET_NAME = re.compile(
    r"(?i)(?:^|[_.\-\s])(?:token|secret|password|passwd|pwd|pass|api[_-]?key|apikey|"
    r"access[_-]?key|private[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|bearer|authorization|credentials?|cookie|session|key|"
    r"access|refresh|auth|client[_-]?secret)$"
)
_NOT_SECRET_NAME = re.compile(
    r"(?i)(?:_|^)(?:path|file|url|uri|id|ids|model|host|port|user|users|username|name|"
    r"seconds|ttl|timeout|type|mode|env|enabled|hash|fingerprint|count|limit|expires|"
    r"expiry|expires_at|at|label|source|prefix|kind|format)$"
)
_ENV_REF = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{env:[^}]+\}|\{file:[^}]+\}|env:\S+)$")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-+/=.:~]+$")
_ASSIGN = re.compile(
    r"(?:(?<=\s)|^|(?<=[\"'(?&]))(?:--([A-Za-z][A-Za-z0-9_\-]*)(?:=|\s+)|([A-Za-z_][A-Za-z0-9_.\-]*)=)"
    r"(?:\"([^\"]+)\"|'([^']+)'|([^\s\"';|&]+))"
)
_URL_USERINFO = re.compile(
    r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}://[^/\s:@]{0,256}:([^@\s/]{1,512})@", re.I
)
_PLACEHOLDER = re.compile(r"(?i)x{5,}|<[^>]*>|\*{3,}|…|\.\.\.")
_PLACEHOLDER_WORD = re.compile(
    r"(?i)example|your|placeholder|redacted|dummy|changeme|replace[_-]?me|insert[_-]?here"
)
# Presigned URLs carry an access key id next to a signature, never the secret key.
_PRESIGNED_BEFORE = re.compile(
    r"(?i)(?:x-amz-credential|awsaccesskeyid|credential)(?:=|%3d)(?:%22|\")?$"
)
MAX_REF_BYTES = 8 * 1024 * 1024
MAX_BYTE_REF_LEN = 64 * 1024


def _segments(hint: str) -> list[str]:
    parts = re.split(r'[.\[\]"/\s]+', hint)
    return [p for p in parts if p]


def provider_from_hint(hint: str | None) -> str | None:
    if not hint:
        return None
    segs = [s.lower() for s in _segments(hint)]
    for s in segs:
        if s in PROVIDER_ALIASES:
            return PROVIDER_ALIASES[s]
    for s in segs:
        for tok in re.split(r"[_\-]+", s):
            if tok in PROVIDER_ALIASES:
                return PROVIDER_ALIASES[tok]
    return None


def _last_name(hint: str | None) -> str:
    if not hint:
        return ""
    segs = [s for s in _segments(hint) if not s.isdigit()]
    return segs[-1] if segs else ""


def is_secret_name(name: str | None) -> bool:
    if not name:
        return False
    last = _last_name(name)
    return bool(_SECRET_NAME.search(last)) and not _NOT_SECRET_NAME.search(last)


def _prefix_len(raw: str) -> int:
    return max(
        (len(p.prefix) for p in PATTERNS if p.prefix and raw.startswith(p.prefix)), default=0
    )


def looks_fake(raw: str) -> bool:
    """Placeholders and obviously synthetic values that should not count as secrets.

    A placeholder word only counts when it stands on its own (at the start of the value or
    right after a known prefix, or next to a separator), so random token bodies that happen
    to contain "your" or "dummy" are not dropped."""
    if _PLACEHOLDER.search(raw):
        return True
    bounds = {0, _prefix_len(raw)}
    for m in _PLACEHOLDER_WORD.finditer(raw):
        s, e = m.start(), m.end()
        if s in bounds or not raw[s - 1].isalnum() or e == len(raw) or not raw[e].isalnum():
            return True
    body = re.sub(r"^[a-z0-9]+[_\-.]", "", raw, count=1) if len(raw) > 12 else raw
    return len(body) >= 12 and len(set(body)) < 6


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _plausible_value(value: str) -> bool:
    v = value.strip()
    if len(v) < 8 or not _TOKENISH.match(v):
        return False
    lv = v.lower()
    if lv in {"true", "false", "null", "none", "yes", "no"} or v.isdigit():
        return False
    if _ENV_REF.match(v) or "://" in v or v.startswith(("/", "~", "./", "../")):
        return False
    if looks_fake(v):
        return False
    return _entropy(v) >= 2.5


def match_prefix(value: str) -> tuple[str, str] | None:
    for p in PATTERNS:
        if p.rx.fullmatch(value):
            return p.kind, p.provider
    return None


def classify(value: str, key_hint: str | None = None) -> tuple[str, str] | None:
    """Return (kind, provider) when ``value`` as a whole is a secret, else None."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or looks_fake(v):
        return None
    hint_provider = provider_from_hint(key_hint)
    hint_l = (key_hint or "").lower()
    found = match_prefix(v)
    if found:
        kind, provider = found
        if (
            kind == "openai_api_key"
            and hint_provider
            and hint_provider not in {"openai", "github", "opencode", "hermes"}
        ):
            return f"{hint_provider}_api_key", hint_provider
        return found
    if not key_hint:
        return None
    last = _last_name(key_hint).lower()
    if "aws_secret_access_key" in last or last == "secretaccesskey":
        if re.fullmatch(r"[A-Za-z0-9/+=]{40}", v):
            return "aws_secret_access_key", "aws"
    if "aws_session_token" in last or last == "sessiontoken":
        if len(v) >= 100:
            return "aws_session_token", "aws"
    if not _plausible_value(v):
        return None
    if hint_provider == "zai" or re.search(r"glm|zai|zhipu|bigmodel", hint_l):
        if is_secret_name(key_hint):
            return "zai_api_key", "zai"
    if hint_provider == "xai" and (_JWT.match(v) or re.search(r"access|refresh|oauth", last)):
        return "xai_oauth", "xai"
    if hint_provider and re.search(r"(?:^|_)(?:access|refresh|oauth|id_token)", last):
        return f"{hint_provider}_oauth", hint_provider
    if last == "client_secret" and hint_provider == "google":
        return "google_client_secret", "google"
    if is_secret_name(key_hint) and _generic_ok(v, last):
        return "generic_secret", hint_provider or "generic"
    return None


_PASSWORD_NAME = re.compile(r"(?i)(?:^|[_.\-])(?:password|passwd|pwd|pass|secret)$")
_VERSION = re.compile(r"v?\d+(?:\.\d+)+(?:[-+.][A-Za-z0-9.]+)?")
_HUMP = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def _identifier_like(v: str) -> bool:
    """Model ids, keybindings, camelCase handlers: every part is a word or a short number."""
    parts = [h for chunk in re.split(r"[^A-Za-z0-9]+", v) if chunk for h in _HUMP.findall(chunk)]
    if not parts or len(parts) > 6 or "".join(parts) != re.sub(r"[^A-Za-z0-9]", "", v):
        return False
    for p in parts:
        if p.isdigit():
            if len(p) > 4:
                return False
        elif len(p) < 2 or not p[1:].islower():
            return False
    return sum(len(p) for p in parts) / len(parts) >= 3


def _generic_ok(v: str, last: str) -> bool:
    """A value under a secret-ish name only counts as a secret when it does not read like an
    ordinary identifier. Password fields accept any plausible value."""
    if _VERSION.fullmatch(v):
        return False
    if _PASSWORD_NAME.search(last):
        return True
    if _identifier_like(v):
        return False
    return any(c.isdigit() for c in v) or len(v) >= 16


@dataclass(frozen=True)
class Extracted:
    raw: str
    kind: str
    provider: str


def presigned_at(text: str | bytes, start: int) -> bool:
    """True when the AWS key id at ``start`` is the ``X-Amz-Credential=``/``AWSAccessKeyId=``
    parameter of a presigned URL: a third party's key id, useless without its secret."""
    before = text[max(0, start - 24) : start]
    if isinstance(before, bytes):
        before = before.decode("ascii", "replace")
    return bool(_PRESIGNED_BEFORE.search(before))


def _matches(text: str) -> list[tuple[int, int, Pattern]]:
    """Non-overlapping known-prefix matches: earliest start wins, then pattern order, so a
    rotation token ``xoxe.xoxp-...`` is not also reported as its ``xoxp-...`` tail."""
    cands: list[tuple[int, int, int, Pattern]] = []
    for order, p in enumerate(PATTERNS):
        rx = _compiled(_B + "(?:" + p.body + ")" + _E)
        for m in rx.finditer(text):
            cands.append((m.start(), order, m.end(), p))
    out: list[tuple[int, int, Pattern]] = []
    end = -1
    for start, _, stop, p in sorted(cands, key=lambda c: (c[0], c[1])):
        if start < end:
            continue
        out.append((start, stop, p))
        end = stop
    return out


def find_in_text(text: str) -> Iterator[tuple[str, str, str, int]]:
    """Yield (raw, kind, provider, offset) for every known-prefix secret in free text, in
    offset order. AWS key ids inside presigned URLs are skipped (see ``find_presigned``)."""
    for start, stop, p in _matches(text):
        raw = text[start:stop]
        if looks_fake(raw):
            continue
        if p.kind == "aws_access_key_id" and presigned_at(text, start):
            continue
        yield raw, p.kind, p.provider, start


def find_presigned(text: str) -> Iterator[tuple[str, int]]:
    """Yield (key_id, offset) for AWS key ids that sit in presigned URL parameters."""
    for start, stop, p in _matches(text):
        if p.kind == "aws_access_key_id" and presigned_at(text, start):
            raw = text[start:stop]
            if not looks_fake(raw):
                yield raw, start


def extract_secrets(value: str, key_hint: str | None = None) -> list[Extracted]:
    """All secrets inside a config value, in a deterministic order.

    The order is part of the ``SecretRef`` contract: a locator ending in ``#n`` means
    "the n-th result of extract_secrets(value at locator, locator without #n)"."""
    if not isinstance(value, str) or not value.strip():
        return []
    whole = classify(value, key_hint)
    if whole:
        return [Extracted(value.strip(), *whole)]
    out: list[Extracted] = []
    seen: set[str] = set()

    def add(raw: str, kind: str, provider: str) -> None:
        if raw not in seen:
            seen.add(raw)
            out.append(Extracted(raw, kind, provider))

    m = re.match(r"^\s*(?:Bearer|Basic|Token|token|bearer)\s+(\S+)\s*$", value)
    if m:
        tok = m.group(1)
        found = classify(tok, key_hint) or (
            ("generic_secret", provider_from_hint(key_hint) or "generic")
            if _plausible_value(tok)
            else None
        )
        if found:
            add(tok, *found)
            return out
    for raw, kind, provider, _ in sorted(find_in_text(value), key=lambda t: t[3]):
        add(raw, kind, provider)
    for am in _ASSIGN.finditer(value):
        name = am.group(1) or am.group(2)
        raw = am.group(3) or am.group(4) or am.group(5) or ""
        if raw in seen or not is_secret_name(name):
            continue
        found = classify(raw, name)
        if found and (found[0] != "generic_secret" or _strong(raw)):
            add(raw, *found)
    for um in _URL_USERINFO.finditer(value):
        raw = um.group(1)
        if match_prefix(raw):
            add(raw, *match_prefix(raw))
        elif _plausible_value(raw):
            add(raw, "generic_secret", provider_from_hint(key_hint) or "generic")
    return out


def _strong(raw: str) -> bool:
    return (
        len(raw) >= 12
        and any(c.isdigit() for c in raw)
        and any(c.isalpha() for c in raw)
        and _entropy(raw) >= 3.0
    )


def _split_locator(locator: str | None) -> tuple[str | None, int | None]:
    if locator and "#" in locator:
        base, _, idx = locator.rpartition("#")
        if idx.isdigit():
            return base, int(idx)
    return locator, None


def _pick(value: object, hint: str | None, index: int | None) -> str | None:
    if not isinstance(value, str):
        return None
    if index is None:
        return value.strip()
    found = extract_secrets(value, hint)
    return found[index].raw if index < len(found) else None


def _aws_profile(text: str, section: str) -> str | None:
    import configparser

    cp = configparser.RawConfigParser(strict=False, inline_comment_prefixes=("#", ";"))
    cp.read_string(text)
    if not cp.has_section(section):
        return None
    get = lambda k: (cp.get(section, k, fallback="") or "").strip()  # noqa: E731
    parts = [get("aws_access_key_id"), get("aws_secret_access_key"), get("aws_session_token")]
    if not parts[0]:
        return None
    return ":".join(p for p in parts if p) if parts[1] else parts[0]


class RefError(Exception):
    """Why a SecretRef could not be re-read. Messages name paths and locators, never values."""


_FILE_TYPES = {
    stat.S_IFIFO: "a FIFO",
    stat.S_IFCHR: "a character device",
    stat.S_IFBLK: "a block device",
    stat.S_IFSOCK: "a socket",
    stat.S_IFDIR: "a directory",
    stat.S_IFLNK: "a symlink",
}


def _not_regular(mode: int) -> str | None:
    if stat.S_ISREG(mode):
        return None
    return _FILE_TYPES.get(stat.S_IFMT(mode), "not a regular file")


def read_file_bounded(
    path: str | os.PathLike[str],
    limit: int = MAX_REF_BYTES,
    offset: int | None = None,
    length: int | None = None,
) -> bytes:
    """Read a regular file without ever blocking or reading unbounded data.

    Symlinks are resolved first (a symlinked dotfile is fine); the target is checked with
    ``lstat`` and opened with ``O_NONBLOCK | O_NOFOLLOW``, and ``fstat`` confirms it is still
    a regular file, so FIFOs, devices and sockets are refused instead of blocking. Whole-file
    reads stop at ``limit`` bytes; ``offset``/``length`` reads exactly that range."""
    real = os.path.realpath(path)
    try:
        st = os.lstat(real)
    except FileNotFoundError as e:
        raise RefError(f"{path} does not exist") from e
    except OSError as e:
        raise RefError(f"cannot stat {path}: {e.strerror or type(e).__name__}") from e
    what = _not_regular(st.st_mode)
    if what:
        raise RefError(f"{path} is {what}, not a regular file; refusing to read it")
    if offset is not None:
        if offset < 0 or length is None or length < 0 or length > MAX_BYTE_REF_LEN:
            raise RefError(f"bad byte range {offset}:{length} for {path}")
    elif st.st_size > limit:
        raise RefError(f"{path} is {st.st_size} bytes, over the {limit} byte limit")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(real, flags)
    except OSError as e:
        raise RefError(f"cannot open {path}: {e.strerror or type(e).__name__}") from e
    try:
        what = _not_regular(os.fstat(fd).st_mode)
        if what:
            raise RefError(f"{path} is {what}, not a regular file; refusing to read it")
        if offset is not None:
            return os.pread(fd, length or 0, offset)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(1 << 20, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise RefError(f"{path} grew past the {limit} byte limit while reading")
        return b"".join(chunks)
    except OSError as e:
        raise RefError(f"cannot read {path}: {e.strerror or type(e).__name__}") from e
    finally:
        os.close(fd)


def resolve_ref(ref: SecretRef) -> SecretValue | None:
    """Re-read a secret from where the scanner found it. Returns None when it is gone or
    cannot be read safely; ``resolve_ref_checked`` raises ``RefError`` with the reason.

    Locators joined with ``+`` (``env`` and ``file_env`` refs) resolve each name and join
    the values with ``:``; the scanner uses this for AWS (``AKID:SECRET[:SESSION_TOKEN]``).
    ``file_aws`` refs name an INI profile section and resolve the same way."""
    try:
        return resolve_ref_checked(ref)
    except RefError:
        return None
    except Exception:  # never let a hostile ref break the caller
        return None


def resolve_ref_checked(ref: SecretRef) -> SecretValue:
    """Like ``resolve_ref`` but raises ``RefError`` explaining why nothing was resolved.

    Only regular files are read (never FIFOs, devices or sockets), whole files up to
    ``MAX_REF_BYTES`` and ``byte:OFF:LEN`` refs exactly (at most ``MAX_BYTE_REF_LEN``)."""
    from cutoff.scan import parsers

    def found(raw: str | None, what: str) -> SecretValue:
        if not raw:
            raise RefError(what)
        return SecretValue(raw)

    if ref.kind == "env":
        names = (ref.locator or "").split("+")
        vals = [os.environ.get(n, "") for n in names]
        return found(":".join(v for v in vals if v) if vals[0] else None, f"${names[0]} is unset")
    if not ref.path:
        raise RefError(f"{ref.kind} ref has no path")
    where = f"{ref.path} {ref.locator or ''}".strip()
    try:
        if ref.kind == "file_text":
            if ref.locator and ref.locator.startswith("byte:"):
                _, off, ln = ref.locator.split(":")
                data = read_file_bounded(ref.path, offset=int(off), length=int(ln))
                if len(data) != int(ln):
                    raise RefError(f"{where}: file is shorter than the byte range")
            else:
                data = read_file_bounded(ref.path)
            return found(data.decode("utf-8", "replace"), f"{where}: empty")
        text = read_file_bounded(ref.path).decode("utf-8", "replace").removeprefix("\ufeff")
        if ref.kind == "file_aws":
            raw = _aws_profile(text, ref.locator or "default")
            return found(raw, f"{where}: no such profile or no access key id")
        if ref.kind == "file_env" and ref.locator and "+" in ref.locator:
            vals = [parsers.env_lookup(text, n) or "" for n in ref.locator.split("+")]
            return found(":".join(v for v in vals if v) if vals[0] else None, f"{where}: unset")
        base, index = _split_locator(ref.locator)
        if ref.kind == "file_env":
            value = parsers.env_lookup(text, base or "")
        elif ref.kind in {"file_json", "file_yaml", "file_toml"}:
            fmt = ref.kind.removeprefix("file_")
            value = parsers.get_path(parsers.load_structured(text, fmt), base or "")
        else:
            raise RefError(f"unknown ref kind {ref.kind!r}")
        return found(_pick(value, base, index), f"{where}: no secret at this locator")
    except RefError:
        raise
    except (ValueError, UnicodeError, IndexError, KeyError) as e:
        raise RefError(f"{where}: {type(e).__name__}") from e
    except RecursionError as e:
        raise RefError(f"{where}: document nested too deeply") from e
    except Exception as e:  # yaml/toml parse errors
        raise RefError(f"{where}: cannot parse ({type(e).__name__})") from e
