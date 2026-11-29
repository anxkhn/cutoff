"""Property and fuzz tests for cutoff.secrets (stdlib random with fixed seeds)."""

from __future__ import annotations

import base64
import hashlib
import json
import random
import string
import uuid
from pathlib import Path

import pytest
import yaml

from cutoff import secrets as sec
from cutoff.models import fingerprint
from cutoff.scan.context import ScanContext
from tests.test_qa_robust_support import run_py

ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + "-_"
HEX = "0123456789abcdef"
SEED = 20261128


def _r(rng: random.Random, n: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _d(rng: random.Random, n: int) -> str:
    return rng.choice("123456789") + _r(rng, n - 1, string.digits)


# kind -> (provider, generator)
GEN = {
    "github_pat_fine": ("github", lambda g: f"github_pat_{_r(g, 22)}_{_r(g, 59)}"),
    "github_pat_classic": ("github", lambda g: "ghp_" + _r(g, 36)),
    "github_oauth": ("github", lambda g: "gho_" + _r(g, 36)),
    "github_user_to_server": ("github", lambda g: "ghu_" + _r(g, 36)),
    "github_installation": ("github", lambda g: "ghs_" + _r(g, 36)),
    "github_refresh": ("github", lambda g: "ghr_" + _r(g, 76)),
    "anthropic_admin_key": ("anthropic", lambda g: "sk-ant-admin01-" + _r(g, 93, URLSAFE) + "AA"),
    "anthropic_api_key": ("anthropic", lambda g: "sk-ant-api03-" + _r(g, 93, URLSAFE) + "AA"),
    "anthropic_oauth": ("anthropic", lambda g: "sk-ant-oat01-" + _r(g, 93, URLSAFE) + "AA"),
    "openrouter_api_key": ("openrouter", lambda g: "sk-or-v1-" + _r(g, 64, HEX)),
    "openai_project_key": ("openai", lambda g: "sk-proj-" + _r(g, 156, URLSAFE)),
    "openai_service_account_key": ("openai", lambda g: "sk-svcacct-" + _r(g, 156, URLSAFE)),
    "openai_admin_key": ("openai", lambda g: "sk-admin-" + _r(g, 100, URLSAFE)),
    "openai_api_key": ("openai", lambda g: "sk-" + _r(g, 48)),
    "slack_bot": ("slack", lambda g: f"xoxb-{_d(g, 12)}-{_d(g, 13)}-{_r(g, 24)}"),
    "slack_user": ("slack", lambda g: f"xoxp-{_d(g, 12)}-{_d(g, 12)}-{_d(g, 13)}-{_r(g, 32, HEX)}"),
    "slack_app": (
        "slack",
        lambda g: f"xapp-1-A{_r(g, 10, string.ascii_uppercase)}-{_r(g, 64, HEX)}",
    ),
    "slack_other": ("slack", lambda g: "xoxe.xoxp-1-" + _r(g, 140)),
    "aws_access_key_id": ("aws", lambda g: "AKIA" + _r(g, 16, string.ascii_uppercase + "234567")),
    "google_api_key": ("google", lambda g: "AIza" + _r(g, 35, URLSAFE)),
    "google_oauth_access": ("google", lambda g: "ya29." + _r(g, 120, URLSAFE)),
    "google_oauth_refresh": ("google", lambda g: "1//0" + _r(g, 96, URLSAFE)),
    "xai_api_key": ("xai", lambda g: "xai-" + _r(g, 80)),
    "huggingface_token": ("huggingface", lambda g: "hf_" + _r(g, 34)),
    "stripe_secret_key": ("stripe", lambda g: "sk_live_" + _r(g, 24)),
    "stripe_restricted_key": ("stripe", lambda g: "rk_live_" + _r(g, 24)),
    "npm_token": ("npm", lambda g: "npm_" + _r(g, 36)),
    "docker_pat": ("docker", lambda g: "dckr_pat_" + _r(g, 27, URLSAFE)),
    "gitlab_pat": ("gitlab", lambda g: "glpat-" + _r(g, 20, URLSAFE)),
    "firecrawl_api_key": ("firecrawl", lambda g: "fc-" + _r(g, 32, HEX)),
    "perplexity_api_key": ("perplexity", lambda g: "pplx-" + _r(g, 48)),
    "browserbase_api_key": ("browserbase", lambda g: "bb_live_" + _r(g, 27, URLSAFE)),
    "context7_api_key": ("context7", lambda g: "ctx7sk-" + _r(g, 36, ALNUM + "-")),
    "telegram_bot_token": ("telegram", lambda g: f"{_d(g, 10)}:{_r(g, 35, URLSAFE)}"),
}

NEUTRAL_HINTS = [None, "value", "config.data", "env.FOO", "mcp.server.args[2]", "x"]


def _clean(tok: str) -> bool:
    """Tokens a real provider could issue but the placeholder filter rejects are covered by
    test_real_token_with_placeholder_substring_is_dropped; keep the property about format."""
    return not sec._PLACEHOLDER.search(tok)


def test_every_kind_is_covered_by_a_generator():
    assert {p.kind for p in sec.PATTERNS} <= set(GEN) | {"anthropic_oauth"}


@pytest.mark.parametrize("kind", sorted(GEN))
def test_generated_tokens_classify_as_their_kind(kind):
    rng = random.Random(f"{SEED}-{kind}")
    provider, gen = GEN[kind]
    checked = 0
    for _ in range(60):
        tok = gen(rng)
        if not _clean(tok):
            continue
        hint = rng.choice(NEUTRAL_HINTS)
        pad = rng.choice(["", " ", "\n", "\t "])
        assert sec.classify(pad + tok + pad, hint) == (kind, provider), (kind, hint)
        found = list(sec.find_in_text(f'{{"k": "{tok}"}} and {tok}\n'))
        assert (kind, provider) in {(f[1], f[2]) for f in found}
        assert all(f[0] == tok for f in found if (f[1], f[2]) == (kind, provider))
        checked += 1
    assert checked >= 50


@pytest.mark.parametrize("kind", sorted(GEN))
def test_truncated_or_corrupted_tokens_are_not_that_kind(kind):
    rng = random.Random(f"{SEED}-near-{kind}")
    provider, gen = GEN[kind]
    for _ in range(30):
        tok = gen(rng)
        for bad in (tok[:5], tok[:-1] + "!", "!" + tok[1:], tok + "!", tok[:4] + " " + tok[4:]):
            got = sec.classify(bad)
            assert got is None or got[0] != kind, (kind, bad)


@pytest.mark.parametrize(
    "kind,short",
    [
        ("github_pat_classic", "ghp_" + "a1B2" * 8 + "a1B"),
        ("aws_access_key_id", "AKIA" + "ABCDEFGH2345671"),
        ("google_api_key", "AIza" + "a1B2-" * 6 + "a1B2"),
        ("npm_token", "npm_" + "a1B2" * 8 + "a1B"),
        ("firecrawl_api_key", "fc-" + "0a1b" * 7 + "0a1"),
        ("telegram_bot_token", "1234567:" + "a1B2_" * 7),
    ],
)
def test_one_char_short_is_rejected(kind, short):
    assert sec.classify(short) is None


def _noise(rng: random.Random) -> str:
    choice = rng.randrange(9)
    if choice == 0:
        return str(uuid.UUID(int=rng.getrandbits(128)))
    if choice == 1:
        return hashlib.sha256(rng.randbytes(16)).hexdigest()
    if choice == 2:
        return hashlib.sha1(rng.randbytes(16)).hexdigest()
    if choice == 3:
        return base64.b64encode(rng.randbytes(rng.randrange(8, 300))).decode()
    if choice == 4:
        return f"{rng.randrange(20)}.{rng.randrange(50)}.{rng.randrange(200)}"
    if choice == 5:
        return f"2026-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}T10:11:12Z"
    if choice == 6:
        return "/home/u/" + "/".join(_r(rng, 6) for _ in range(3))
    if choice == 7:
        return "https://example.org/" + _r(rng, 40)
    return rng.choice(["anthropic/claude-sonnet-4-5", "gpt-5.1-codex", "true", "allow", "ask"])


def test_no_false_positives_on_ordinary_values_without_a_key_hint():
    rng = random.Random(SEED)
    for _ in range(3000):
        v = _noise(rng)
        assert sec.classify(v) is None, v
        assert sec.extract_secrets(v) == [], v


def test_find_in_text_is_quiet_on_hashes_uuids_and_standard_base64():
    rng = random.Random(SEED + 1)
    blob = base64.b64encode(rng.randbytes(600_000)).decode()
    hexes = " ".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(5000))
    uuids = " ".join(str(uuid.UUID(int=rng.getrandbits(128))) for _ in range(5000))
    for text in (blob, hexes, uuids):
        assert list(sec.find_in_text(text)) == []


def test_slack_rotation_token_is_found_once_in_text():
    tok = GEN["slack_other"][1](random.Random(SEED))
    found = list(sec.find_in_text(f"refresh={tok}\n"))
    assert [(f[0], f[1]) for f in found] == [(tok, "slack_other")]


def test_placeholders_are_dropped():
    for v in (
        "ghp_" + "x" * 36,
        "sk-your-key-here-000000000000",
        "AKIAEXAMPLEEXAMPLE12",
        "<token>",
    ):
        assert sec.classify(v, "GITHUB_TOKEN") is None


def test_real_token_with_placeholder_substring_is_dropped():
    rng = random.Random(SEED + 2)
    tok = "ghp_" + _r(rng, 10) + "Your" + _r(rng, 22)
    assert sec.classify(tok) == ("github_pat_classic", "github")


@pytest.mark.parametrize(
    "hint,value",
    [
        ("keybindings[0].key", "ctrl+shift+p"),
        ("token", "claude-sonnet-4-5"),
        ("refresh", "onFocusChange"),
        ("token", "v1.2.3-beta"),
    ],
)
def test_generic_secret_false_positive(hint, value):
    assert sec.classify(value, hint) is None


def test_extract_secrets_is_linear_on_long_values():
    code = "from cutoff import secrets as s\ns.extract_secrets('a' * 30000)\n"
    try:
        run_py(code, timeout=2.0)
    except Exception as e:  # TimeoutExpired
        raise AssertionError(f"extract_secrets on 30 kB did not finish: {type(e).__name__}") from e


ODD_KEYS = ["a", "a.b", "x[0]", 'q"uote', "sp ace", "ünï", "", "#", "k#0", "123", "-", "$x", "@y:z"]


def _random_tree(rng: random.Random, tokens: list[str], depth: int = 0):
    if depth > 3 or rng.random() < 0.25:
        if rng.random() < 0.5:
            return tokens[rng.randrange(len(tokens))]
        return rng.choice(["Bearer ", "token=", "x "]) + tokens[rng.randrange(len(tokens))]
    if rng.random() < 0.3:
        return [_random_tree(rng, tokens, depth + 1) for _ in range(rng.randrange(1, 4))]
    keys = rng.sample(ODD_KEYS, rng.randrange(1, 4))
    return {k: _random_tree(rng, tokens, depth + 1) for k in keys}


def _ctx(home: Path) -> ScanContext:
    return ScanContext(home=home.resolve(), env={}, real_home=False)


@pytest.mark.parametrize("fmt", ["json", "yaml"])
def test_scan_tree_locators_resolve_back_to_the_same_secret(tmp_path, fmt):
    rng = random.Random(f"{SEED}-{fmt}")
    for i in range(25):
        tokens = [GEN[k][1](rng) for k in rng.sample(sorted(GEN), 4)]
        tokens = [t for t in tokens if _clean(t)] or [GEN["github_oauth"][1](rng)]
        doc = {"root": _random_tree(rng, tokens)}
        path = tmp_path / f"doc{i}.{fmt}"
        path.write_text(json.dumps(doc) if fmt == "json" else yaml.safe_dump(doc))
        ctx = _ctx(tmp_path)
        findings = ctx.scan_tree("qa", doc, path, fmt)
        assert findings, doc
        for f in findings:
            got = sec.resolve_ref(f.secret_ref)
            assert got is not None, f.secret_ref
            assert fingerprint(got.reveal()) == f.secret.fingerprint, f.secret_ref


def test_yaml_integer_keys_resolve(tmp_path):
    tok = GEN["github_pat_classic"][1](random.Random(SEED))
    path = tmp_path / "config.yaml"
    path.write_text(f"servers:\n  1:\n    env:\n      GITHUB_TOKEN: {tok}\n")
    doc = yaml.safe_load(path.read_text())
    (f,) = _ctx(tmp_path).scan_tree("qa", doc, path, "yaml")
    assert sec.resolve_ref(f.secret_ref) is not None
