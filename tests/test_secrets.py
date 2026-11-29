import importlib.util
import json
import time
from pathlib import Path

import pytest

from cutoff import secrets as sec
from cutoff.models import SecretRef
from cutoff.scan import deep, parsers

_spec = importlib.util.spec_from_file_location(
    "cutoff_fixture_materialize", Path(__file__).parent / "fixtures/agents/materialize.py"
)
mat = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mat)
fake = mat.fake


@pytest.mark.parametrize(
    "name,kind,provider",
    [
        ("github_oauth:1", "github_oauth", "github"),
        ("github_pat_classic:1", "github_pat_classic", "github"),
        ("github_pat_fine:1", "github_pat_fine", "github"),
        ("telegram:1", "telegram_bot_token", "telegram"),
        ("anthropic_oauth:1", "anthropic_oauth", "anthropic"),
        ("anthropic_api_key:1", "anthropic_api_key", "anthropic"),
        ("openai_project_key:1", "openai_project_key", "openai"),
        ("slack_bot:1", "slack_bot", "slack"),
        ("context7:1", "context7_api_key", "context7"),
        ("firecrawl:1", "firecrawl_api_key", "firecrawl"),
        ("npm:1", "npm_token", "npm"),
        ("aws_akid:1", "aws_access_key_id", "aws"),
        ("google_access:1", "google_oauth_access", "google"),
        ("google_refresh:1", "google_oauth_refresh", "google"),
    ],
)
def test_classify_by_prefix(name, kind, provider):
    assert sec.classify(fake(name)) == (kind, provider)


@pytest.mark.parametrize(
    "value,hint,expected",
    [
        ("zai:1", "GLM_API_KEY", ("zai_api_key", "zai")),
        ("zai:1", "zai-coding-plan.key", ("zai_api_key", "zai")),
        ("jwt:1", "xai.access", ("xai_oauth", "xai")),
        ("generic:1", "xai.refresh", ("xai_oauth", "xai")),
        ("generic:1", "OPENCODE_SERVER_PASSWORD", ("generic_secret", "opencode")),
        ("generic:1", "password", ("generic_secret", "generic")),
        ("aws_secret:1", "default.aws_secret_access_key", ("aws_secret_access_key", "aws")),
        ("jwt:1", "openai.tokens.access_token", ("openai_oauth", "openai")),
    ],
)
def test_classify_by_key_hint(value, hint, expected):
    assert sec.classify(fake(value), hint) == expected


@pytest.mark.parametrize(
    "value,hint",
    [
        ("a1b2c3d4e5f60718", "providers.zai.detected_endpoint.key_hash"),
        ("1234567890", "TELEGRAM_ALLOWED_USERS"),
        ("{env:ANTHROPIC_API_KEY}", "provider.anthropic.options.apiKey"),
        ("${GITHUB_TOKEN}", "GITHUB_TOKEN"),
        ("https://api.example.com/v1", "BASE_URL"),
        ("true", "SOME_SECRET"),
        ("your-api-key-here", "OPENAI_API_KEY"),
        ("sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "OPENAI_API_KEY"),
        ("ghu_Ab...Yz", "Authorization"),
        ("3600", "HERMES_DASHBOARD_BASIC_AUTH_TTL_SECONDS"),
        ("anxkhn", "OPENCODE_SERVER_USERNAME"),
    ],
)
def test_classify_rejects_non_secrets(value, hint):
    assert sec.classify(value, hint) is None


def test_extract_bearer_and_embedded():
    tok = fake("context7:1")
    [ex] = sec.extract_secrets(f"Bearer {tok}", "mcp.context7.headers.Authorization")
    assert (ex.raw, ex.kind) == (tok, "context7_api_key")
    slack = fake("slack_bot:1")
    cmd = f"curl -H 'Authorization: Bearer {slack}' https://slack.com/api/auth.test"
    assert [e.raw for e in sec.extract_secrets(cmd, "command_allowlist[0]")] == [slack]
    pw = fake("generic:1")
    assert [e.raw for e in sec.extract_secrets(f"https://u:{pw}@git.example.org/x")] == [pw]
    assert [e.raw for e in sec.extract_secrets(f"https://h.net/sse?key={pw}")] == [pw]


def test_extract_ignores_prose():
    assert sec.extract_secrets("git commit -m 'update token handling for users'") == []
    assert sec.extract_secrets("export TOKEN=$(cat ~/.token)") == []


def test_find_in_text_skips_base64_blobs():
    blob = fake("b64blob:1")
    assert list(sec.find_in_text(f"img {blob} end")) == []
    tok = fake("github_pat_classic:1")
    hits = list(sec.find_in_text(f'{{"out":"GITHUB_TOKEN={tok}"}}'))
    assert [(h[0], h[1]) for h in hits] == [(tok, "github_pat_classic")]


def test_jsonc_keeps_urls_and_strips_comments():
    text = '{\n // c\n "u": "https://x.y/z", /* b */ "a": [1, 2,],\n}'
    assert parsers.load_json(text) == {"u": "https://x.y/z", "a": [1, 2]}


@pytest.mark.parametrize(
    "segs", [["a", "b", 0, "c"], ["github.com", "users", "x", "oauth_token"], ["k[1]", 'q"t']]
)
def test_path_roundtrip(segs):
    assert parsers.parse_path(parsers.format_path(segs)) == segs


def test_resolve_ref_formats(tmp_path, monkeypatch):
    gho, ctx7, zai = fake("github_oauth:1"), fake("context7:1"), fake("zai:1")
    j = tmp_path / "a.jsonc"
    j.write_text(
        json.dumps({"github.com": {"t": gho}, "h": {"Authorization": f"Bearer {ctx7}"}})
        + "\n// trailing comment\n"
    )
    assert sec.resolve_ref(SecretRef("file_json", str(j), '["github.com"].t')).reveal() == gho
    assert sec.resolve_ref(SecretRef("file_json", str(j), "h.Authorization#0")).reveal() == ctx7
    e = tmp_path / ".env"
    e.write_text(f"# c\nexport GLM_API_KEY='{zai}'\n")
    assert sec.resolve_ref(SecretRef("file_env", str(e), "GLM_API_KEY")).reveal() == zai
    y = tmp_path / "h.yml"
    y.write_text(f"github.com:\n  oauth_token: {gho}\n")
    assert (
        sec.resolve_ref(SecretRef("file_yaml", str(y), '["github.com"].oauth_token')).reveal()
        == gho
    )
    t = tmp_path / "c.toml"
    t.write_text(f'[mcp_servers.gh]\nenv = {{ TOKEN = "{gho}" }}\n')
    assert (
        sec.resolve_ref(SecretRef("file_toml", str(t), "mcp_servers.gh.env.TOKEN")).reveal() == gho
    )
    x = tmp_path / "log"
    x.write_text(f"héllo {gho} bye")
    off = len("héllo ".encode())
    ref = SecretRef("file_text", str(x), f"byte:{off}:{len(gho)}")
    assert sec.resolve_ref(ref).reveal() == gho
    monkeypatch.setenv("CUTOFF_TEST_TOKEN", gho)
    assert sec.resolve_ref(SecretRef("env", None, "CUTOFF_TEST_TOKEN")).reveal() == gho
    assert sec.resolve_ref(SecretRef("file_json", str(tmp_path / "gone"), "t")) is None
    assert sec.resolve_ref(SecretRef("file_json", str(j), "missing.path")) is None


def test_resolve_ref_aws_combined(tmp_path, monkeypatch):
    akid, secret, session = fake("aws_akid:1"), fake("aws_secret:1"), fake("aws_session:1")
    c = tmp_path / "credentials"
    c.write_text(
        f"[default]\naws_access_key_id = {akid}\naws_secret_access_key = {secret}\n\n"
        f"[temp]\naws_access_key_id = {akid}\naws_secret_access_key = {secret}\n"
        f"aws_session_token = {session}\n\n[idonly]\naws_access_key_id = {akid}\n"
    )
    get = lambda sect: sec.resolve_ref(SecretRef("file_aws", str(c), sect)).reveal()  # noqa: E731
    assert get("default") == f"{akid}:{secret}"
    assert get("temp") == f"{akid}:{secret}:{session}"
    assert get("idonly") == akid
    e = tmp_path / ".env"
    e.write_text(f"AWS_ACCESS_KEY_ID={akid}\nAWS_SECRET_ACCESS_KEY={secret}\n")
    ref = SecretRef("file_env", str(e), "AWS_ACCESS_KEY_ID+AWS_SECRET_ACCESS_KEY")
    assert sec.resolve_ref(ref).reveal() == f"{akid}:{secret}"
    monkeypatch.setenv("CUTOFF_T_AWS_ACCESS_KEY_ID", akid)
    monkeypatch.setenv("CUTOFF_T_AWS_SECRET_ACCESS_KEY", secret)
    ref = SecretRef("env", None, "CUTOFF_T_AWS_ACCESS_KEY_ID+CUTOFF_T_AWS_SECRET_ACCESS_KEY")
    assert sec.resolve_ref(ref).reveal() == f"{akid}:{secret}"


def test_deep_scan_chunk_boundaries(tmp_path):
    tok, other = fake("github_pat_classic:1"), fake("slack_bot:1")
    filler = b" " * 1000
    data = filler + tok.encode() + b" " + filler + other.encode() + b"\n" + tok.encode()
    p = tmp_path / "store.db"
    p.write_bytes(data)
    for chunk in (7, 33, 64, 1000, 1024, 4096 * 4):
        res = deep.scan_file(p, None, chunk=chunk)
        assert res.counts == {"github_pat_classic": 2, "slack_bot": 1}, chunk
        hit = res.hits[tok]
        assert hit.first_offset == 1000 and hit.count == 2
        ref = SecretRef("file_text", str(p), f"byte:{hit.first_offset}:{len(tok)}")
        assert sec.resolve_ref(ref).reveal() == tok


def test_deep_scan_time_cap(tmp_path):
    p = tmp_path / "big.db"
    p.write_bytes(b"y" * 10_000)
    res = deep.scan_file(p, time.monotonic() - 1, chunk=1000)
    assert res.truncated and res.bytes_scanned == 0


def test_resolve_ref_refuses_fifos_devices_and_huge_files(tmp_path):
    import os
    import threading

    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    out: list = []
    t = threading.Thread(
        target=lambda: out.append(sec.resolve_ref(SecretRef("file_text", str(fifo))))
    )
    t.daemon = True
    t.start()
    t.join(2)
    assert not t.is_alive() and out == [None]
    with pytest.raises(sec.RefError, match="FIFO"):
        sec.resolve_ref_checked(SecretRef("file_env", str(fifo), "X"))
    with pytest.raises(sec.RefError, match="character device"):
        sec.resolve_ref_checked(SecretRef("file_text", "/dev/zero"))
    link = tmp_path / "zero"
    link.symlink_to("/dev/zero")
    assert sec.resolve_ref(SecretRef("file_text", str(link))) is None
    big = tmp_path / "big.env"
    with big.open("wb") as fh:
        fh.truncate(sec.MAX_REF_BYTES + 1)
    with pytest.raises(sec.RefError, match="limit"):
        sec.resolve_ref_checked(SecretRef("file_env", str(big), "X"))
    with pytest.raises(sec.RefError, match="does not exist"):
        sec.resolve_ref_checked(SecretRef("file_env", str(tmp_path / "gone"), "X"))


def test_byte_refs_read_exactly_the_range_of_a_large_file(tmp_path):
    tok = fake("github_pat_classic:2")
    p = tmp_path / "store.db"
    with p.open("wb") as fh:
        fh.truncate(sec.MAX_REF_BYTES + 10)
        fh.seek(sec.MAX_REF_BYTES)
        fh.write(tok.encode())
    ref = SecretRef("file_text", str(p), f"byte:{sec.MAX_REF_BYTES}:{len(tok)}")
    assert sec.resolve_ref(ref).reveal() == tok
    too_long = SecretRef("file_text", str(p), f"byte:0:{sec.MAX_BYTE_REF_LEN + 1}")
    with pytest.raises(sec.RefError, match="byte range"):
        sec.resolve_ref_checked(too_long)
    past_end = SecretRef("file_text", str(p), f"byte:{sec.MAX_REF_BYTES + 5}:{len(tok)}")
    assert sec.resolve_ref(past_end) is None


def test_resolve_ref_follows_symlinked_dotfiles(tmp_path):
    tok = fake("github_oauth:2")
    real = tmp_path / "dotfiles" / "env"
    real.parent.mkdir()
    real.write_text(f"GH_TOKEN={tok}\n")
    link = tmp_path / ".env"
    link.symlink_to(real)
    assert sec.resolve_ref(SecretRef("file_env", str(link), "GH_TOKEN")).reveal() == tok


def test_presigned_url_key_ids_are_not_credentials():
    akid = fake("aws_akid:1")
    url = f"https://b.s3.amazonaws.com/f?X-Amz-Algorithm=AWS4&X-Amz-Credential={akid}%2F2026"
    assert list(sec.find_in_text(url)) == []
    assert [k for k, _ in sec.find_presigned(url)] == [akid]
    assert sec.extract_secrets(url, "url") == []
    v2 = f"https://b.s3.amazonaws.com/f?AWSAccessKeyId={akid}&Signature=x"
    assert list(sec.find_in_text(v2)) == []
    bare = f"export AWS_ACCESS_KEY_ID={akid}"
    assert [h[1] for h in sec.find_in_text(bare)] == ["aws_access_key_id"]


def test_rotation_token_is_one_match_in_text_and_deep(tmp_path):
    tok = "xoxe.xoxp-1-" + "Ab3" * 30
    assert [(h[0], h[1]) for h in sec.find_in_text(f"t={tok}\n")] == [(tok, "slack_other")]
    p = tmp_path / "log"
    p.write_bytes(f"t={tok}\n".encode())
    res = deep.scan_file(p, None)
    assert list(res.hits) == [tok] and res.counts == {"slack_other": 1}


@pytest.mark.parametrize(
    "value,hint",
    [
        ("ctrl+shift+p", "keybindings[0].key"),
        ("claude-sonnet-4-5", "token"),
        ("onFocusChange", "refresh"),
        ("v1.2.3-beta", "token"),
        ("read-write", "access"),
        ("SameSite=Lax", "cookie"),
    ],
)
def test_identifier_values_are_not_generic_secrets(value, hint):
    assert sec.classify(value, hint) is None


def test_placeholder_words_only_count_on_their_own():
    assert sec.looks_fake("sk-your-key-here-000000000000")
    assert sec.looks_fake("AKIAEXAMPLEEXAMPLE12")
    assert sec.looks_fake("my_dummy_token_123")
    assert not sec.looks_fake("ghp_a8Kd03jLqZYourB7mQ2xR9tLpW4vN6cE1sHj")
