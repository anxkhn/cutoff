import json
import time

import pytest

from cutoff import http
from cutoff.testing.mockprovider import DEFAULT_KIND, PROVIDERS, MockProvider
from cutoff.testing.netguard import local_only

CLASSIFIED = [
    ("github", "github_pat_classic"),
    ("github", "github_pat_fine"),
    ("github", "github_oauth"),
    ("github", "github_user_to_server"),
    ("github", "github_installation"),
    ("github", "github_refresh"),
    ("slack", "slack_bot"),
    ("slack", "slack_user"),
    ("slack", "slack_app"),
    ("google", "google_api_key"),
    ("google", "google_oauth_access"),
    ("google", "google_oauth_refresh"),
    ("openai", "openai_project_key"),
    ("openai", "openai_service_account_key"),
    ("openai", "openai_admin_key"),
    ("openai", "openai_api_key"),
    ("anthropic", "anthropic_api_key"),
    ("anthropic", "anthropic_admin_key"),
    ("anthropic", "anthropic_oauth"),
    ("telegram", "telegram_bot_token"),
    ("aws", "aws_access_key_id"),
    ("xai", "xai_api_key"),
]


@pytest.fixture(autouse=True)
def _offline():
    with local_only():
        yield


@pytest.fixture
def mock():
    with MockProvider() as m:
        yield m


@pytest.mark.parametrize(("provider", "kind"), CLASSIFIED)
def test_canaries_classify_as_their_kind(mock, provider, kind):
    secrets = pytest.importorskip("cutoff.secrets")
    raw = mock.issue(provider, kind)
    assert secrets.classify(raw) == (kind, provider)


def test_zai_canary_classifies_with_key_hint(mock):
    secrets = pytest.importorskip("cutoff.secrets")
    assert secrets.classify(mock.issue("zai"), "ZAI_API_KEY") == ("zai_api_key", "zai")


def test_issue_defaults_and_uniqueness(mock):
    for p in PROVIDERS:
        a, b = mock.issue(p), mock.issue(p)
        assert a != b
        assert mock._tokens[a].kind == DEFAULT_KIND[p]
        assert mock.status(a) == "live"
    with pytest.raises(ValueError):
        mock.issue("github", "nope")


def test_base_urls_and_env(mock):
    assert set(mock.base_urls) == set(PROVIDERS)
    assert all(u.startswith("http://127.0.0.1:") for u in mock.base_urls.values())
    assert mock.env()["CUTOFF_GITHUB_BASE_URL"] == mock.base_urls["github"]
    assert http.request("GET", mock.url + "/healthz").json() == {"ok": True}
    assert http.request("GET", mock.url + "/nowhere/x").status == 404


def test_manual_revoke_and_status(mock):
    raw = mock.issue("telegram")
    assert mock.is_live(raw)
    mock.revoke(raw)
    assert not mock.is_live(raw)
    assert mock.status(raw) == "revoked"
    assert mock.status("never-issued") == "unknown"
    assert set(mock.fingerprints().values()) == {"revoked"}
    assert raw not in json.dumps(mock.fingerprints())


def test_request_log_hides_tokens(mock):
    raw = mock.issue("telegram")
    resp = http.request("GET", f"{mock.base_urls['telegram']}/bot{raw}/getMe")
    assert resp.status == 200
    assert mock.requests[-1]["path"] == "/telegram/bot<token>/getMe"
    assert raw not in json.dumps(mock.requests)


def test_latency_per_provider():
    with local_only(), MockProvider(latency={"slack": 0.2}) as mock:
        raw = mock.issue("slack")
        t0 = time.monotonic()
        http.request("POST", mock.base_urls["slack"] + "/auth.test", form={"token": raw})
        assert time.monotonic() - t0 >= 0.2
        t0 = time.monotonic()
        http.request("GET", mock.base_urls["zai"] + "/api/paas/v4/models")
        assert time.monotonic() - t0 < 0.2


def test_github_credentials_api_rejects_authenticated_calls(mock):
    raw = mock.issue("github")
    resp = http.request(
        "POST",
        mock.base_urls["github"] + "/credentials/revoke",
        headers={"Authorization": f"Bearer {raw}"},
        json_body={"credentials": [raw]},
    )
    assert resp.status == 403
    assert mock.is_live(raw)


def test_slack_revoke_test_mode_keeps_token(mock):
    raw = mock.issue("slack")
    resp = http.request(
        "POST", mock.base_urls["slack"] + "/auth.revoke", form={"token": raw, "test": "1"}
    )
    assert resp.json() == {"ok": True, "revoked": True}
    assert mock.is_live(raw)


def test_aws_rejects_bad_signature(mock):
    akid, _, _ = mock.issue_aws()
    resp = http.request(
        "POST",
        mock.base_urls["aws"] + "/sts",
        headers={
            "Authorization": f"AWS4-HMAC-SHA256 Credential={akid}/20260101/us-east-1/sts/"
            "aws4_request, SignedHeaders=host;x-amz-date, Signature=" + "0" * 64,
            "X-Amz-Date": "20260101T000000Z",
        },
        form={"Action": "GetCallerIdentity", "Version": "2011-06-15"},
    )
    assert resp.status == 403 and b"SignatureDoesNotMatch" in resp.body


def test_anthropic_key_can_be_reactivated(mock):
    raw = mock.issue("anthropic")
    admin = mock.issue("anthropic", "anthropic_admin_key")
    kid = mock._tokens[raw].id
    url = f"{mock.base_urls['anthropic']}/v1/organizations/api_keys/{kid}"
    headers = {"x-api-key": admin}
    http.request("POST", url, headers=headers, json_body={"status": "inactive"})
    assert not mock.is_live(raw)
    http.request("POST", url, headers=headers, json_body={"status": "active"})
    assert mock.is_live(raw)
