import dataclasses
import json
import time

import pytest

from cutoff.models import ProbeStatus, Secret, to_dict
from cutoff.providers import MANUAL, can_auto_revoke, resolve
from cutoff.providers.base import ProviderContext, all_providers, for_secret, get
from cutoff.providers.github import GitHubProvider
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only

LIVE, REVOKED, UNKNOWN = ProbeStatus.LIVE, ProbeStatus.REVOKED, ProbeStatus.UNKNOWN


@pytest.fixture(autouse=True)
def _offline():
    with local_only():
        yield


@pytest.fixture
def mock():
    with MockProvider() as m:
        yield m


def admin_for(mock: MockProvider, provider: str) -> dict[str, str]:
    if provider == "openai":
        return {"OPENAI_ADMIN_KEY": mock.issue("openai", "openai_admin_key")}
    if provider == "anthropic":
        return {"ANTHROPIC_ADMIN_KEY": mock.issue("anthropic", "anthropic_admin_key")}
    if provider == "google":
        return {"CUTOFF_GOOGLE_ADMIN_TOKEN": mock.issue("google", "google_admin_token")}
    if provider == "aws":
        akid, secret, _ = mock.issue_aws("aws_admin")
        return {
            "CUTOFF_AWS_ADMIN_ACCESS_KEY_ID": akid,
            "CUTOFF_AWS_ADMIN_SECRET_ACCESS_KEY": secret,
        }
    return {}


def assert_no_leak(raw: str, *objs) -> None:
    for o in objs:
        assert raw not in json.dumps(to_dict(o))
        assert raw not in repr(o)


AUTOMATED = [
    ("github", "github_pat_classic", LIVE),
    ("github", "github_pat_fine", LIVE),
    ("github", "github_oauth", LIVE),
    ("github", "github_user_to_server", LIVE),
    ("github", "github_installation", LIVE),
    ("github", "github_refresh", UNKNOWN),
    ("slack", "slack_bot", LIVE),
    ("slack", "slack_user", LIVE),
    ("slack", "slack_other", LIVE),
    ("google", "google_api_key", LIVE),
    ("google", "google_oauth_access", LIVE),
    ("google", "google_oauth_refresh", UNKNOWN),
    ("openai", "openai_project_key", LIVE),
    ("openai", "openai_service_account_key", LIVE),
    ("openai", "openai_api_key", LIVE),
    ("openai", "openai_admin_key", LIVE),
    ("anthropic", "anthropic_api_key", LIVE),
]


@pytest.mark.parametrize(("provider", "kind", "first"), AUTOMATED)
def test_probe_revoke_probe(mock, provider, kind, first):
    raw = mock.issue(provider, kind)
    secret = Secret.from_raw(raw, kind, provider)
    adapter = for_secret(secret)
    assert adapter is not None and adapter.name == provider
    assert can_auto_revoke(secret)
    ctx = ProviderContext(base_urls=mock.base_urls, admin=admin_for(mock, provider))

    before = adapter.probe(secret, ctx)
    assert before.status == first

    sent = len(mock.requests)
    dry = adapter.revoke(secret, ctx)
    assert dry.dry_run and dry.ok
    assert len(mock.requests) == sent, "dry run must not contact the provider"
    assert mock.is_live(raw)

    done = adapter.revoke(secret, dataclasses.replace(ctx, dry_run=False))
    assert done.ok, done.detail
    assert not done.dry_run
    assert not mock.is_live(raw)

    after = adapter.probe(secret, ctx)
    assert after.status == (REVOKED if first == LIVE else UNKNOWN)
    assert_no_leak(raw, before, dry, done, after)


def test_openai_admin_key_can_delete_itself(mock):
    raw = mock.issue("openai", "openai_admin_key")
    secret = Secret.from_raw(raw, "openai_admin_key", "openai")
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
    assert get("openai").revoke(secret, ctx).ok
    assert not mock.is_live(raw)


@pytest.mark.parametrize(
    ("provider", "kind"), [("openai", "openai_project_key"), ("anthropic", "anthropic_api_key")]
)
def test_revoke_leaves_other_keys_alone(mock, provider, kind):
    keep = [mock.issue(provider, kind) for _ in range(3)]
    raw = mock.issue(provider, kind)
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False, admin=admin_for(mock, provider))
    assert get(provider).revoke(Secret.from_raw(raw, kind, provider), ctx).ok
    assert not mock.is_live(raw)
    assert all(mock.is_live(k) for k in keep)


def test_unknown_key_fails_cleanly(mock):
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False, admin=admin_for(mock, "openai"))
    stranger = Secret.from_raw("sk-proj-" + "x" * 150, "openai_project_key", "openai")
    r = get("openai").revoke(stranger, ctx)
    assert not r.ok and "no key matched" in r.detail


MANUAL_CASES = [
    ("telegram", "telegram_bot_token", "https://t.me/BotFather", LIVE),
    ("xai", "xai_api_key", "https://console.x.ai/team/default/api-keys", LIVE),
    ("zai", "zai_api_key", "https://z.ai/manage-apikey/apikey-list", LIVE),
    ("slack", "slack_app", "https://api.slack.com/apps", None),
    ("anthropic", "anthropic_admin_key", "https://console.anthropic.com/settings/admin-keys", None),
    ("anthropic", "anthropic_oauth", "https://claude.ai/settings", None),
]


@pytest.mark.parametrize(("provider", "kind", "url", "probe"), MANUAL_CASES)
def test_manual_providers_give_steps(mock, provider, kind, url, probe):
    raw = mock.issue(provider, kind)
    secret = Secret.from_raw(raw, kind, provider)
    adapter = resolve(secret)
    assert adapter.name == provider
    assert not can_auto_revoke(secret)
    ctx = ProviderContext(base_urls=mock.base_urls)
    if probe:
        assert adapter.probe(secret, ctx).status == LIVE

    plan = adapter.plan(secret, ctx)
    assert plan and not any(s.automated for s in plan)
    assert plan[0].manual_url == url

    sent = len(mock.requests)
    r = adapter.revoke(secret, dataclasses.replace(ctx, dry_run=False))
    assert not r.ok and r.detail == "manual revocation required"
    assert r.steps[0].manual_url == url
    assert len(mock.requests) == sent
    assert mock.is_live(raw)

    if probe:
        mock.revoke(raw)  # the person follows the manual step
        assert adapter.probe(secret, ctx).status == REVOKED
    assert_no_leak(raw, r)


def test_manual_needed_without_admin_credentials(mock):
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
    for provider, kind, env in [
        ("openai", "openai_project_key", "OPENAI_ADMIN_KEY"),
        ("anthropic", "anthropic_api_key", "ANTHROPIC_ADMIN_KEY"),
        ("google", "google_api_key", "CUTOFF_GOOGLE_ADMIN_TOKEN"),
    ]:
        raw = mock.issue(provider, kind)
        r = get(provider).revoke(Secret.from_raw(raw, kind, provider), ctx)
        assert not r.ok and env in r.steps[0].description and r.steps[0].manual_url
        assert mock.is_live(raw)


def test_admin_key_read_from_env(mock, monkeypatch):
    raw = mock.issue("anthropic")
    monkeypatch.setenv("ANTHROPIC_ADMIN_KEY", mock.issue("anthropic", "anthropic_admin_key"))
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
    assert get("anthropic").revoke(Secret.from_raw(raw, "anthropic_api_key", "anthropic"), ctx).ok


def test_unknown_provider_falls_back_to_manual():
    for provider, url in [("openrouter", "https://openrouter.ai/settings/keys"), ("unknown", None)]:
        secret = Secret.from_raw("x" * 40, "generic_secret", provider)
        assert for_secret(secret) is None
        assert resolve(secret) is MANUAL
        assert not can_auto_revoke(secret)
        r = MANUAL.revoke(secret, ProviderContext(dry_run=False))
        assert not r.ok and r.steps[0].manual_url == url and r.steps[0].description
        assert MANUAL.probe(secret, ProviderContext()).status == ProbeStatus.SKIPPED


def test_registry_has_every_adapter():
    names = {p.name for p in all_providers()}
    assert names >= {
        "github", "slack", "google", "openai", "anthropic", "telegram", "aws", "xai", "zai",
        "manual",
    }  # fmt: skip


def test_missing_value_is_skipped_not_sent(mock):
    secret = Secret(kind="github_pat_classic", provider="github", fingerprint="f", preview="p")
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
    assert get("github").probe(secret, ctx).status == ProbeStatus.SKIPPED
    assert not get("github").revoke(secret, ctx).ok
    assert mock.requests == []


def test_network_error_is_unknown():
    secret = Secret.from_raw("ghp_" + "a" * 36, "github_pat_classic", "github")
    ctx = ProviderContext(base_urls={"github": "http://127.0.0.1:9"}, timeout=1)
    assert get("github").probe(secret, ctx).status == UNKNOWN


def test_github_batch_uses_one_request(mock):
    kinds = ("github_pat_classic", "github_oauth", "github_user_to_server")
    raws = [mock.issue("github", k) for k in kinds]
    secrets = [Secret.from_raw(r, mock._tokens[r].kind, "github") for r in raws]
    ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
    results = GitHubProvider().revoke_batch(secrets, ctx)
    assert all(r.ok for r in results)
    assert [q["path"] for q in mock.requests] == ["/github/credentials/revoke"]
    assert not any(mock.is_live(r) for r in raws)


def test_slow_propagation_shows_live_until_it_lands():
    with MockProvider(propagation={"github": 0.4}) as mock:
        raw = mock.issue("github")
        secret = Secret.from_raw(raw, "github_pat_classic", "github")
        ctx = ProviderContext(base_urls=mock.base_urls, dry_run=False)
        gh = get("github")
        assert gh.revoke(secret, ctx).ok
        assert gh.probe(secret, ctx).status == LIVE
        time.sleep(0.45)
        assert gh.probe(secret, ctx).status == REVOKED


def test_base_url_from_env(mock, monkeypatch):
    raw = mock.issue("zai")
    monkeypatch.setenv("CUTOFF_ZAI_BASE_URL", mock.base_urls["zai"])
    assert (
        get("zai").probe(Secret.from_raw(raw, "zai_api_key", "zai"), ProviderContext()).status
        == LIVE
    )


def test_guard_blocks_real_endpoints():
    secret = Secret.from_raw("ghp_" + "a" * 36, "github_pat_classic", "github")
    with pytest.raises(AssertionError):
        get("github").probe(secret, ProviderContext())
