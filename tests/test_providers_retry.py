"""Retry hints on provider results (429/5xx/network errors, Retry-After) and the retrying
`cutoff revoke`/`cutoff probe`."""

from __future__ import annotations

import dataclasses
import email.utils
import time

import pytest

from cutoff.cli import main
from cutoff.http import Response
from cutoff.models import ProbeStatus, Secret
from cutoff.providers import _common as c
from cutoff.providers import retry_hint, with_retry
from cutoff.providers.base import ProviderContext, get
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only


@pytest.fixture(autouse=True)
def _offline(tmp_path, monkeypatch):
    monkeypatch.setenv("CUTOFF_HOME", str(tmp_path / "cutoff-home"))
    with local_only():
        yield


@pytest.fixture
def mock():
    with MockProvider() as m:
        yield m


def _ctx(mock, dry_run=False):
    return ProviderContext(dry_run=dry_run, base_urls=mock.base_urls, timeout=2)


def _secret(mock, provider, kind=None):
    raw = mock.issue(provider, kind)
    return raw, Secret.from_raw(raw, kind or mock_kind(provider), provider)


def mock_kind(provider):
    from cutoff.testing.mockprovider import DEFAULT_KIND

    return DEFAULT_KIND[provider]


def test_rate_limited_batch_is_retryable_with_retry_after(mock):
    raw, s = _secret(mock, "github")
    mock.inject("POST", "/github/credentials/revoke", 429, retry_after=7)
    res = get("github").revoke_batch([s], _ctx(mock))[0]
    assert not res.ok and res.http_status == 429
    assert retry_hint(res) == (True, 7.0)
    assert (res.retryable, res.retry_after) == (True, 7.0)
    assert "retry after 7s" in res.detail and raw not in res.detail
    assert get("github").revoke(s, _ctx(mock)).ok
    assert retry_hint(get("github").revoke(s, _ctx(mock))).retryable is False


@pytest.mark.parametrize(("status", "retryable"), [(500, True), (503, True), (400, False)])
def test_status_decides_retryable(mock, status, retryable):
    _, s = _secret(mock, "slack")
    mock.inject("POST", "/slack/auth.revoke", status)
    res = get("slack").revoke(s, _ctx(mock))
    assert not res.ok and retry_hint(res) == (retryable, None)


def test_network_error_is_retryable():
    s = Secret.from_raw("xoxb-" + "1" * 12 + "-" + "2" * 13 + "-" + "aB3" * 8, "slack_bot", "slack")
    ctx = ProviderContext(dry_run=False, base_urls={"slack": "http://127.0.0.1:9"}, timeout=1)
    assert retry_hint(get("slack").revoke(s, ctx)).retryable
    probe = get("slack").probe(s, ctx)
    assert probe.status == ProbeStatus.UNKNOWN and retry_hint(probe).retryable


def test_probe_503_is_unknown_and_retryable(mock):
    _, s = _secret(mock, "github")
    mock.inject("GET", "/github/user", 503, retry_after=1)
    p = get("github").probe(s, _ctx(mock))
    assert p.status == ProbeStatus.UNKNOWN and retry_hint(p) == (True, 1.0)
    assert get("github").probe(s, _ctx(mock)).status == ProbeStatus.LIVE


def test_aws_throttling_400_is_retryable(mock):
    akid, secret, _ = mock.issue_aws("aws_access_key_id")
    s = Secret.from_raw(akid, "aws_access_key_id", "aws")
    s = dataclasses.replace(s, value=Secret.from_raw(f"{akid}:{secret}", "", "").value)
    resp = Response(400, b"<Error><Code>Throttling</Code></Error>", {})
    steps = get("aws").plan(s, _ctx(mock))
    res = c.failed(s, _ctx(mock), steps, "UpdateAccessKey", resp, retryable=True)
    assert retry_hint(res).retryable
    from cutoff.providers.aws import _throttled

    assert _throttled(resp) is True
    assert _throttled(Response(400, b"<Code>AccessDenied</Code>", {})) is None


def test_retry_after_parsing():
    assert c.retry_after(Response(429, b"", {"Retry-After": "3"})) == 3.0
    assert c.retry_after(Response(429, b"", {"retry-after": "99999"})) == c.MAX_RETRY_AFTER
    when = email.utils.formatdate(time.time() + 30, usegmt=True)
    assert 25 <= c.retry_after(Response(503, b"", {"Retry-After": when})) <= 31
    reset = str(int(time.time()) + 10)
    gh = Response(403, b"", {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset})
    assert 8 <= c.retry_after(gh) <= 11 and c.is_retryable(gh)
    assert c.retry_after(Response(429, b"", {"Retry-After": "soon"})) is None
    assert not c.is_retryable(Response(403, b"", {}))


def test_with_retry_honors_retry_after_and_budget(mock):
    raw, s = _secret(mock, "slack")
    mock.inject("POST", "/slack/auth.revoke", 429, times=2, retry_after=2)
    waits: list[float] = []
    res = with_retry(lambda: get("slack").revoke(s, _ctx(mock)), sleep=waits.append)
    assert res.ok and waits == [2.0, 2.0] and not mock.is_live(raw)
    raw2, s2 = _secret(mock, "slack")
    mock.inject("POST", "/slack/auth.revoke", 503, times=5)
    waits.clear()
    res = with_retry(lambda: get("slack").revoke(s2, _ctx(mock)), budget=1.0, sleep=waits.append)
    assert not res.ok and waits == [0.5] and mock.is_live(raw2)


def test_cli_revoke_retries_transient_failures(mock, monkeypatch, capsys):
    raw = mock.issue("slack")
    for k, v in mock.env().items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("SLACK_BOT_TOKEN", raw)
    monkeypatch.setattr(c.time, "sleep", lambda s: None)
    mock.inject("POST", "/slack/auth.revoke", 500)
    code = main(["revoke", "--env", "SLACK_BOT_TOKEN", "--execute", "--yes"])
    out = capsys.readouterr().out
    assert code == 0 and "1 of 1 credential confirmed closed" in out and not mock.is_live(raw)


@pytest.mark.parametrize(
    "argv",
    [
        ["revoke", "--agent", "hermez"],
        ["probe", "--provider", "githb"],
        ["revoke", "--from-scan", "x.json", "--home", "/tmp"],
        ["probe", "--env", "X", "--home", "/tmp"],
    ],
)
def test_cli_rejects_bad_selectors(argv, capsys):
    try:
        code = main(argv)
    except SystemExit as e:
        code = e.code
    assert code == 2
