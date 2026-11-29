import dataclasses

import pytest

from cutoff.models import ProbeStatus, Secret
from cutoff.providers import can_auto_revoke
from cutoff.providers.aws import parse_value, sign
from cutoff.providers.base import ProviderContext, get
from cutoff.testing.mockprovider import MockProvider
from cutoff.testing.netguard import local_only


@pytest.fixture(autouse=True)
def _offline():
    with local_only():
        yield


@pytest.fixture
def mock():
    with MockProvider() as m:
        yield m


def admin(mock):
    akid, secret, _ = mock.issue_aws("aws_admin")
    return {"CUTOFF_AWS_ADMIN_ACCESS_KEY_ID": akid, "CUTOFF_AWS_ADMIN_SECRET_ACCESS_KEY": secret}


def test_sigv4_matches_aws_documented_example():
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
    headers = sign(
        "GET",
        "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
        service="iam",
        access_key_id="AKIDEXAMPLE",
        secret_access_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        amz_date="20150830T123600Z",
    )
    assert headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    )


def test_parse_value():
    assert parse_value("AKIAX").secret_access_key is None
    c = parse_value("ASIAX:sec/ret+:tok=")
    assert (c.access_key_id, c.secret_access_key, c.session_token) == ("ASIAX", "sec/ret+", "tok=")


def lifecycle(mock, value, ctx):
    aws = get("aws")
    secret = Secret.from_raw(value, "aws_access_key_id", "aws")
    assert can_auto_revoke(secret)
    assert aws.probe(secret, ctx).status == ProbeStatus.LIVE
    assert aws.revoke(secret, ctx).dry_run
    r = aws.revoke(secret, dataclasses.replace(ctx, dry_run=False))
    assert r.ok, r.detail
    assert aws.probe(secret, ctx).status == ProbeStatus.REVOKED
    assert value.split(":")[1] not in repr(r)
    return r


def test_access_key_deactivated_by_admin(mock):
    akid, secret, _ = mock.issue_aws()
    ctx = ProviderContext(base_urls=mock.base_urls, admin=admin(mock))
    r = lifecycle(mock, f"{akid}:{secret}", ctx)
    assert "Inactive" in r.detail
    assert [s.automated for s in r.steps] == [True, True]


def test_access_key_id_alone_is_enough_with_admin(mock):
    akid, _, _ = mock.issue_aws()
    s = Secret.from_raw(akid, "aws_access_key_id", "aws")
    ctx = ProviderContext(base_urls=mock.base_urls, admin=admin(mock), dry_run=False)
    assert get("aws").probe(s, ctx).status == ProbeStatus.UNKNOWN
    assert get("aws").revoke(s, ctx).ok
    assert not mock.is_live(akid)


def test_access_key_deactivates_itself_without_admin(mock):
    akid, secret, _ = mock.issue_aws()
    ctx = ProviderContext(base_urls=mock.base_urls)
    r = lifecycle(mock, f"{akid}:{secret}", ctx)
    assert len(r.steps) == 1


def test_role_session_revoked_with_token_issue_time_policy(mock):
    akid, secret, token = mock.issue_aws("aws_session")
    ctx = ProviderContext(base_urls=mock.base_urls, admin=admin(mock))
    r = lifecycle(mock, f"{akid}:{secret}:{token}", ctx)
    assert "AWSRevokeOlderSessions attached to canary-role" == r.detail
    assert token not in repr(r)


def test_wrong_secret_is_unknown_not_revoked(mock):
    akid, _, _ = mock.issue_aws()
    s = Secret.from_raw(f"{akid}:{'x' * 40}", "aws_access_key_id", "aws")
    r = get("aws").probe(s, ProviderContext(base_urls=mock.base_urls))
    assert r.status == ProbeStatus.UNKNOWN and r.detail == "SignatureDoesNotMatch"


@pytest.mark.parametrize("kind", ["aws_secret_access_key", "aws_session_token"])
def test_lone_secret_parts_are_manual(mock, kind):
    s = Secret.from_raw("y" * 40, kind, "aws")
    assert not can_auto_revoke(s)
    r = get("aws").revoke(s, ProviderContext(base_urls=mock.base_urls, dry_run=False))
    assert not r.ok and r.steps[0].manual_url.startswith("https://console.aws.amazon.com/iam")


def test_no_admin_and_no_secret_is_manual(mock):
    akid, _, _ = mock.issue_aws()
    s = Secret.from_raw(akid, "aws_access_key_id", "aws")
    r = get("aws").revoke(s, ProviderContext(base_urls=mock.base_urls, dry_run=False))
    assert not r.ok and "CUTOFF_AWS_ADMIN_ACCESS_KEY_ID" in r.steps[0].description
    assert mock.is_live(akid)
