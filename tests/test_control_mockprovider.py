"""Kill path against the real provider adapters and the local mock provider."""

from __future__ import annotations

import pytest

from cutoff.control.plane import ControlPlane
from cutoff.evidence import verify
from cutoff.models import Run, fingerprint
from cutoff.providers.base import ProviderContext
from tests.test_control_support import cutoff_env, file_cred, procs, reap, wait_dead  # noqa: F401

mockprovider = pytest.importorskip("cutoff.testing.mockprovider")
netguard = pytest.importorskip("cutoff.testing.netguard")


def test_kill_tree_revokes_canaries_at_mock_provider(cutoff_env, procs, tmp_path):  # noqa: F811
    with netguard.local_only(), mockprovider.MockProvider(propagation={"slack": 0.3}) as mock:
        slack = mock.issue("slack", "slack_bot")
        github = mock.issue("github", "github_pat_classic")
        telegram = mock.issue("telegram", "telegram_bot_token")
        agent_home = tmp_path / "agent"
        agent_home.mkdir()
        c_slack = file_cred(
            agent_home / "slack.env", "SLACK_BOT_TOKEN", slack, "slack", "slack_bot"
        )
        c_gh = file_cred(agent_home / "gh.env", "GH_TOKEN", github, "github", "github_pat_classic")
        c_tg = file_cred(
            agent_home / "tg.env", "TELEGRAM_BOT_TOKEN", telegram, "telegram", "telegram_bot_token"
        )

        plane = ControlPlane(
            provider_ctx=ProviderContext(base_urls=mock.base_urls), probe_timeout=5
        )
        parent_proc, grandchild = procs.tree_agent()
        child_proc = procs.sleeper()
        parent = Run(
            agent="hermes",
            pid=parent_proc.pid,
            pgid=parent_proc.pid,
            credentials=[c_slack, c_tg],
        )
        plane.register(parent)
        child = Run(
            agent="hermes",
            parent_id=parent.run_id,
            pid=child_proc.pid,
            pgid=child_proc.pid,
            credentials=[c_gh, c_slack],
        )
        plane.register(child)

        rep = plane.kill({"run_id": parent.run_id, "scope": "tree", "reason": "canary"})

        assert reap(parent_proc) and reap(child_proc) and wait_dead(grandchild)
        assert not mock.is_live(slack) and not mock.is_live(github)
        assert mock.is_live(telegram)
        res = {r["fingerprint"]: r for r in rep["resources"]}
        assert len(res) == 3
        assert res[fingerprint(slack)]["closed"] is True
        assert res[fingerprint(slack)]["time_to_close_ms"] >= 300
        assert res[fingerprint(github)]["closed"] is True
        assert res[fingerprint(telegram)]["closed"] is False
        assert res[fingerprint(telegram)]["manual_required"] is True
        gate = plane.gate({"run_id": child.run_id, "agent": "hermes", "tool": "terminal"})
        assert gate["decision"] == "deny"
        assert verify().ok
        for raw in (slack, github, telegram):
            assert raw not in str(rep)


def test_kill_all_revokes_credentials_of_finished_runs(cutoff_env, tmp_path):  # noqa: F811
    with netguard.local_only(), mockprovider.MockProvider() as mock:
        raw = mock.issue("github", "github_pat_classic")
        cred = file_cred(tmp_path / "gh.env", "GH_TOKEN", raw, "github", "github_pat_classic")
        plane = ControlPlane(
            provider_ctx=ProviderContext(base_urls=mock.base_urls), probe_timeout=5
        )
        run_id = plane.register(Run(agent="copilot", pid=1, pgid=1, credentials=[cred]))
        plane.finish(run_id)
        rep = plane.kill({"scope": "all", "reason": "incident"})
        assert run_id in rep["run_ids"]
        assert rep["halts"] == []
        assert [r["closed"] for r in rep["resources"]] == [True]
        assert fingerprint(raw) == rep["resources"][0]["fingerprint"]
