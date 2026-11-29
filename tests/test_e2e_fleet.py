"""Full fleet kill, end to end: see examples/fleet_demo.py for the steps and safety notes."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parents[1] / "examples" / "fleet_demo.py"


def _load_demo():
    spec = importlib.util.spec_from_file_location("cutoff_fleet_demo", DEMO)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


demo = _load_demo()
MISSING = demo.missing_dependencies()


@pytest.mark.skipif(bool(MISSING), reason="waiting on: " + "; ".join(MISSING))
def test_fleet_kill_closes_everything(tmp_path):
    from cutoff.testing.netguard import local_only

    lines: list[str] = []
    try:
        with local_only():
            result = demo.run_demo(tmp_path / "demo", echo=lines.append)
    except demo.DemoFailure as e:
        logs = tmp_path / "demo" / "logs"
        tails = []
        for log in sorted(logs.glob("*.log")):
            tails.append(f"--- {log.name}\n" + log.read_text(errors="replace")[-1500:])
        pytest.fail(f"{e}\nsteps: {lines}\n" + "\n".join(tails))
    report = demo.render_report(result)
    print(report)
    assert len(result.runs) == 6
    for agent in ("opencode", "hermes", "copilot"):
        assert result.token_probes[agent] == {
            "resume": 403,
            "kill": 403,
            "finish": 403,
            "get_own_run": 200,
        }
        sub = result.runs[f"{agent}-sub"]
        assert sub["parent_id"] == result.runs[f"{agent}-main"]["run_id"]
    assert all(t["token_prefix"] == "crt_" for t in result.tokens.values())
    assert set(result.gate_after.values()) == {"deny"}
    assert set(result.probes.values()) == {"revoked"}
    assert result.evidence_ok
    for c in result.canaries:
        assert c.value not in report


def test_demo_fake_homes_hold_only_canaries(tmp_path):
    canaries = {
        a: [demo.Canary(a, p, k, w, f"canary-{a}-{k}") for p, k, w in plan]
        for a, plan in demo.CANARY_PLAN.items()
    }
    homes = demo.write_agent_homes(tmp_path, canaries)
    assert set(homes) == {"opencode", "hermes", "copilot"}
    text = "".join(p.read_text() for h in homes.values() for p in h.rglob("*") if p.is_file())
    for cs in canaries.values():
        for c in cs:
            assert c.value in text
    assert (homes["hermes"] / ".hermes/.env.bak-20261121T073952Z").exists()
    assert oct((homes["copilot"] / ".config/gh/hosts.yml").stat().st_mode & 0o777) == "0o600"


def test_demo_env_is_isolated_from_the_real_home(tmp_path, monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "must-not-leak")
    env = demo.base_env(tmp_path)
    assert "GH_TOKEN" not in env
    real = os.path.expanduser("~")
    for key in (
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "HERMES_HOME",
        "COPILOT_HOME",
        "CUTOFF_HOME",
    ):
        assert env[key].startswith(str(tmp_path)) and not env[key].startswith(real + "/.")
