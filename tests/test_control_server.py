"""End-to-end tests over the HTTP API with sleeper processes standing in for agents and the
local mock provider standing in for every credential provider."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cutoff import config, http
from cutoff.control import haltfiles
from cutoff.control.plane import ControlPlane
from cutoff.control.server import make_server, start_in_thread
from cutoff.evidence import verify
from cutoff.halt.process import _alive
from cutoff.models import fingerprint
from tests.test_control_support import (  # noqa: F401
    cutoff_env,
    env_cred,
    mock,
    procs,
    reap,
    revoke_calls,
    wait_dead,
)


@pytest.fixture
def api(cutoff_env, mock, monkeypatch):  # noqa: F811
    plane = ControlPlane(probe_timeout=5, halt_timeout=5)
    srv = make_server(port=0, plane=plane)
    start_in_thread(srv)
    monkeypatch.setenv("CUTOFF_URL", srv.url)
    token = config.api_token()

    def call(method, path, body=None, auth=True):
        headers = {"Authorization": f"Bearer {token}"} if auth else {}
        r = http.request(method, srv.url + path, headers=headers, json_body=body, timeout=30)
        return r.status, r.json()

    call.plane = plane
    call.url = srv.url
    yield call
    srv.shutdown()
    srv.server_close()


def _gate(api, run_id, command="echo hi", tool="bash", agent="opencode", **extra):
    status, body = api(
        "POST",
        "/v1/gate",
        {"run_id": run_id, "agent": agent, "tool": tool, "args": {"command": command}, **extra},
    )
    assert status == 200
    return body


def test_health_auth_and_errors(api):
    assert api("GET", "/healthz", auth=False) == (200, {"ok": True})
    assert api("GET", "/v1/status", auth=False)[0] == 401
    assert api("GET", "/v1/runs/run_missing")[0] == 404
    assert api("POST", "/v1/runs", {"label": "no agent"})[0] == 400
    assert api("GET", "/v1/kill")[0] == 405
    assert api("POST", "/v1/kill", {})[0] == 400
    assert api("POST", "/v1/kill", {"run_id": "run_nope", "scope": "tree"})[0] == 404
    status, rid = api("POST", "/v1/runs", {"agent": "x", "run_id": "run_fixed1"})
    assert status == 200 and rid["run_id"] == "run_fixed1"
    assert rid["run_token"].startswith("crt_")
    assert api("POST", "/v1/runs", {"agent": "x", "run_id": "run_fixed1"})[0] == 409


def test_kill_tree_end_to_end(api, mock, procs, monkeypatch, cutoff_env):  # noqa: F811
    parent_proc, grandchild = procs.tree_agent()
    child_proc = procs.sleeper()
    bystander = procs.sleeper()
    shared_raw = mock.issue("github", "github_pat_classic")
    child_raw = mock.issue("github", "github_oauth")
    slack_raw = mock.issue("slack", "slack_bot")
    tg_raw = mock.issue("telegram", "telegram_bot_token")
    unrelated = mock.issue("github", "github_pat_classic")
    shared = env_cred(monkeypatch, "TEST_GH_SHARED", shared_raw, "github", "github_pat_classic")
    child_cred = env_cred(monkeypatch, "TEST_GH_CHILD", child_raw, "github", "github_oauth")
    slack = env_cred(monkeypatch, "TEST_SLACK", slack_raw, "slack", "slack_bot")
    manual = env_cred(monkeypatch, "TEST_TG", tg_raw, "telegram", "telegram_bot_token")
    manual["value"] = tg_raw  # a raw value sent by mistake must be dropped

    _, r = api(
        "POST",
        "/v1/runs",
        {
            "agent": "opencode",
            "label": "parent",
            "session_id": "ses_parent",
            "pid": parent_proc.pid,
            "pgid": parent_proc.pid,
            "halt_targets": [{"type": "process", "pid": parent_proc.pid, "pgid": parent_proc.pid}],
            "credentials": [shared, manual, slack],
            "budget_usd": 5.0,
        },
    )
    parent_id = r["run_id"]
    _, r = api(
        "POST",
        "/v1/runs",
        {
            "agent": "opencode",
            "label": "subagent",
            "parent_id": parent_id,
            "pid": child_proc.pid,
            "pgid": child_proc.pid,
            "credentials": [shared, child_cred],
        },
    )
    child_id = r["run_id"]

    stored = (cutoff_env / "cutoff.db").read_bytes()
    for raw in (shared_raw, child_raw, slack_raw, tg_raw):
        assert raw.encode() not in stored

    status, runs = api("GET", "/v1/runs?status=running")
    assert {x["run_id"] for x in runs} == {parent_id, child_id}
    status, run = api("GET", f"/v1/runs/{child_id}")
    assert run["parent_id"] == parent_id and run["credentials"][0]["fingerprint"]

    assert _gate(api, child_id)["decision"] == "allow"
    g = _gate(api, child_id, "git push --force origin main")
    assert g == {
        "decision": "ask",
        "reason": g["reason"],
        "rule": "git_push_force",
        "rule_decision": "ask",
    }
    monkeypatch.setenv("CUTOFF_GATE_ASK", "deny")
    assert _gate(api, child_id, "rm -rf ~")["decision"] == "deny"
    monkeypatch.delenv("CUTOFF_GATE_ASK")
    assert _gate(api, None, session_id="ses_parent")["decision"] == "allow"

    status, s = api("POST", f"/v1/runs/{child_id}/spend", {"reserve_usd": 1.0})
    assert s == {"ok": True, "remaining_usd": 4.0, "killed": False}
    status, s = api("POST", f"/v1/runs/{child_id}/spend", {"commit_usd": 0.5})
    assert s["ok"] and s["remaining_usd"] == pytest.approx(4.0)

    status, rep = api(
        "POST", "/v1/kill", {"run_id": parent_id, "scope": "tree", "reason": "runaway"}
    )
    assert status == 200, rep
    for key in (
        "kill_id",
        "reason",
        "scope",
        "drill",
        "dry_run",
        "started_at",
        "halts",
        "revokes",
        "verification",
        "resources",
        "time_to_close_ms",
        "evidence",
    ):
        assert key in rep
    assert rep["reason"] == "runaway" and rep["scope"] == "tree" and rep["drill"] is False
    assert set(rep["run_ids"]) == {parent_id, child_id}
    assert len(rep["halts"]) == 2 and all(h["ok"] for h in rep["halts"])

    assert reap(parent_proc) and reap(child_proc)
    assert wait_dead(grandchild)
    assert _alive(bystander.pid)

    assert not mock.is_live(shared_raw) and not mock.is_live(child_raw)
    assert not mock.is_live(slack_raw)
    assert mock.is_live(tg_raw) and mock.is_live(unrelated)
    assert len(revoke_calls(mock, "github")) == 1
    res = {r["fingerprint"]: r for r in rep["resources"]}
    assert len(res) == 4
    for raw in (shared_raw, child_raw, slack_raw):
        assert res[fingerprint(raw)]["closed"] is True
        assert res[fingerprint(raw)]["time_to_close_ms"] >= 0
    assert res[fingerprint(slack_raw)]["time_to_close_ms"] >= 300
    assert res[fingerprint(tg_raw)]["closed"] is False
    assert res[fingerprint(tg_raw)]["manual_required"] is True
    assert "revoked" in {v["status"] for v in rep["verification"]}
    dump = json.dumps(rep)
    for raw in (shared_raw, child_raw, slack_raw, tg_raw):
        assert raw not in dump

    for rid in (parent_id, child_id):
        g = _gate(api, rid)
        assert g["decision"] == "deny" and g["rule"] == "halt"
        assert haltfiles.run_halt(rid)["reason"] == "runaway"
    status, s = api("POST", f"/v1/runs/{child_id}/spend", {"reserve_usd": 0.1})
    assert s["ok"] is False

    _, late = api("POST", "/v1/runs", {"agent": "opencode", "parent_id": child_id})
    assert api("GET", f"/v1/runs/{late['run_id']}")[1]["status"] == "halted"
    assert _gate(api, late["run_id"])["decision"] == "deny"

    status, again = api("GET", f"/v1/kills/{rep['kill_id']}")
    assert again["evidence"] == rep["evidence"]
    status, st = api("GET", "/v1/status")
    assert st["runs"]["halted"] == 3 and st["global_halt"] is False
    assert st["last_kill"]["kill_id"] == rep["kill_id"]

    v = verify()
    assert v.ok and v.count == 1
    ledger = config.ledger_path()
    line = json.loads(ledger.read_text())
    assert line["payload"]["kill_id"] == rep["kill_id"]
    assert line["seq"] == rep["evidence"]["seq"] and line["hash"] == rep["evidence"]["hash"]
    for r in line["payload"]["resources"]:
        r["closed"] = True
    ledger.write_text(json.dumps(line) + "\n")
    assert not verify().ok


def test_ancestor_halt_denies_child(api, procs):  # noqa: F811
    _, p = api("POST", "/v1/runs", {"agent": "hermes"})
    _, c = api("POST", "/v1/runs", {"agent": "hermes", "parent_id": p["run_id"]})
    api.plane.store.set_status([p["run_id"]], "halted")
    g = _gate(api, c["run_id"], agent="hermes", tool="terminal")
    assert g["decision"] == "deny" and "ancestor" in g["reason"]


def test_budget_trip_kills_tree(api, procs):  # noqa: F811
    p = procs.sleeper()
    _, r = api(
        "POST", "/v1/runs", {"agent": "copilot", "pid": p.pid, "pgid": p.pid, "budget_usd": 1.0}
    )
    rid = r["run_id"]
    _, s = api("POST", f"/v1/runs/{rid}/spend", {"reserve_usd": 0.6})
    assert s["ok"] and not s["killed"]
    _, s = api("POST", f"/v1/runs/{rid}/spend", {"reserve_usd": 0.6})
    assert s["ok"] is False and s["killed"] is True
    assert s["remaining_usd"] == pytest.approx(0.4)
    assert reap(p)
    g = _gate(api, rid, agent="copilot", tool="shell")
    assert g["decision"] == "deny"
    assert api.plane.store.last_kill()["reason"] == "budget"


class _FinishOnHalt(BaseHTTPRequestHandler):
    """Halt webhook that behaves like `cutoff run`: when the agent dies it calls finish."""

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.finish_result = self.server.api(
            "POST", f"/v1/runs/{self.server.run_id}/finish", {}
        )
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def finish_hook(api):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FinishOnHalt)
    srv.api = api
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_budget_trip_reports_real_remaining_when_runner_finishes(api, finish_hook):
    _, parent = api("POST", "/v1/runs", {"agent": "copilot", "budget_usd": 1.0})
    hook = {"type": "http", "url": f"http://127.0.0.1:{finish_hook.server_address[1]}/halt"}
    _, child = api(
        "POST",
        "/v1/runs",
        {"agent": "copilot", "parent_id": parent["run_id"], "halt_targets": [hook]},
    )
    finish_hook.run_id = cid = child["run_id"]
    api("POST", f"/v1/runs/{cid}/spend", {"reserve_usd": 0.7, "commit_usd": 0.0})
    _, s = api("POST", f"/v1/runs/{cid}/spend", {"commit_usd": 0.7, "reserve_usd": 0.5})
    assert s["killed"] is True and s["ok"] is False
    assert s["remaining_usd"] == pytest.approx(0.3)
    assert finish_hook.finish_result == (200, {"ok": True})
    assert api("GET", f"/v1/runs/{cid}")[1]["status"] == "halted"

    _, s = api("POST", f"/v1/runs/{cid}/spend", {"commit_usd": 0.6})
    assert s["remaining_usd"] == pytest.approx(-0.3)


def test_finish_never_unhalts(api):
    _, r = api("POST", "/v1/runs", {"agent": "hermes", "budget_usd": 2.0})
    rid = r["run_id"]
    api("POST", f"/v1/runs/{rid}/spend", {"reserve_usd": 0.5})
    api("POST", "/v1/kill", {"run_id": rid, "scope": "tree", "reason": "stop"})
    assert api("POST", f"/v1/runs/{rid}/finish") == (200, {"ok": True})
    run = api("GET", f"/v1/runs/{rid}")[1]
    assert run["status"] == "halted" and run["reserved_usd"] == pytest.approx(0.5)
    assert _gate(api, rid, agent="hermes")["decision"] == "deny"
    _, done = api("POST", "/v1/runs", {"agent": "hermes"})
    api("POST", f"/v1/runs/{done['run_id']}/finish")
    api("POST", f"/v1/runs/{done['run_id']}/finish")
    assert api("GET", f"/v1/runs/{done['run_id']}")[1]["status"] == "finished"


@pytest.mark.parametrize("run_id", ["run_notyet", 12345, "../../etc/passwd", "x" * 500])
def test_gate_unknown_run(api, run_id):
    g = _gate(api, run_id)
    assert g["decision"] == "allow" and "not registered" in g["reason"]
    g = _gate(api, run_id, "terraform destroy")
    assert g["decision"] == "ask" and "not registered" in g["reason"]


def test_gate_unknown_run_with_halt_file_or_global_halt(api):
    haltfiles.set_run("run_notyet", "killed before it registered")
    g = _gate(api, "run_notyet")
    assert g["decision"] == "deny" and g["rule"] == "halt"
    haltfiles.set_global("incident")
    g = _gate(api, "run_other_unknown")
    assert g["decision"] == "deny" and "global halt" in g["reason"]


def test_exhausted_budget_denies_gate(api):
    _, r = api("POST", "/v1/runs", {"agent": "copilot", "budget_usd": 1.0, "kill_on_budget": False})
    rid = r["run_id"]
    api("POST", f"/v1/runs/{rid}/spend", {"commit_usd": 1.0})
    g = _gate(api, rid)
    assert g["decision"] == "deny" and g["rule"] == "budget"


def test_kill_all_sets_global_halt_and_resume(api, procs):  # noqa: F811
    ps = [procs.sleeper() for _ in range(3)]
    ids = []
    for p in ps:
        _, r = api("POST", "/v1/runs", {"agent": "hermes", "pid": p.pid, "pgid": p.pid})
        ids.append(r["run_id"])
    _, done = api("POST", "/v1/runs", {"agent": "hermes"})
    api("POST", f"/v1/runs/{done['run_id']}/finish")
    status, rep = api("POST", "/v1/kill", {"scope": "all", "reason": "incident"})
    assert status == 200
    assert set(rep["run_ids"]) == set(ids) | {done["run_id"]}
    assert not any(h["target"].get("run_id") == done["run_id"] for h in rep["halts"])
    assert all(reap(p) for p in ps)
    assert haltfiles.global_halt()["reason"] == "incident"
    assert _gate(api, None, agent="unknown")["decision"] == "deny"
    _, new = api("POST", "/v1/runs", {"agent": "hermes"})
    assert api("GET", f"/v1/runs/{new['run_id']}")[1]["status"] == "halted"
    assert api("GET", "/v1/status")[1]["global_halt"] is True

    status, res = api("POST", "/v1/resume", {})
    assert res["cleared"] is True
    assert haltfiles.global_halt() is None
    assert _gate(api, None, agent="unknown")["decision"] == "allow"
    assert _gate(api, ids[0])["decision"] == "deny"
    assert verify().count == 2 and verify().ok


def test_dry_run_changes_nothing(api, mock, procs, monkeypatch):  # noqa: F811
    p = procs.sleeper()
    raw = mock.issue("slack", "slack_bot")
    cred = env_cred(monkeypatch, "TEST_DRY_TOKEN", raw, "slack", "slack_bot")
    _, r = api(
        "POST",
        "/v1/runs",
        {"agent": "opencode", "pid": p.pid, "pgid": p.pid, "credentials": [cred]},
    )
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree", "dry_run": True})
    assert rep["dry_run"] is True
    assert p.poll() is None
    assert mock.is_live(raw) and not mock.requests
    assert rep["revokes"][0]["dry_run"] is True
    assert _gate(api, r["run_id"])["decision"] == "allow"


def test_no_revoke_halts_only(api, mock, procs, monkeypatch):  # noqa: F811
    p = procs.sleeper()
    raw = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_NOREV_TOKEN", raw, "github", "github_pat_classic")
    _, r = api("POST", "/v1/runs", {"agent": "x", "pid": p.pid, "credentials": [cred]})
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree", "revoke": False})
    assert reap(p)
    assert mock.is_live(raw) and not mock.requests
    assert rep["resources"][0]["closed"] is False


def test_changed_secret_is_not_revoked(api, mock, monkeypatch):  # noqa: F811
    raw = mock.issue("github", "github_pat_classic")
    other = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_ROT_TOKEN", raw, "github", "github_pat_classic")
    monkeypatch.setenv("TEST_ROT_TOKEN", other)
    _, r = api("POST", "/v1/runs", {"agent": "x", "credentials": [cred]})
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree"})
    assert not mock.requests
    assert mock.is_live(raw) and mock.is_live(other)
    assert rep["resources"][0]["manual_required"] is True
    assert "no longer matches" in rep["revokes"][0]["detail"]


def test_unresolvable_secret_needs_manual_steps(api, mock):  # noqa: F811
    raw = mock.issue("slack", "slack_bot")
    cred = {
        "provider": "slack",
        "kind": "slack_bot",
        "fingerprint": fingerprint(raw),
        "preview": "xoxb…",
        "secret_ref": {"kind": "env", "locator": "TEST_UNSET_VAR_FOR_CUTOFF"},
    }
    _, r = api("POST", "/v1/runs", {"agent": "x", "credentials": [cred]})
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree"})
    assert mock.is_live(raw)
    res = rep["resources"][0]
    assert res["closed"] is False and res["manual_required"] is True
    assert rep["revokes"][0]["steps"]


def test_unknown_provider_falls_back_to_manual(api, monkeypatch):
    cred = env_cred(monkeypatch, "TEST_ACME", "acme_live_" + "z" * 30, "acme", "acme_key")
    _, r = api("POST", "/v1/runs", {"agent": "x", "credentials": [cred]})
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree"})
    assert rep["resources"][0]["manual_required"] is True
    assert rep["revokes"][0]["steps"] and not rep["revokes"][0]["steps"][0]["automated"]


def test_slow_revocation_is_probed_until_closed(api, mock, monkeypatch):  # noqa: F811
    mock.propagation["slack"] = 0.8
    raw = mock.issue("slack", "slack_bot")
    cred = env_cred(monkeypatch, "TEST_SLOW_TOKEN", raw, "slack", "slack_bot")
    _, r = api("POST", "/v1/runs", {"agent": "x", "credentials": [cred]})
    _, rep = api("POST", "/v1/kill", {"run_id": r["run_id"], "scope": "tree"})
    assert rep["resources"][0]["closed"] is True
    assert rep["resources"][0]["time_to_close_ms"] >= 800
    assert rep["verification"][0]["status"] == "revoked"
    probes = [x for x in mock.requests if x["provider"] == "slack" and "auth.test" in x["path"]]
    assert len(probes) > 1


def test_synthetic_drill(api):
    status, rep = api("POST", "/v1/drills", {})
    assert status == 200, rep
    assert rep["drill"] is True
    assert rep["checks"]["passed"] is True
    assert rep["checks"]["gate_after_kill"] == "deny"
    assert len(rep["run_ids"]) == 2
    entry = json.loads(config.ledger_path().read_text().splitlines()[-1])
    assert entry["type"] == "drill" and entry["payload"]["checks"]["passed"] is True
    assert verify().ok


def test_drill_on_run(api, mock, procs, monkeypatch):  # noqa: F811
    p = procs.sleeper()
    raw = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_DRILL_TOKEN", raw, "github", "github_pat_classic")
    _, r = api("POST", "/v1/runs", {"agent": "x", "pid": p.pid, "credentials": [cred]})
    _, rep = api("POST", "/v1/drills", {"run_id": r["run_id"], "scope": "tree", "revoke": True})
    assert rep["drill"] is True and rep["resources"][0]["closed"] is True
    assert not mock.is_live(raw)
    assert reap(p)


def test_drill_revocation_is_a_dry_run_by_default(api, mock, procs, monkeypatch):  # noqa: F811
    p = procs.sleeper()
    raw = mock.issue("github", "github_pat_classic")
    cred = env_cred(monkeypatch, "TEST_DRILL_DRY", raw, "github", "github_pat_classic")
    _, r = api("POST", "/v1/runs", {"agent": "x", "pid": p.pid, "credentials": [cred]})
    status, rep = api("POST", "/v1/drills", {"run_id": r["run_id"]})
    assert status == 200 and rep["drill"] is True and rep["revoke_dry_run"] is True
    assert reap(p)  # halting is real
    assert mock.is_live(raw) and not revoke_calls(mock, "github")
    assert rep["revokes"][0]["dry_run"] is True
    assert rep["verification"][0]["status"] == "live"  # probed once
    assert rep["resources"][0]["canary"] is True


def test_hook_tamper_is_a_hard_deny(api):
    _, r = api("POST", "/v1/runs", {"agent": "opencode"})
    g = _gate(api, r["run_id"], "echo x > .opencode/plugin/cutoff.js")
    assert g["decision"] == "deny" and g["rule"] == "hook_tamper"
    assert g["rule_decision"] == "deny"
