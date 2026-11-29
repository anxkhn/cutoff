"""`cutoff run`: register an agent run, start it in its own process group, forward signals,
mark it finished on exit."""

from __future__ import annotations

import contextlib
import inspect
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from cutoff import config
from cutoff.integrations import client
from cutoff.models import CredentialRef, Run, SecretRef, to_dict

FORWARDED_SIGNALS = (
    signal.SIGINT,
    signal.SIGTERM,
    signal.SIGHUP,
    signal.SIGQUIT,
    signal.SIGUSR1,
    signal.SIGUSR2,
)


def _warn(msg: str) -> None:
    print(f"cutoff run: {msg}", file=sys.stderr)


def _scan_findings(agent: str, home: Path | None) -> list[dict[str, Any]] | None:
    """Findings for one agent from the scanner's Python API, as dicts. None if unavailable.
    ``home=None`` scans the real home the way `cutoff scan` does, honoring HERMES_HOME,
    XDG_CONFIG_HOME, XDG_DATA_HOME, COPILOT_HOME and the other agent home variables."""
    try:
        import cutoff.scan as scan_mod
    except ImportError:
        return None
    fn = getattr(scan_mod, "scan", None) or getattr(scan_mod, "run_scan", None)
    if fn is None:
        return None
    params = inspect.signature(fn).parameters
    kwargs: dict[str, Any] = {}
    if "home" in params:
        kwargs["home"] = home
    if "agents" in params:
        kwargs["agents"] = [agent]
    elif "agent" in params:
        kwargs["agent"] = [agent]
    try:
        report = fn(**kwargs)
    except Exception as e:  # scanner bugs must not stop the agent from starting
        _warn(f"scan failed ({type(e).__name__}); starting without credentials")
        return None
    return [to_dict(f) for f in getattr(report, "findings", [])]


def _findings_from_file(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text())
    findings = data.get("findings", []) if isinstance(data, dict) else data
    return [f for f in findings if isinstance(f, dict)]


def credentials_from_findings(
    findings: list[dict[str, Any]], agents: set[str]
) -> list[CredentialRef]:
    out: dict[str, CredentialRef] = {}
    for f in findings:
        secret = f.get("secret")
        if not isinstance(secret, dict) or not secret.get("fingerprint"):
            continue
        if agents and f.get("agent") not in agents:
            continue
        fp = secret["fingerprint"]
        if fp in out:
            continue
        ref = f.get("secret_ref")
        out[fp] = CredentialRef(
            provider=str(secret.get("provider") or "unknown"),
            kind=str(secret.get("kind") or "unknown"),
            fingerprint=fp,
            preview=str(secret.get("preview") or ""),
            secret_ref=SecretRef(**ref) if isinstance(ref, dict) else None,
            scope=f"{f.get('agent')}: {f.get('source_path')}",
        )
    return list(out.values())


def collect_credentials(
    agent: str, home: Path | None, from_scan: Path | None, attach_host: bool
) -> list[CredentialRef]:
    agents = {agent, "host"} if attach_host else {agent}
    if from_scan is not None:
        return credentials_from_findings(_findings_from_file(from_scan), agents)
    findings = _scan_findings(agent, home)
    if findings is None:
        _warn("scanner not available; run registered without credentials")
        return []
    return credentials_from_findings(findings, agents)


# The child starts held in this trampoline, so its pid and process group exist before the run is
# registered, and the run token (issued at registration) can still be in its environment.
# It reads one JSON message from the pipe, then execs the real command in the same process.
_TRAMPOLINE = r"""
import json, os, sys
fd = int(sys.argv[1])
chunks = []
while True:
    chunk = os.read(fd, 65536)
    if not chunk:
        break
    chunks.append(chunk)
os.close(fd)
try:
    msg = json.loads(b"".join(chunks) or b"{}")
except ValueError:
    msg = {}
if not msg.get("go"):
    sys.exit(int(msg.get("code", 125)))
env = dict(os.environ)
for k in msg.get("unset", []):
    env.pop(k, None)
env.update(msg.get("env", {}))
try:
    os.execvpe(sys.argv[2], sys.argv[2:], env)
except OSError as e:
    sys.stderr.write("cutoff run: cannot start %r: %s\n" % (sys.argv[2], e.strerror or e))
    sys.exit(127)
"""

EXIT_HALTED = 126
TOKEN_VARS = ("CUTOFF_TOKEN",)
# Where the admin token lives. The agent gets the halt directory instead (read-only use).
HIDDEN_VARS = ("CUTOFF_HOME",)


def _halt_dir() -> str:
    return os.environ.get(client.ENV_HALT_DIR) or str(config.home())


def child_env(run: Run, ancestors: list[str], run_token: str | None) -> tuple[dict, list[str]]:
    """Variables to set and unset in the child. The child gets the run token, never the admin
    token or CUTOFF_HOME; an unregistered child gets no token at all."""
    env = {
        "CUTOFF_URL": config.server_url(),
        client.ENV_HALT_DIR: _halt_dir(),
        "CUTOFF_AGENT": run.agent,
        # OpenCode takes its project from $PWD; a stale one loads the wrong project's plugins.
        "PWD": os.getcwd(),
    }
    if run_token is None:
        return env, [*HIDDEN_VARS, *TOKEN_VARS, client.ENV_RUN_ID, client.ENV_ANCESTORS]
    env.update(
        {
            client.ENV_RUN_ID: run.run_id,
            client.ENV_ANCESTORS: ":".join(ancestors),
            "CUTOFF_TOKEN": run_token,
        }
    )
    return env, list(HIDDEN_VARS)


SECRET_FLAGS = {
    "-H", "-u", "--header", "--headers", "--token", "--password", "--passwd", "--pass",
    "--secret", "--api-key", "--apikey", "--key", "--auth", "--authorization", "--bearer",
    "--cookie", "--user", "--client-secret", "--access-token",
}  # fmt: skip
REDACTED = "<redacted>"


def _has_secret(arg: str) -> bool:
    try:
        from cutoff import secrets
    except ImportError:
        return False
    try:
        return bool(secrets.classify(arg) or secrets.extract_secrets(arg))
    except Exception:
        return True


def redacted_argv(cmd: list[str]) -> list[str]:
    """The command with secret-looking values replaced: anything the classifier recognizes and
    the value after flags such as --token, --header, --password and -H."""
    out: list[str] = []
    after_flag = False
    for arg in cmd:
        flag, eq, _ = arg.partition("=")
        if after_flag:
            out.append(REDACTED)
        elif eq and flag in SECRET_FLAGS:
            out.append(f"{flag}={REDACTED}")
        elif _has_secret(arg):
            out.append(REDACTED)
        else:
            out.append(arg)
        after_flag = arg in SECRET_FLAGS
    return out


def default_label(cmd: list[str]) -> str:
    argv = redacted_argv(cmd)
    return " ".join([Path(cmd[0]).name, *argv[1:]])[:80]


def _release(fd: int, msg: dict[str, Any]) -> None:
    data = json.dumps(msg).encode()
    with contextlib.suppress(BrokenPipeError, OSError):
        while data:
            data = data[os.write(fd, data) :]
    with contextlib.suppress(OSError):
        os.close(fd)


def _take_terminal(pgid: int) -> int | None:
    """Give the child's process group the controlling terminal so interactive agents can read
    it. Returns the previous foreground group to restore, or None."""
    if not sys.stdin.isatty():
        return None
    fd = sys.stdin.fileno()
    try:
        previous = os.tcgetpgrp(fd)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(fd, pgid)
        return previous
    except OSError:
        return None


def _restore_terminal(previous: int | None) -> None:
    if previous is None:
        return
    with contextlib.suppress(OSError):
        os.tcsetpgrp(sys.stdin.fileno(), previous)


def run_command(
    cmd: list[str],
    *,
    agent: str,
    label: str = "",
    parent: str | None = None,
    budget: float | None = None,
    credentials: list[CredentialRef] | None = None,
    session_id: str | None = None,
) -> int:
    if not cmd:
        _warn("no command given; usage: cutoff run [options] -- CMD ...")
        return 2
    parent = parent or os.environ.get(client.ENV_RUN_ID) or None
    ancestors = client.run_chain(parent) if parent else []
    run = Run(
        agent=agent,
        label=label or default_label(cmd),
        parent_id=parent,
        host=socket.gethostname(),
        budget_usd=budget,
        credentials=credentials or [],
        session_id=session_id,
    )
    halted = client.halt_file_reason(ancestors)
    if halted:
        _warn(f"refusing to start: {halted}")
        return EXIT_HALTED
    if shutil.which(cmd[0]) is None:
        _warn(f"cannot start {cmd[0]!r}: command not found")
        return 127
    admin = os.environ.get("CUTOFF_TOKEN", "")
    if admin and not admin.startswith("crt_"):
        _warn(
            "CUTOFF_TOKEN in this environment holds the admin token; the agent can read it from "
            f"/proc/{os.getpid()}/environ. Keep it in $CUTOFF_HOME/token or run agents as "
            "another user."
        )
    read_fd, write_fd = os.pipe()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", _TRAMPOLINE, str(read_fd), *cmd],
            pass_fds=(read_fd,),
            process_group=0,
        )
    except OSError as e:
        os.close(read_fd)
        os.close(write_fd)
        _warn(f"cannot start {cmd[0]!r}: {e.strerror or e}")
        return 127
    os.close(read_fd)
    run.pid = run.pgid = proc.pid
    run.halt_targets = [{"type": "process", "pid": proc.pid, "pgid": proc.pid}]

    def forward(signum: int, _frame: Any) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signum)

    previous = {s: signal.signal(s, forward) for s in FORWARDED_SIGNALS}
    terminal = _take_terminal(proc.pid)
    run_token, err = client.register_run(to_dict(run))
    if run_token is not None:
        print(f"cutoff run: {run.run_id} pid={proc.pid} agent={agent}", file=sys.stderr)
        env, unset = child_env(run, ancestors, run_token)
        _release(write_fd, {"go": True, "env": env, "unset": unset})
    elif client.fail_mode() == "closed":
        _warn(f"could not register run ({err}); not starting it because CUTOFF_FAIL_MODE=closed")
        _release(write_fd, {"go": False, "code": 1})
    else:
        _warn(f"could not register run ({err}); starting it unmanaged")
        env, unset = child_env(run, ancestors, None)
        _release(write_fd, {"go": True, "env": env, "unset": unset})
    try:
        rc = proc.wait()
    finally:
        _restore_terminal(terminal)
        for s, h in previous.items():
            signal.signal(s, h)
    halt = client.halt_record([run.run_id, *ancestors]) if run_token is not None else None
    if run_token is not None:
        ok, err = client.finish_run(run.run_id)
        if not ok:
            _warn(f"could not mark {run.run_id} finished ({err})")
    if halt is not None:
        _warn(halted_message(halt))
        return EXIT_HALTED
    return rc if rc >= 0 else 128 - rc


def halted_message(halt: dict[str, Any]) -> str:
    def clean(v: Any, n: int) -> str:
        return "".join(ch if ch.isprintable() else "?" for ch in str(v))[:n]

    reason = clean(halt.get("reason") or "no reason given", 200)
    where = "global halt" if halt.get("scope") == "global" else f"run {halt.get('scope')}"
    kill = f", {clean(halt['kill_id'], 64)}" if halt.get("kill_id") else ""
    return f"halted by Cutoff: {reason} ({where}{kill})"
