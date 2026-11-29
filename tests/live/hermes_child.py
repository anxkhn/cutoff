"""Runs inside Hermes Agent's own venv. Loads Hermes from source (read-only), registers the shell
hooks from $HERMES_HOME/config.yaml the way the gateway does, then sends tool calls through the
real dispatch path (`model_tools.handle_function_call`, which calls
`hermes_cli.plugins._dispatch_pre_tool_call_hooks` before the tool runs).

argv[1]: JSON file with {"calls": [{"tool", "args"}], "out": path, "base": temp dir}. Writes
results as JSON. Never run against the real ~/.hermes: hermes_live.py sets HOME and HERMES_HOME
to dirs under "base".
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

HERMES_SRC = os.environ.get("HERMES_SRC", str(Path.home() / ".hermes" / "hermes-agent"))


def main() -> int:
    spec = json.loads(Path(sys.argv[1]).read_text())
    hermes_home = os.environ["HERMES_HOME"]
    base = Path(spec["base"]).resolve()
    assert base in Path(hermes_home).resolve().parents, (
        "refusing a HERMES_HOME outside the temp dir"
    )
    sys.path.insert(0, spec.get("hermes_src", HERMES_SRC))

    import model_tools
    from agent import shell_hooks
    from hermes_cli.config import load_config
    from hermes_cli.plugins import _dispatch_pre_tool_call_hooks

    cfg = load_config()
    registered = shell_hooks.register_from_config(cfg, accept_hooks=False)
    out = {
        "hermes_home": hermes_home,
        "registered": [
            {"event": s.event, "command": s.command, "fail_closed": s.fail_closed}
            for s in registered
        ],
        "approvals_mode": (cfg.get("approvals") or {}).get("mode"),
        "calls": [],
    }
    for call in spec["calls"]:
        t0 = time.monotonic()
        directive = None
        if call.get("directive_only"):
            block, modified = _dispatch_pre_tool_call_hooks(
                call["tool"], call["args"], session_id="live-test", tool_call_id="call_live"
            )
            directive = {"block": block, "modified": modified}
            result = None
        else:
            result = model_tools.handle_function_call(
                call["tool"],
                call["args"],
                task_id="live-test",
                tool_call_id="call_live",
                session_id="live-test",
            )
        out["calls"].append(
            {
                "tool": call["tool"],
                "args": call["args"],
                "directive": directive,
                "result": result[:600] if isinstance(result, str) else result,
                "elapsed_s": round(time.monotonic() - t0, 2),
            }
        )
    Path(spec["out"]).write_text(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
