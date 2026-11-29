#!/bin/sh
# Cutoff gate for Hermes pre_tool_call shell hooks: reads the hook payload on stdin,
# prints {} to allow or {"action": "block", ...} and exits 2 to block.
# Contract: ~/.hermes/hermes-agent/agent/shell_hooks.py and
# website/docs/user-guide/features/hooks.md (Shell Hooks).
# Halt files are checked first, so a halted run is blocked even when Python is gone.
d="${CUTOFF_HALT_DIR:-${CUTOFF_HOME:-$HOME/.cutoff}}"
for r in "" $CUTOFF_RUN_ID $(echo "$CUTOFF_RUN_ANCESTORS" | tr : " "); do
  if [ -e "$d/halted${r:+.d/$r}" ]; then
    echo "Cutoff: ${r:-global} halted" >&2
    exit 2
  fi
done
"${CUTOFF_BIN:-cutoff}" gate --agent hermes
c=$?
case $c in 0|2) exit $c;; esac
# The gate could not run: deny managed runs unless CUTOFF_FAIL_MODE=open.
case "${CUTOFF_FAIL_MODE:-auto}" in
  [Oo][Pp][Ee][Nn]) exit $c;;
  auto) [ -n "$CUTOFF_RUN_ID" ] || exit $c;;
esac
echo "Cutoff: gate failed (exit $c); denying" >&2
exit 2
