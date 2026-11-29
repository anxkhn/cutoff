#!/usr/bin/env bash
# Runs the Cutoff fleet demo in a throwaway directory: three agents (OpenCode, Hermes,
# Copilot CLI) with canary credentials from the local mock provider, a budget trip, then
# `cutoff kill --all`, and prints what closed and how fast. Touches nothing outside the temp dir.
set -euo pipefail
cd "$(dirname "$0")/.."
exec uv run python examples/fleet_demo.py "$@"
