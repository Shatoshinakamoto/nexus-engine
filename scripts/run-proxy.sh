#!/usr/bin/env bash
# =============================================================================
# File: scripts/run-proxy.sh
# Purpose: Convenient launcher for nexus-proxy with sensible defaults.
# Security: Binds to loopback only by default; never exposes the proxy externally.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Prefer release binary, fall back to debug
if [[ -x "${REPO_ROOT}/target/release/nexus-proxy" ]]; then
  BIN="${REPO_ROOT}/target/release/nexus-proxy"
elif [[ -x "${REPO_ROOT}/target/debug/nexus-proxy" ]]; then
  BIN="${REPO_ROOT}/target/debug/nexus-proxy"
else
  echo "ERROR: nexus-proxy binary not found." >&2
  echo "Run 'cargo build --release' first." >&2
  exit 1
fi

# Defaults (can be overridden by environment or flags)
HOST="${NEXUS_PROXY_HOST:-127.0.0.1}"
PORT="${NEXUS_PROXY_PORT:-11435}"
OLLAMA_URL="${NEXUS_OLLAMA_URL:-http://127.0.0.1:11434}"
DB_PATH="${NEXUS_DB_PATH:-${REPO_ROOT}/nexus_state.db}"
MOCK="${NEXUS_MOCK_OLLAMA:-0}"

ARGS=(
  --host "${HOST}"
  --port "${PORT}"
  --ollama-url "${OLLAMA_URL}"
  --db-path "${DB_PATH}"
)

if [[ "${MOCK}" == "1" || "${MOCK}" == "true" ]]; then
  ARGS+=(--mock-ollama)
  echo "Starting nexus-proxy in MOCK mode on ${HOST}:${PORT}"
else
  echo "Starting nexus-proxy on ${HOST}:${PORT} -> ${OLLAMA_URL}"
fi

exec "${BIN}" "${ARGS[@]}" "$@"
