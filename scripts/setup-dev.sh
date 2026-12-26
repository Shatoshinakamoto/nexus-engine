#!/usr/bin/env bash
# =============================================================================
# File: scripts/setup-dev.sh
# Purpose: One-command developer bootstrap for NEXUS Engine.
#          - verifies toolchain versions
#          - installs Node workspace dependencies and builds dist/
#          - creates .venv and installs Track 2 Python dependencies
#          - runs Track 2 converter/compiler smoke tests
#          - validates the E2E suite structure
# Security: Installs only from pinned manifests; never writes outside the repo
#           (except the pip/npm caches owned by the invoking user).
# =============================================================================
set -euo pipefail

# SECURITY: the script takes no arguments. Without this guard `--help` (or a typo) silently started
# a full install (npm ci, pip install) in the repository (CWE-20: fail closed on unexpected input).
case "${1:-}" in
  "") ;;
  -h|--help)
    echo "usage: bash scripts/setup-dev.sh   (no options; installs Node and Python dev dependencies, then runs smoke tests)"
    exit 0 ;;
  *)
    echo "setup-dev.sh: unknown argument '$1'; the script takes no options (see --help)" >&2
    exit 2 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Toolchain checks
# ---------------------------------------------------------------------------
# rustup, not a fixed Rust package: rustup reads rust-toolchain.toml and installs the release pinned there on the
# first cargo call, so this machine builds with the same compiler as CI (docs/configuration/rust-toolchain.md).
command -v cargo >/dev/null 2>&1 || fail "cargo not found. Install rustup from https://rustup.rs (it installs the Rust release pinned in rust-toolchain.toml)"
command -v node  >/dev/null 2>&1 || fail "node not found. Node.js 22.13 or newer is required."
command -v python3 >/dev/null 2>&1 || fail "python3 not found."

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
NODE_MINOR="$(node -p 'process.versions.node.split(".")[1]')"
# The MCP gateway keeps its state with node:sqlite, which works without a flag from 22.13, 23.4 and 24 on. The app
# checks the same rule (node_runs_gateway in claude-rust/core/src/supervisor.rs).
if (( NODE_MAJOR < 22 || (NODE_MAJOR == 22 && NODE_MINOR < 13) || (NODE_MAJOR == 23 && NODE_MINOR < 4) )); then
  fail "Node.js 22.13 or newer is required, and 23.4 or newer in the 23 line, for the built-in node:sqlite module (found $(node --version))."
fi

info "Rust: $(cargo --version)"
info "Node: $(node --version)"
info "Python: $(python3 --version)"

# ---------------------------------------------------------------------------
# Node workspaces
# ---------------------------------------------------------------------------
info "Installing Node workspace dependencies"
npm ci --no-audit --no-fund

info "Building TypeScript packages"
npm run build

# ---------------------------------------------------------------------------
# Python Track 2 dependencies (isolated in .venv; the E2E harness prefers it)
# ---------------------------------------------------------------------------
if [[ ! -x .venv/bin/python3 ]]; then
  info "Creating Python virtual environment (.venv)"
  python3 -m venv .venv
fi
info "Installing Track 2 Python dependencies"
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r research/weight-compiler/requirements.txt

# ---------------------------------------------------------------------------
# Suite contract validation
# ---------------------------------------------------------------------------
info "Testing Track 2 GGUF converter and weight compiler"
.venv/bin/python research/converter/test_gguf_reader.py
.venv/bin/python research/weight-compiler/test_compile_weights.py

info "Validating E2E suite structure"
python3 tests/e2e/run_e2e.py --validate-suite

cat <<'EOF'

Setup complete.

Next:
  cargo build --release --workspace
  python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json
  # or simply: make e2e-report
EOF
