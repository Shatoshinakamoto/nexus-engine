#!/usr/bin/env bash
# =============================================================================
# File: scripts/release-check.sh
# Purpose: One-command Milestone 5 / release validation.
#          Runs every gate in docs/RELEASE-VALIDATION.md, writes per-tier JSON
#          reports plus a human-readable summary, and exits non-zero on failure.
#
# Usage:
#   bash scripts/release-check.sh                 # full run (all gates)
#   bash scripts/release-check.sh --skip-build    # reuse existing artifacts
#   bash scripts/release-check.sh --tiers 1,2     # subset of tiers
#   bash scripts/release-check.sh --with-docker   # also build/run container (needs the nexus-database repository
#                                                 # checked out next to this one, see Gate D1)
#
# Outputs (all gitignored):
#   e2e-reports/summary.md
#   e2e-reports/tierN.json
#   e2e-reports/gate-*.log
#
# Security: does not modify source, does not weaken tests, never writes outside
#           the repository (except Docker's own cache).
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

REPORT_DIR="e2e-reports"
mkdir -p "${REPORT_DIR}"

SKIP_BUILD=0
WITH_DOCKER=0
TIERS="1,2,3,4"
# BUGFIX: the help documents `--tiers 1,2` (space form) but only `--tiers=1,2` was accepted; both work now.
# SECURITY: the tier list is validated against an allow-list before use (CWE-20).
while [ "$#" -gt 0 ]; do
  arg="$1"; shift
  case "$arg" in
    --skip-build) SKIP_BUILD=1 ;;
    --with-docker) WITH_DOCKER=1 ;;
    --tiers)
      if [ "$#" -eq 0 ]; then echo "ERROR: --tiers requires a value, e.g. --tiers 1,2" >&2; exit 2; fi
      TIERS="$1"; shift ;;
    --tiers=*) TIERS="${arg#--tiers=}" ;;
    -h|--help)
      cat <<'USAGE'
NEXUS Engine release validation

Usage:
  bash scripts/release-check.sh [options]

Options:
  --skip-build      Reuse existing binaries and dist/ (skip Gate B)
  --tiers 1,2       Comma-separated subset of E2E tiers (default 1,2,3,4)
  --with-docker     Also build the image and smoke-test /health
  -h, --help        Show this help

Outputs (gitignored):
  e2e-reports/summary.md   Gate table + tier totals
  e2e-reports/tierN.json   Machine-readable per-tier results
  e2e-reports/*.log        Full logs for every gate
USAGE
      exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if ! [[ "${TIERS}" =~ ^[1-4](,[1-4])*$ ]]; then
  echo "ERROR: --tiers must be a comma list of 1-4, e.g. 1,2 (got '${TIERS}')" >&2; exit 2
fi

# Results collected as "gate|status|detail" lines
RESULTS_FILE="$(mktemp)"
trap 'rm -f "${RESULTS_FILE}"' EXIT

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
bad()  { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }
skip() { printf '\033[1;33m[SKIP]\033[0m %s\n' "$*"; }

record() { echo "$1|$2|$3" >> "${RESULTS_FILE}"; }

run_gate() {
  # run_gate <name> <logfile> <command...>
  local name="$1"; shift
  local log="$1"; shift
  info "${name}: $*"
  if "$@" > "${log}" 2>&1; then
    ok "${name}"
    record "${name}" "PASS" "${log}"
    return 0
  else
    local rc=$?
    bad "${name} (exit ${rc}) - see ${log}"
    tail -n 25 "${log}" | sed 's/^/    /'
    record "${name}" "FAIL" "${log}"
    return "${rc}"
  fi
}

###############################################################################
# Gate 0 — toolchain
###############################################################################
bold "NEXUS Engine release validation"
echo "Repo: ${REPO_ROOT}"
echo "Date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo

GATE0_FAIL=0
command -v cargo  >/dev/null 2>&1 || { bad "cargo not found (install Rust stable)"; GATE0_FAIL=1; }
command -v node   >/dev/null 2>&1 || { bad "node not found (22.13 or newer is needed)"; GATE0_FAIL=1; }
command -v python3 >/dev/null 2>&1 || { bad "python3 not found"; GATE0_FAIL=1; }

if command -v node >/dev/null 2>&1; then
  # node:sqlite works without a flag from 22.13, 23.4 and 24 on. The app checks the same rule (node_runs_gateway in
  # claude-rust/core/src/supervisor.rs).
  NODE_OK="$(node -p 'const [a,b]=process.versions.node.split(".").map(Number); (a>=24||(a===23&&b>=4)||(a===22&&b>=13))?"yes":"no"')"
  if [[ "${NODE_OK}" != "yes" ]]; then
    bad "Node $(node --version) cannot run the MCP gateway; 22.13 or newer is needed, and 23.4 or newer in the 23 line (node:sqlite)"
    GATE0_FAIL=1
  else
    ok "Node $(node --version)"
  fi
fi
if command -v cargo >/dev/null 2>&1; then ok "$(cargo --version)"; fi
if command -v python3 >/dev/null 2>&1; then ok "$(python3 --version)"; fi

if [[ ! -x .venv/bin/python3 ]]; then
  info "Creating .venv and installing Track 2 dependencies"
  python3 -m venv .venv && .venv/bin/pip install --quiet --upgrade pip \
    && .venv/bin/pip install --quiet -r research/weight-compiler/requirements.txt \
    || { bad ".venv setup failed"; GATE0_FAIL=1; }
fi
# NEXUS Desktop (gate A3) has its own lock files outside the root workspace. Install them from those lock files,
# with their integrity hashes and without install scripts (SECURITY: CWE-829), when they are missing.
for app in claude-ui claude-rust; do
  if [[ ! -d "${app}/node_modules" ]]; then
    info "Installing ${app} dependencies from ${app}/package-lock.json"
    npm --prefix "${app}" ci --ignore-scripts --no-audit --no-fund >/dev/null \
      || { bad "${app} dependencies could not be installed: run 'npm --prefix ${app} ci --ignore-scripts'"; GATE0_FAIL=1; }
  fi
done
if [[ "${GATE0_FAIL}" -ne 0 ]]; then
  record "Gate 0: toolchain" "FAIL" "-"
  bad "Toolchain requirements unmet; aborting."
  exit 1
fi
record "Gate 0: toolchain" "PASS" "-"
echo

###############################################################################
# Gate A — suite contract validation
###############################################################################
run_gate "Gate A: suite validation" "${REPORT_DIR}/gate-a.log" \
  python3 tests/e2e/run_e2e.py --validate-suite
GATE_A=$?

###############################################################################
# Gate A2 — scope coverage + desktop logic tests (no binaries, no Electron)
###############################################################################
run_gate "Gate A2: scope coverage audit" "${REPORT_DIR}/gate-a2-coverage.log" \
  python3 scripts/coverage-audit.py --check || GATE_A=1
# NEXUS Desktop (claude-ui + claude-rust) is the default desktop app; the Electron shell in deprecated/ is still
# tested until it is removed, so a regression there does not go unnoticed.
run_gate "Gate A3: desktop tests (NEXUS Desktop)" "${REPORT_DIR}/gate-a3-desktop.log" \
  bash -c 'npm --prefix claude-ui test && npm --prefix claude-rust test' || GATE_A=1
run_gate "Gate A3b: deprecated Electron shell tests" "${REPORT_DIR}/gate-a3b-desktop-deprecated.log" \
  node --test deprecated/desktop-electron/test/*.test.js || GATE_A=1
run_gate "Gate A4: GGUF ingestion" "${REPORT_DIR}/gate-a4-converter.log" \
  python3 research/converter/test_gguf_reader.py || GATE_A=1
run_gate "Gate A5: weight compiler CLI" "${REPORT_DIR}/gate-a5-weight-compiler.log" \
  .venv/bin/python research/weight-compiler/test_compile_weights.py || GATE_A=1

###############################################################################
# Gate B — build + unit tests
###############################################################################
GATE_B=0
if [[ "${SKIP_BUILD}" -eq 1 ]]; then
  skip "Gate B: build (--skip-build)"
  record "Gate B: build + unit tests" "SKIP" "-"
else
  run_gate "Gate B1: cargo build --release" "${REPORT_DIR}/gate-b1-build.log" \
    cargo build --release --workspace || GATE_B=1
  run_gate "Gate B2: cargo test --workspace" "${REPORT_DIR}/gate-b2-rust-test.log" \
    cargo test --workspace || GATE_B=1
  run_gate "Gate B3: npm build" "${REPORT_DIR}/gate-b3-npm-build.log" \
    npm run build || GATE_B=1
  run_gate "Gate B4: npm test" "${REPORT_DIR}/gate-b4-npm-test.log" \
    npm test || GATE_B=1
fi

###############################################################################
# Gate C — E2E tiers
###############################################################################
GATE_C=0
IFS=',' read -r -a TIER_LIST <<< "${TIERS}"
SELECTED_TIERS=()
for t in "${TIER_LIST[@]}"; do
  t="$(echo "$t" | tr -d '[:space:]')"
  [[ -z "$t" ]] && continue
  if [[ ! "$t" =~ ^[1-4]$ ]]; then
    bad "Invalid tier '$t' (expected 1..4)"; GATE_C=1; continue
  fi
  SELECTED_TIERS+=("$t")
  # Drop any report left by a previous run: a tier that fails early can leave a
  # stale tierN.json behind, and the summary would otherwise report its numbers.
  rm -f "${REPORT_DIR}/tier${t}.json"
  run_gate "Gate C: E2E tier ${t}" "${REPORT_DIR}/tier${t}.log" \
    python3 tests/e2e/run_e2e.py --tier "${t}" \
      --json-report "${REPORT_DIR}/tier${t}.json" || GATE_C=1
done

###############################################################################
# Gate D — container (optional)
###############################################################################
GATE_D=0
if [[ "${WITH_DOCKER}" -eq 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    bad "Gate D: docker not installed"
    record "Gate D: container" "FAIL" "-"
    GATE_D=1
  else
    # The Rust stage of `Dockerfile` copies the crate `nxdb` from the nexus-database repository beside this one.
    # SECURITY: a folder on this computer. Without the option the build looks for an image called "nexus-database" in
    # a public registry, where a stranger could take that name (CWE-427). CI and docker-compose.yml pass it too.
    run_gate "Gate D1: docker build" "${REPORT_DIR}/gate-d1-docker-build.log" \
      docker build --build-context nexus-database=../nexus-database -t nexus-engine:release-check . || GATE_D=1
    if [[ "${GATE_D}" -eq 0 ]]; then
      info "Gate D2: container smoke test"
      CID="$(docker run -d -p 127.0.0.1::11435 -e NEXUS_MOCK_OLLAMA=1 nexus-engine:release-check)"
      PORT="$(docker port "${CID}" 11435/tcp | awk -F: '{print $NF}')"
      HEALTH_OK=0
      for _ in $(seq 1 30); do
        if curl -fsS "http://127.0.0.1:${PORT}/health" > "${REPORT_DIR}/gate-d2-health.json" 2>/dev/null; then
          HEALTH_OK=1; break
        fi
        sleep 1
      done
      docker rm -f "${CID}" >/dev/null 2>&1 || true
      if [[ "${HEALTH_OK}" -eq 1 ]]; then
        ok "Gate D2: container /health"
        record "Gate D2: container health" "PASS" "${REPORT_DIR}/gate-d2-health.json"
      else
        bad "Gate D2: container /health did not become ready"
        record "Gate D2: container health" "FAIL" "-"
        GATE_D=1
      fi
    fi
  fi
else
  skip "Gate D: container (use --with-docker)"
  record "Gate D: container" "SKIP" "-"
fi

###############################################################################
# Summary
###############################################################################
echo
bold "================ RELEASE VALIDATION SUMMARY ================"
PASS_COUNT=$(grep -c '|PASS|' "${RESULTS_FILE}" || true)
FAIL_COUNT=$(grep -c '|FAIL|' "${RESULTS_FILE}" || true)
SKIP_COUNT=$(grep -c '|SKIP|' "${RESULTS_FILE}" || true)

SUMMARY="${REPORT_DIR}/summary.md"
{
  echo "# NEXUS Engine — Release Validation Summary"
  echo
  echo "- Generated: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "- Commit: \`$(git rev-parse --short HEAD 2>/dev/null || echo unknown)\`"
  echo "- Node: $(node --version 2>/dev/null || echo n/a)"
  echo "- Rust: $(cargo --version 2>/dev/null || echo n/a)"
  echo "- Python: $(python3 --version 2>/dev/null || echo n/a)"
  echo
  echo "| Gate | Result | Evidence |"
  echo "|---|---|---|"
  while IFS='|' read -r name status detail; do
    [[ -z "${name}" ]] && continue
    echo "| ${name} | **${status}** | \`${detail}\` |"
  done < "${RESULTS_FILE}"
  echo
  echo "**Totals:** ${PASS_COUNT} passed, ${FAIL_COUNT} failed, ${SKIP_COUNT} skipped."
  echo
  echo "## Tier totals"
  echo
  echo "| Tier | Total | Passed | Failed | Report |"
  echo "|---|---|---|---|---|"
  for t in ${SELECTED_TIERS[@]+"${SELECTED_TIERS[@]}"}; do
    if [[ -f "${REPORT_DIR}/tier${t}.json" ]]; then
      python3 - "${REPORT_DIR}/tier${t}.json" "$t" <<'PY'
import json, sys
p, tier = sys.argv[1], sys.argv[2]
d = json.load(open(p))
print(f"| {tier} | {d['total']} | {d['passed']} | {d['failed']} | `{p}` |")
PY
    fi
  done
  echo
  if [[ "${FAIL_COUNT}" -eq 0 ]]; then
    echo "**Result: RELEASE READY** (all executed gates passed)."
  else
    echo "**Result: NOT READY** — see failing gate logs above."
  fi
} > "${SUMMARY}"

while IFS='|' read -r name status detail; do
  [[ -z "${name}" ]] && continue
  case "${status}" in
    PASS) printf '  %-42s %s\n' "${name}" "PASS" ;;
    FAIL) printf '  %-42s %s\n' "${name}" "FAIL" ;;
    SKIP) printf '  %-42s %s\n' "${name}" "SKIP" ;;
  esac
done < "${RESULTS_FILE}"

echo
printf '  Passed: %s   Failed: %s   Skipped: %s\n' "${PASS_COUNT}" "${FAIL_COUNT}" "${SKIP_COUNT}"
echo "  Summary: ${SUMMARY}"
echo

if [[ "${FAIL_COUNT}" -ne 0 ]]; then
  bold "Result: NOT RELEASE READY"
  exit 1
fi

bold "Result: RELEASE READY (all executed gates passed)"
exit 0
