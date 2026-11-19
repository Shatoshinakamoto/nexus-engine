# NEXUS Engine — E2E Test Infrastructure (`TEST_INFRA.md`)

## 1. Overview & Philosophy

The NEXUS Engine E2E Test Suite (`tests/e2e/` at the repository root) is a **requirement-driven, opaque-box** verification suite built directly from the user requirements, architecture specifications (`00_NEXUS`, `01_NEXUS`, `02_NEXUS`, `CLAUDE.md`, `NEXUS_Original_Research_and_Brainstorm.pdf`), and `PROJECT.md § Interface Contracts`.

- **Opaque-Box Isolation**: The E2E suite interacts with NEXUS Engine strictly through its public external contracts:
  1. **Compiled Rust Binaries**: `nexus-proxy`, `nexus-ir`, `nexus-ternary` (discovered in `target/release/` or `target/debug/`).
  2. **HTTP & SSE Endpoints**: `nexus-proxy` listening on an ephemeral localhost port (`GET /health`, `POST /api/chat`, `POST /v1/chat/completions`, `POST /api/embed`, `GET /api/tags`, `POST /nexus/airlock/ingest`, `POST /nexus/tools/execute`, `POST /nexus/workflows/execute`, `GET /nexus/state/summary`).
  3. **SQLite State Database (`nexus_state.db`)**: Direct transactional inspection of the 5 core tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`), FTS5 virtual tables (`episodic_memories_fts`, `tool_cards_fts`), WAL mode, and foreign key constraints.
  4. **TypeScript CLI & Packages**: `packages/mcp-gateway`, `node packages/nexus-cli/dist/index.js`, and `node benchmarks/baseline-runner/dist/index.js`.
  5. **Python Research Pipeline**: `python3 research/weight-compiler/compile_weights.py`.
  6. **Repository & Security/Documentation Layout**: Monorepo manifests, `.gitignore`, NIST/STIG/OWASP security headers, and `docs/` tree (`CLAUDE.md`).

- **Scratch Directory Isolation**: All temporary SQLite databases, synthetic `.gguf`/`.safetensors` weight fixtures, JSON inputs/outputs, and server logs created during E2E execution are placed exclusively under `$NEXUS_E2E_SCRATCH/<run_id>/` (default: `<repo>/scratch/e2e_runs/`) and cleaned up automatically upon test completion.

---

## 2. Test Runner CLI & Invocation

The unified E2E test runner is located at `tests/e2e/run_e2e.py`:

```bash
# Validate suite structure, syntax, feature coverage (F-01..F-20), and tier counts (>=230 tests)
python3 tests/e2e/run_e2e.py --validate-suite

# Run individual tiers sequentially during Milestone 5 Phase 1
python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4

# Run all 4 tiers (default when no flags or --all is passed)
python3 tests/e2e/run_e2e.py --all

# Run tests for a specific feature ID (e.g., F-05)
python3 tests/e2e/run_e2e.py --feature F-05

# Output machine-readable JSON report
python3 tests/e2e/run_e2e.py --all --json-report ./e2e-reports/all.json
```

### Exit Codes
- `0`: All selected tests (or `--validate-suite` checks) passed 100%.
- `1`: One or more E2E test assertions or suite validation checks failed.

---

## 3. 4-Tier Testing Pyramid & Quantitative Thresholds

| Tier | Name | Scope & Purpose | Minimum Count |
|------|------|-----------------|---------------|
| **Tier 1** | **Feature Coverage** | Isolated happy-path functional tests verifying every feature `F-01` through `F-20` (`>= 5` distinct tests per feature). | `>= 100` tests (`>= 5` / feature) |
| **Tier 2** | **Boundary & Corner Cases** | Boundary values (e.g., exact 250 vs. 251 token airlock threshold, 0-token inputs, TTL expiry boundary, `confidence` 0.0/1.0, $\alpha = 0$ zero matrix), malformed inputs, truncated `.gguf`/`.safetensors`, SQLi/path-traversal/ReDoS/secret-redaction security tests (`>= 5` per feature). | `>= 100` tests (`>= 5` / feature) |
| **Tier 3** | **Cross-Feature Combinations** | Pairwise and multi-feature interaction tests verifying data flow across components (`mcp-gateway -> tool_cards -> nexus-proxy -> Airlock -> artifact.query -> task.update -> Scrubber -> memory.recall`, `compile_weights.py -> nexus-ir -> nexus-ternary`). | `>= 20` tests |
| **Tier 4** | **Real-World Application Scenarios** | Complete end-to-end user & agent workflows simulating realistic production sessions (multi-turn coding assistant with 20 MCP tools, large log airlock investigation, failure memory loop recovery, declarative workflow pause on destructive tool, full Track 2 ternary compilation & inference pipeline, full comparative benchmark run). | `>= 10` tests |
| **Total** | **All Tiers (1–4)** | Complete Requirement-Driven E2E Suite | **`>= 230` tests** |

---

## 4. Environment & Fixture Management

- **Port Allocation**: Each test spawning `nexus-proxy` binds to a dynamically allocated free localhost TCP port (`127.0.0.1:<ephemeral_port>`) and passes `--mock-ollama` (or connects to a per-test mock upstream server / live Ollama on `127.0.0.1:11434` when available) and `--db-path <scratch>/<run_id>/<test_id>/nexus_state.db`.
- **Binary Resolution**: `tests/e2e/harness.py` locates compiled Rust binaries in `target/release/<bin>` first, falling back to `target/debug/<bin>`, and locates compiled TypeScript entrypoints at `packages/nexus-cli/dist/index.js`, `packages/mcp-gateway/dist/index.js`, and `benchmarks/baseline-runner/dist/index.js`.
- **Python Dependencies**: Track 2 tests execute `research/weight-compiler/compile_weights.py`, which requires `numpy`, `scipy`, and `safetensors`. Install them into `.venv` (`bash scripts/setup-dev.sh`, or `python3 -m venv .venv && .venv/bin/pip install -r research/weight-compiler/requirements.txt`). The harness prefers `.venv/bin/python3` when present.
- **Synthetic Model Fixtures**: `tests/e2e/harness.py` deterministically generates valid and malformed `.gguf` (v2/v3) and `.safetensors` binary fixtures in the scratch directory for testing `F-17` (`nexus-ir`), `F-18` (`compile_weights.py`), and `F-19` (`nexus-ternary`).

---

## 5. One-command validation

`bash scripts/release-check.sh [--skip-build] [--tiers 1,2] [--with-docker]`
runs toolchain checks, suite validation, Rust/TypeScript unit tests, every
selected E2E tier, and an optional container smoke test. It writes
`e2e-reports/summary.md` (gate table + tier totals), `e2e-reports/tierN.json`,
and one log per gate, then exits non-zero if anything failed. The same gates are
described step by step in `docs/RELEASE-VALIDATION.md`.
