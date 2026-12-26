# NEXUS Engine E2E Test Suite

Opaque-box, requirement-driven test suite covering Features `F-01` through `F-20`
across 4 tiers (**234 tests** total).

The suite is portable: repository paths and scratch directories are detected at
runtime. Nothing needs to be edited before running on a new machine.

## 1. Prerequisites

| Component | Version | Used by |
|---|---|---|
| Rust (stable) | ≥ 1.95 (`rust-version` in `Cargo.toml`) | `nexus-proxy`, `nexus-ir`, `nexus-ternary` |
| Node.js | ≥ 22.13, in the 23 line ≥ 23.4 (`node:sqlite` without a flag) | `nexus-cli`, `mcp-gateway`, `baseline-runner` |
| Python | ≥ 3.10 | runner + harness |
| Python deps | `numpy`, `scipy`, `safetensors` | Track 2 weight compiler tests |

Bootstrap everything with one command:

```bash
bash scripts/setup-dev.sh
```

## 2. Quick validation (no binaries required)

```bash
python3 tests/e2e/run_e2e.py --validate-suite
# or
make validate
```

The Python command checks registration counts, per-feature coverage, AST
non-triviality, and mandatory `CLAUDE.md` headers. `make validate` also runs the
GGUF reader and weight-compiler CLI integration tests; the latter requires the
Track 2 dependencies installed by `scripts/setup-dev.sh`. These checks need no
Rust binaries and are safe to run before a build.

## 3. Running the suite

```bash
cargo build --release --workspace   # Rust binaries -> target/release/
npm ci && npm run build        # TypeScript dist/ entrypoints

python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4

# Everything, with a machine-readable report
python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json
```

Makefile shortcuts:

```bash
make validate
make e2e-tier1      # builds TS assets, then runs tier 1
make e2e            # all four tiers
make e2e-report     # all tiers + e2e-reports/all.json
```

## 4. Scratch directory

Every run creates `<scratch>/<run_id>/<test_id>/` containing the per-test SQLite
database, synthetic model fixtures, and process logs. The default scratch root
is `<repo>/scratch/e2e_runs/`; override it with:

```bash
export NEXUS_E2E_SCRATCH=/tmp/nexus-e2e
```

Directories are deleted on teardown unless `--keep-scratch` is passed.

## 5. Filtering and debugging

```bash
# Single feature across all tiers
python3 tests/e2e/run_e2e.py --feature F-05

# Keep artifacts for post-mortem inspection
python3 tests/e2e/run_e2e.py --tier 2 --keep-scratch
```

Every failure prints the test id, description, and exception. The JSON report
contains a full traceback per failing test.

## 6. Exit codes

| Code | Meaning |
|---|---|
| `0` | All selected tests / validation checks passed |
| `1` | One or more assertions or suite validation checks failed |

## 7. Layout

```text
tests/e2e/
├── __init__.py            # package metadata
├── harness.py             # decorator/registry, process manager, SQLite verifier,
│                          # synthetic GGUF/safetensors builders, mock MCP host
├── run_e2e.py             # validator + tier runner + JSON reporter
├── tier1_f01_f10.py       # Tier 1: happy paths, F-01..F-10
├── tier1_f11_f20.py       # Tier 1: happy paths, F-11..F-20
├── tier2_f01_f10.py       # Tier 2: boundaries/security, F-01..F-10
├── tier2_f11_f20.py       # Tier 2: boundaries/security, F-11..F-20
├── tier3_combinations.py  # Tier 3: cross-feature pipelines
└── tier4_scenarios.py     # Tier 4: real-world agent scenarios
```

## 8. Philosophy

All tests are opaque-box: they interact only through public binaries, HTTP/SSE
endpoints, the SQLite database file, and CLI entrypoints. No internal crate state
is mocked. The runner additionally rejects stubbed test bodies (`pass`,
`assert True`) at validation time.
