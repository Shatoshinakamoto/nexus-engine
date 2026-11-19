# NEXUS Engine E2E Test Suite

Opaque-box, requirement-driven test suite covering Features F-01 through F-20 across 4 tiers (234 tests total).

## Quick Validation

```bash
# From repo root
python3 tests/e2e/run_e2e.py --validate-suite
```

This checks registration counts, feature coverage, AST non-triviality, and CLAUDE.md headers. It does **not** require compiled binaries.

## Running Tests

```bash
# Build first
cargo build --release
pnpm install && pnpm run build   # if TypeScript packages are needed

# Run by tier
python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4

# Everything + JSON report
python3 tests/e2e/run_e2e.py --all --json-report ./e2e-report.json
```

Or via Makefile:

```bash
make test-e2e-validate
make test-e2e-tier1
```

## Known Issue – Hard-coded Paths (Must Fix First)

`tests/e2e/harness.py` currently contains environment-specific absolute paths left by the original authoring environment:

```python
REPO_ROOT = Path("/home/antigravity/Shatoshinakamoto/nexus-engine")
SCRATCH_BASE = Path("/home/antigravity/.gemini/jetski/scratch/e2e_runs")
```

**Required fix before reliable runs on other machines / CI:**

Replace the two lines with dynamic detection:

```python
REPO_ROOT = Path(__file__).resolve().parents[2]
SCRATCH_BASE = Path(os.environ.get("NEXUS_E2E_SCRATCH", str(REPO_ROOT / "scratch" / "e2e_runs")))
```

Also update the module docstring that mentions the old absolute path, and the corresponding references in `TEST_INFRA.md`.

After the fix, the suite will create scratch data under `./scratch/e2e_runs/<run_id>/` (or the directory given by `NEXUS_E2E_SCRATCH`).

## Exit Codes

- `0` – all selected tests / validation checks passed
- `1` – one or more failures

## Philosophy

All tests are opaque-box: they interact only through public binaries, HTTP endpoints, the SQLite database file, and CLI entrypoints. No internal crate state is mocked.
