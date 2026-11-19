# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-19  
**Previous work**: antigravity completed M1–M4 + full E2E suite authorship. Subsequent sessions added public docs, user guides, Makefile, run-proxy helper, and a path-fix script.

---

## Current Status

| Milestone | Status |
|-----------|--------|
| M1 – Monorepo + Store + Airlock + Packer | ✅ DONE |
| M2 – Proxy + Cache + Verifier + Workflows | ✅ DONE |
| M3 – IR + Ternary Kernels + Weight Compiler | ✅ DONE |
| M4 – MCP Gateway + CLI + Benchmarks + Docs | ✅ DONE |
| M5 – E2E Test Suite (234 tests) + hardening | 🔄 IN PROGRESS |

---

## Immediate First Action for Next Agent

**Make the E2E harness portable** (required before any real test run):

```bash
# From repository root
python3 scripts/fix-e2e-paths.py
```

This replaces the hard-coded antigravity absolute paths in `tests/e2e/harness.py` with dynamic `Path(__file__)` detection and a local `./scratch/e2e_runs` (or `$NEXUS_E2E_SCRATCH`).

Then verify:

```bash
python3 tests/e2e/run_e2e.py --validate-suite
```

See also `tests/e2e/README.md`.

---

## After the Path Fix – M5 Execution Plan

```bash
make release
pnpm install && pnpm run build

python3 tests/e2e/run_e2e.py --validate-suite
python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4

# or
python3 tests/e2e/run_e2e.py --all --json-report ./e2e-report.json
```

Fix any failures until 100% green. Then:

- Update `PROJECT.md` milestone table (M5 → DONE)
- Update `TEST_READY.md` with actual pass results
- Add a CHANGELOG entry
- Update this HANDOFF.md

---

## Already Completed (do not redo)

- Root `README.md` + Quick Start
- `docs/user-guide/getting-started.md`
- `docs/user-guide/using-with-clients.md`
- `scripts/run-proxy.sh`
- `Makefile`
- `scripts/fix-e2e-paths.py`
- `tests/e2e/README.md`
- Public docs index and CHANGELOG updates

---

## Useful Commands

```bash
make help
make release
make mock-proxy
make test-e2e-validate
```

---

## Key Files

- `PROJECT.md` — feature inventory & contracts
- `HANDOFF.md` — this file (keep it current)
- `TEST_READY.md` / `TEST_INFRA.md` / `tests/e2e/README.md`
- `CLAUDE.md` — mandatory standards
- `docs/CHANGELOG.md`

When you finish a meaningful chunk, update this HANDOFF.md so the next session can continue without rediscovery.
