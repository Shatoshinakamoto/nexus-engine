# NEXUS Engine — Public Release Checklist (v0.1.0)

Goal: make the repository fully functional and ready for public consumption so that the only remaining work for the next agent is **running the E2E tests** and marking M5 complete.

## Pre-flight (already largely done)

- [x] Root README with clear Quick Start
- [x] End-user guides (`docs/user-guide/`)
- [x] `scripts/run-proxy.sh` + `Makefile`
- [x] `scripts/fix-e2e-paths.py` (makes harness portable)
- [x] `tests/e2e/README.md`
- [x] Basic GitHub Actions CI (build + `--validate-suite`)
- [x] HANDOFF.md current

## Required before tagging v0.1.0

### 1. Path fix + suite validation (first action)
```bash
python3 scripts/fix-e2e-paths.py
python3 tests/e2e/run_e2e.py --validate-suite
```

### 2. Full M5 execution
```bash
make release
pnpm install && pnpm run build

python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4
# or --all --json-report ./e2e-report.json
```

Fix any failures until 100% green.

### 3. Status updates
- [ ] Set M5 to **DONE** in `PROJECT.md`
- [ ] Update `TEST_READY.md` with actual pass counts / report
- [ ] Add final entry to `docs/CHANGELOG.md`
- [ ] Refresh `HANDOFF.md` (mark release-ready)

### 4. Optional polish (nice-to-have for public)
- [ ] `cargo audit` / `pnpm audit` results → `docs/SECURITY-LOG.md`
- [ ] Simple `Dockerfile` or `docker-compose.yml` for one-command demo
- [ ] GitHub release notes / tag `v0.1.0`
- [ ] Ensure license files (MIT / Apache-2.0) are present and correct

## Success criteria for “public release ready”

1. `make release` succeeds
2. `python3 tests/e2e/run_e2e.py --validate-suite` passes
3. All four E2E tiers pass (or documented known issues with owners)
4. A new user can follow the root README and get a working mock-proxy in < 10 minutes
5. CI is green on `main`

Once the above is true, tag and announce.
