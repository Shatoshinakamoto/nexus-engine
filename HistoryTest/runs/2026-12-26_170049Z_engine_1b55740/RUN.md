# 2026-12-26_170049Z_engine_1b55740 — Engine, proxy and repository checks of the large safety-claims branch

- **Date (UTC) / duration:** 2026-12-26T17:00:49Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 1b55740f772af716b67136613d8125a07d9fcc9c / claude/safety-claims-2-179828845032059
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

Everything CI runs outside the desktop job, before the pull request: the tests of nexus-runtime, nexus-proxy and the library crates, clippy, the release programs with the four end-to-end tiers, the tests on real models, and the repository checks.

## How it was run

On Linux in a cloud container with 4 CPUs. The whole nexus-runtime package ran in groups on commit ab44fa0bf (runtime-tests-summary.txt). What changed after that ran again on 180c0d06f (runtime-tests-final-code-summary.txt). The library crates ran on ab44fa0bf and, where changed, on 16f32c11a and 1b55740f7. The proxy ran on 16f32c11a and 1b55740f7. clippy, the release programs, the tiers, the real-model tests and the repository checks ran on 1b55740f7. The federation tests used MariaDB 11.4.14, the browser tests Chromium. nexus-runtime, nexus-proxy and five library crates were also compiled for Windows (x86_64-pc-windows-gnu, cargo check with all test targets, exit 0); nothing ran on Windows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Different checks that passed: nexus-runtime 3,710, library crates 1,790, nexus-proxy 645, end-to-end tiers 234 of 234, Python 336, Node 164. Together 6,879; repeats are not counted. nexus-runtime passed 1,831 checks again on the later code. clippy gave no warning, and all repository checks passed.

passed 6879, failed 0, skipped not counted.

## Failures and analysis

First run of nexus-runtime: 6 failed. Five tests of fourth_mode_ix_x_real had no path to the models and pass with it (real-model-tests.log). One unit test expected a sentence that this branch had corrected; the expectation was corrected and it passes in the repeat. One group of 10 programs did not build because sources changed during the build; it passed when repeated and its lines are at the end of runtime-tests-summary.txt. Library crates: 2 federation tests failed without a database and pass with MariaDB. nexus-proxy on 1b55740f7: 643 passed and 2 failed while other builds used the CPU. One measures a time limit of 2 ms, one depends on which of two messages of the browser arrives first. Both had passed on 16f32c11a (645 of 645, proxy-tests-run-before.log). Repeated alone three times, the first passed twice while a release build ran, the second three times (repeat-of-failed-tests.log).

## Verdict: pass

Every test passed on the code it covers; each failure has a known cause outside the change or was corrected.

## How to reproduce

Run the steps of .github/workflows/ci.yml on the commit; NEXUS_REAL_MODELS and NEXUS_FED_MARIADB_DIR must name the models and the unpacked MariaDB.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/clippy-tail.log`: log of the run
- `logs/logs/library-tests-final-code-summary.txt`: log of the run
- `logs/logs/library-tests-summary.txt`: log of the run
- `logs/logs/proxy-tests-run-before.log`: log of the run
- `logs/logs/proxy-tests-summary.txt`: log of the run
- `logs/logs/real-model-tests.log`: log of the run
- `logs/logs/release-build-tail.log`: log of the run
- `logs/logs/repeat-of-failed-tests.log`: log of the run
- `logs/logs/repository-checks/bridge.log`: log of the run
- `logs/logs/repository-checks/build.log`: log of the run
- `logs/logs/repository-checks/coverage.log`: log of the run
- `logs/logs/repository-checks/fmt.log`: log of the run
- `logs/logs/repository-checks/fourth.log`: log of the run
- `logs/logs/repository-checks/js-baseline-runner.log`: log of the run
- `logs/logs/repository-checks/js-mcp-gateway.log`: log of the run
- `logs/logs/repository-checks/js-nexus-cli.log`: log of the run
- `logs/logs/repository-checks/js-nexus-desktop.log`: log of the run
- `logs/logs/repository-checks/local-http.log`: log of the run
- `logs/logs/repository-checks/markers.log`: log of the run
- `logs/logs/repository-checks/py-unit.log`: log of the run
- `logs/logs/repository-checks/tier1.log`: log of the run
- `logs/logs/repository-checks/tier2.log`: log of the run
- `logs/logs/repository-checks/validate.log`: log of the run
- `logs/logs/runtime-first-run-fourth_mode_ix_x_real-cc24a83b69579721.log`: log of the run
- `logs/logs/runtime-first-run-nexus_runtime-3e3d7e9652e8dd0b.log`: log of the run
- `logs/logs/runtime-tests-final-code-summary.txt`: log of the run
- `logs/logs/runtime-tests-summary.txt`: log of the run
- `logs/logs/tier1.log`: log of the run
- `logs/logs/tier2.log`: log of the run
- `logs/logs/tier3.log`: log of the run
- `logs/logs/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/tier1.json`: result file
- `results/results/tier2.json`: result file
- `results/results/tier3.json`: result file
- `results/results/tier4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170049Z_engine_1b55740`
