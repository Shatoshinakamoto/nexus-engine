# 2026-12-26_145558Z_runtime_d87a3c4 — Local request gate: engine, proxy, router, desktop, end-to-end and real-model tests

- **Date (UTC) / duration:** 2026-12-26T14:55:58Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** d87a3c4f8a92e861003a7b5aba402444a27cf04b / claude/local-request-gate-17982918919
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy, nexus-runtime and nexus-router9 got one layer in front of all routes that asks where a request comes from and, when NEXUS_MANAGEMENT_TOKEN is set, for that token. This run tests that every route of the three programs is covered (the tests read the routes from the source and call each one with a foreign Host, a foreign Origin and without the token), and that nothing else broke: programs of this computer, the desktop and the end-to-end flows go on as before.

## How it was run

Linux x86_64 container, 4 CPUs, Rust 1.100.1. Debug build for the engine tests (226 test programs, one after the other), the proxy tests (32 programs) and the desktop tests; clippy for the whole workspace with -D warnings; release build of nexus-runtime, nexus-proxy, nexus-ollama and nexus-ir; the four end-to-end tiers against the release programs; five tests with real models (Qwen2.5 0.5B and 1.5B GGUF, an NLI model) in release.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Engine 3,648 of 3,656 passed in the first run and the other 8 in repeats (121 ignored). Proxy 636 of 637 in the first run and the last one in a repeat (15 ignored). End-to-end tiers 100, 100, 22 and 12 checks, all passed. Real models 5 of 5. Beside the counted ones: 731 page tests, 51 packaging tests and the whole claude-rust workspace passed (log desktop-and-ui), clippy and rustfmt without findings, 341 Python tests with the two repeats named below.

passed 4527, failed 0, skipped 136.

## Failures and analysis

First run of the engine: five tests need real models and ran without them (repeated with models: passed); two assertions expected the old rule for reads and were changed to the new one; cap424 measures how fast a chat interrupts a background job and failed beside other work (passed alone). First run of the proxy: cap1352_1353 has a latency limit and failed beside other work (12.1 ms at the 99th percentile), passed alone. Python: test_deadline_stops_trickling_catalog depends on timing and passed when repeated (22 of 22); the roadmap inventory was stale and is regenerated. nexus-ternary-kernels has no program to build; the end-to-end tests do not need it.

## Verdict: pass

Every test passed at least on the final code; each earlier failure has a known cause that is not the change.

## How to reproduce

cargo test -p nexus-proxy --test request_gate; cargo test -p nexus-runtime --test request_gate; cargo test -p nexus-router9 -p nexus-p2p-profile; cargo build --release -p nexus-runtime -p nexus-proxy -p nexus-ollama -p nexus-ir; python3 tests/e2e/run_e2e.py --tier 1 (2, 3, 4)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy-tail.log`: log of the run
- `logs/desktop-and-ui.log`: log of the run
- `logs/engine-first-run-fourth_mode_cap_contracts-9092314a97b0fd65.log`: log of the run
- `logs/engine-first-run-fourth_mode_ix_x_real-aa3f19258700776b.log`: log of the run
- `logs/engine-first-run-nexus_runtime-8be25e98516ec45e.log`: log of the run
- `logs/engine-first-run-runtime_integration-398ca86dbab9885d.log`: log of the run
- `logs/engine-tests-summary.txt`: log of the run
- `logs/fourth_mode_mcp_nx_more_caps-5ac27203fa728192.log`: log of the run
- `logs/proxy-tests-summary.txt`: log of the run
- `logs/real-model-tests.log`: log of the run
- `logs/release-build-tail.log`: log of the run
- `logs/repeat-of-failed-tests.log`: log of the run
- `logs/repository-checks/bridge.log`: log of the run
- `logs/repository-checks/build.log`: log of the run
- `logs/repository-checks/coverage.log`: log of the run
- `logs/repository-checks/fmt.log`: log of the run
- `logs/repository-checks/fourth.log`: log of the run
- `logs/repository-checks/js-baseline-runner.log`: log of the run
- `logs/repository-checks/js-mcp-gateway.log`: log of the run
- `logs/repository-checks/js-nexus-cli.log`: log of the run
- `logs/repository-checks/js-nexus-desktop.log`: log of the run
- `logs/repository-checks/local-http.log`: log of the run
- `logs/repository-checks/markers.log`: log of the run
- `logs/repository-checks/py-unit.log`: log of the run
- `logs/repository-checks/tier1.log`: log of the run
- `logs/repository-checks/tier2.log`: log of the run
- `logs/repository-checks/validate.log`: log of the run
- `logs/request_gate-58c87f0b2bbe0448.log`: log of the run
- `logs/tier1.log`: log of the run
- `logs/tier2.log`: log of the run
- `logs/tier3.log`: log of the run
- `logs/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/tier1.json`: result file
- `results/results/tier2.json`: result file
- `results/results/tier3.json`: result file
- `results/results/tier4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 9 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_145558Z_runtime_d87a3c4`
