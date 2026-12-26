# 2026-12-26_203320Z_engine_6808b3c — Engine, proxy and repository checks of the second safety-claims branch

- **Date (UTC) / duration:** 2026-12-26T20:33:20Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 6808b3c1b / claude/safety-claims-4-1798304686557
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The changes of the second batch: content check of every text route, keys and signatures, sealed rules of the key safe, free-space floor, network training, and every other test of the engine.

## How it was run

Debug tests of the libraries, the proxy and the runtime, clippy, a compile check for Windows, release programs with the four end-to-end tiers, three real models on the processor. Parts ran on commits of the same branch shortly before; the code between them differs only in tests, texts and the public site.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime 3,741 tests, proxy 646, libraries 742, end-to-end tiers 100, 100, 22 and 12, all passed at the end; 5 of these are real-model tests in the release build. Clippy and the Windows compile check have no finding.

passed 5363, failed 0, skipped 0.

## Failures and analysis

First runtime run: 28 tests failed, because the test machine had less free space than the free-space floor asks for (27) and because one time limit of 2 ms was missed under load (cap424). After space was freed all of them passed; cap424 failed once more under load and passed four times after that. Tier 2: one missing security comment in a test (added) and the links to this folder, which did not exist yet.

## Verdict: pass

Everything passed at the end; the failures of the first run are explained.

## How to reproduce

Run the commands on the commit; the runtime tests need more than 16 GiB of free space.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bridge.log`: log of the run
- `logs/build.log`: log of the run
- `logs/clippy-tail.log`: log of the run
- `logs/coverage.log`: log of the run
- `logs/fmt.log`: log of the run
- `logs/fourth.log`: log of the run
- `logs/js-baseline-runner.log`: log of the run
- `logs/js-mcp-gateway.log`: log of the run
- `logs/js-nexus-cli.log`: log of the run
- `logs/js-nexus-desktop.log`: log of the run
- `logs/library-tests-summary.txt`: log of the run
- `logs/local-http.log`: log of the run
- `logs/markers.log`: log of the run
- `logs/proxy-tests-summary.txt`: log of the run
- `logs/py-unit.log`: log of the run
- `logs/real-model-tests.log`: log of the run
- `logs/release-build-tail.log`: log of the run
- `logs/runtime-first-run-desktop_routes.log`: log of the run
- `logs/runtime-first-run-desktop_tasks_server.log`: log of the run
- `logs/runtime-first-run-fuse_native.log`: log of the run
- `logs/runtime-first-run-native_backends.log`: log of the run
- `logs/runtime-tests-first-run-summary.txt`: log of the run
- `logs/runtime-tests-repeat-summary.txt`: log of the run
- `logs/tier1.log`: log of the run
- `logs/tier2-repeat.log`: log of the run
- `logs/tier2.log`: log of the run
- `logs/tier3.log`: log of the run
- `logs/tier4.log`: log of the run
- `logs/validate.log`: log of the run
- `logs/windows-compile-check-tail.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tier1.json`: result file
- `results/tier2.json`: result file
- `results/tier3.json`: result file
- `results/tier4.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203320Z_engine_6808b3c`
