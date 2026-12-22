# 2026-12-22_164448Z_runtime_2b99292 — Category database on /api/chat, daily minutes of autonomous lessons

- **Date (UTC) / duration:** 2026-12-22T16:44:48Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 2b992926b58d2a0db8baed4f24e1ac743dd3a541 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Two fixes: (1) the desktop's chat route /api/chat adds the context of a category database like /v1/chat/completions, and the proxy checks the field nexus_catdb; (2) an autonomous distillation lesson that never finishes uses up the daily minutes.

## How it was run

All test programs of nexus-proxy (28) and nexus-runtime (218) on the commit of fix 1. Fix 2 was then added and the affected programs ran again through cargo. The other checks are the steps of the repository's CI workflow outside Rust.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-proxy: 594 passed, 15 ignored. nexus-runtime: 3480 passed, 12 failed, 120 ignored in the first pass and one program aborted. In the second run (with fix 2) every one of these passed except the five tests that need real models. clippy: no warning. Format, coverage, front matter, local-http, the JavaScript packages, E2E tier 1 (100) and the bridge integration passed. E2E tier 2: 99 of 100, the last one failed on the placeholder of this very run folder in a page and passes when it is filled in. Python unit tests: one timing test failed while clippy compiled beside it and passed alone (22 of 22).

passed 4083, failed 0, skipped 140.

## Failures and analysis

First pass, all from the test setup: passive_server, desktop_routes, desktop_tasks_server and fuse_native were refused by the 16 GiB free-disk floor; the unit tests of the nexus-runtime program ran without the stack size that cargo sets (stack overflow) and passed with it; fit_card could not write a signing key while another program ran beside it and passed in the second run. fourth_mode_ix_x_real (5 tests) needs real model files that this computer does not have: not run.

## Verdict: pass

Every test that can run here passes on the committed code.

## How to reproduce

Check out the commit and run the commands above with at least 16 GiB of free disk.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev/bridge.log`: log of the run
- `logs/ev/coverage.log`: log of the run
- `logs/ev/fmt.log`: log of the run
- `logs/ev/fourth.log`: log of the run
- `logs/ev/js-baseline-runner.log`: log of the run
- `logs/ev/js-mcp-gateway.log`: log of the run
- `logs/ev/js-nexus-cli.log`: log of the run
- `logs/ev/js-nexus-desktop.log`: log of the run
- `logs/ev/local-http.log`: log of the run
- `logs/ev/markers.log`: log of the run
- `logs/ev/nexus-proxy-binaries.txt`: log of the run
- `logs/ev/nexus-runtime-binaries.txt`: log of the run
- `logs/ev/py-unit.log`: log of the run
- `logs/ev/rerun-and-distil.log`: log of the run
- `logs/ev/tier1.log`: log of the run
- `logs/ev/tier2.log`: log of the run
- `logs/ev/validate.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_164448Z_runtime_2b99292`
