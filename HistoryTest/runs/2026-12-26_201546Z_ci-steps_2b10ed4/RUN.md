# 2026-12-26_201546Z_ci-steps_2b10ed4 — Web packages, Python suite, gateway integration, workflow schema, old desktop crates

- **Date (UTC) / duration:** 2026-12-26T20:15:46Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2b10ed4d0030b0796bb2a355c2f74e2c89fbc74f / claude/project-thread-1v2ag8
- **Area / components under test:** ci-steps (unit test)
- **Machine:** cloud container

## What was tested and why

The commands of the ci.yml jobs js, e2e-validate, bridge-integration and workflow-contract-schema, and the step for the deprecated desktop crates.

## How it was run

Commands as in ci.yml; the gateway integration used a debug build of nexus-proxy.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

the commands of these jobs in .github/workflows/ci.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci-bridge.log`: log of the run
- `logs/ci-dep1.log`: log of the run
- `logs/ci-dep2.log`: log of the run
- `logs/ci-js.log`: log of the run
- `logs/ci-py.log`: log of the run
- `logs/ci-schema.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201546Z_ci-steps_2b10ed4`
