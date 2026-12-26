# 2026-12-26_141326Z_e2e-tiers_e41fda3 — E2E tiers 1-4 and gateway integration

- **Date (UTC) / duration:** 2026-12-26T14:13:26Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** e41fda3cc91946b64c2482c3564e01783ec48663 / claude/project-thread-b7mhkm
- **Area / components under test:** e2e-tiers (e2e test)
- **Machine:** cloud container

## What was tested and why

All four E2E tiers and the signed gateway to proxy integration, on the release build of this branch.

## How it was run

tests/e2e/run_e2e.py --tier 1..4 and tests/security/run_gateway_proxy_integration.mjs

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

100, 100, 22 and 12 checks passed; the gateway integration ended with exit code 0.

passed 234, failed 0, skipped not counted.

## Failures and analysis

An earlier run failed 13 checks: 12 had no SciPy in the Python used, 1 was two file headers that named their control too late; the headers were fixed.

## Verdict: pass

All checks pass.

## How to reproduce

ci.yml, e2e jobs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gw.log`: log of the run
- `logs/tier1.log`: log of the run
- `logs/tier2.log`: log of the run
- `logs/tier3.log`: log of the run
- `logs/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tier1.json`: result file
- `results/tier2.json`: result file
- `results/tier3.json`: result file
- `results/tier4.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141326Z_e2e-tiers_e41fda3`
