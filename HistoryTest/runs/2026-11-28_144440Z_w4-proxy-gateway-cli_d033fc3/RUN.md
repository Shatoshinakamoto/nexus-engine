# 2026-11-28_144440Z_w4-proxy-gateway-cli_d033fc3 — W4 suite re-run on main with W1 runtime routes (54 of 54)

- **Date (UTC) / duration:** 2026-11-28T14:44:40Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** d033fc307c2e4683976f329c65d7c836edbbb7ae / claude/w4-followup
- **Area / components under test:** w4-proxy-gateway-cli (integration test)
- **Machine:** cloud container

## What was tested and why

Same 54-test suite as the first W4 run, now against the runtime with /api/embed and /api/ps (#249).

## How it was run

NEXUS_REF_MCP=<dir> python3 -m unittest discover (PYTHONPATH=. in tests/e2e/real_w4); SmolLM2 q8_0; reference MCP servers 1.0.0

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

54 run, 0 failed, 0 expected failures. Packed tokens for a 2-token message: 586 (was 562).

passed 54, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

all pass

## How to reproduce

see docs/qa/real-run/w4-middleware.md section 6

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-w4-rerun.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_144440Z_w4-proxy-gateway-cli_d033fc3`
