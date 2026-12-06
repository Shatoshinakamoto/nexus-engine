# 2026-12-06_080955Z_router9_b170001 — nexus-router9 unit+clippy, nexus-proxy, bridge core, claude-ui tsc+tests

- **Date (UTC) / duration:** 2026-12-06T08:09:55Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** b170001f901724216928ba900a9269d18e48cc72 / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the warm pool planner, keeper, swarm, benchmark verifiers and keep_alive encoding; proxy nest; bridge parity of the 9 new r9* actions; UI types and tests.

## How it was run

cargo test -p nexus-router9; cargo clippy -p nexus-router9 --all-targets -D warnings; cargo test -p nexus-proxy; cargo test in claude-rust/core; npx tsc --noEmit and npm test in claude-ui.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

router9 29/29, clippy clean, proxy 79/79, core 207+13, UI 292 pass 1 skipped (pre-existing skip).

passed 620, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

All suites pass on the committed tree.

## How to reproduce

Run the commands under How at commit b170001f901724216928ba900a9269d18e48cc72.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core.log`: log of the run
- `logs/proxy.log`: log of the run
- `logs/router9-clippy.log`: log of the run
- `logs/router9-unit.log`: log of the run
- `logs/ui-test.log`: log of the run
- `logs/ui-tsc.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_080955Z_router9_b170001`
