# 2026-12-26_195743Z_ci-replay_8a61408 — Checks after merging main with #592

- **Date (UTC) / duration:** 2026-12-26T19:57:43Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** 8a61408b1de8b6493793af0941f03efe88ffacf2 / not recorded
- **Area / components under test:** ci-replay (other test)
- **Machine:** cloud container

## What was tested and why

What the merge of #592 changed: page layout, scripts, workflows and one federation test. No shipped Rust code changed.

## How it was run

cargo fmt, claude-ui typecheck and tests, Python tests, E2E tiers 1 to 4 with the release programs built at 7e836bf6 (same shipped Rust code), nexus-federation fourth_mode_federation.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 819, Python 346 (4 skipped), end-to-end 234 of 234, federation 8 of 8.

passed 1407, failed 0, skipped 4.

## Failures and analysis

None.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `8a61408b1de8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec8/federation.log`: log of the run
- `logs/rec8/python-tests.txt`: log of the run
- `logs/rec8/tier1.log`: log of the run
- `logs/rec8/tier2.log`: log of the run
- `logs/rec8/tier3.log`: log of the run
- `logs/rec8/tier4.log`: log of the run
- `logs/rec8/ui-tests.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195743Z_ci-replay_8a61408`
