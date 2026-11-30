# 2026-11-30_085940Z_aggregator_9277845 — NT-14a MLA names and per-target aggregation

- **Date (UTC) / duration:** 2026-11-30T08:59:40Z / 4.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9277845 / claude/project-thread-ys5ujq
- **Area / components under test:** aggregator (unit test)
- **Machine:** cloud container

## What was tested and why

aggregate unit tests (incl. expert slices from different peers combined per target, too-few targets skipped, reference without a target fails closed), nxu unit tests (MLA and expert names allowed, MLA norms, stacked GGUF experts and the MoE router refused), aggregate_cli, nxu_cli

## How it was run

cargo test -p nexus-runtime --lib aggregate; --lib nxu; --test aggregate_cli --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 4.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9277845` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_085940Z_aggregator_9277845`
