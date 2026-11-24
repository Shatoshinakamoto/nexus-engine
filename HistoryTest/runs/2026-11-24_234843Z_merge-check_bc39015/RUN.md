# 2026-11-24_234843Z_merge-check_bc39015 — main after merging PRs #25-#27: full check set

- **Date (UTC) / duration:** 2026-11-24T23:48:43Z / 49.0 s
- **Requested by / task or thread:** merge open PRs thread
- **Commit / branch / PR:** bc39015b9f9cc5393c7f2058b380abb125a5a09f / main
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Confirms main is green after PRs #25, #26 (squash) and #27 were merged with their conflict resolutions.

## How it was run

Script runs cargo test --workspace, npm build+test, desktop tests, Python unittest discovery, docs-tests, unx-plan-check, coverage-audit --check and git diff --check.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 118, failed 0, skipped 5 (tests); exit code 0; duration 49.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bc39015b9f9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_234843Z_merge-check_bc39015`
