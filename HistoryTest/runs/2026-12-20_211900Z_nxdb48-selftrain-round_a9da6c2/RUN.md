# 2026-12-20_211900Z_nxdb48-selftrain-round_a9da6c2 — NXDB-48: one real self-train round (Qwen2.5 0.5B, Qwen3Guard 0.6B guards)

- **Date (UTC) / duration:** 2026-12-20T21:19:00Z / 545.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9da6c272594b6648025a0ae73c8baf72363377a / not recorded
- **Area / components under test:** nxdb48-selftrain-round (eval test)
- **Machine:** cloud container

## What was tested and why

8 invented facts taught to an NXDB store, guards + provenance prepare the data, one LoRA round (60 steps x 4 rows with 8 replay rows), fact score before/after, parameter and storage caps refuse, rollback restores the score, stored signed adapter gives the trained score

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 545.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `a9da6c272594` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_211900Z_nxdb48-selftrain-round_a9da6c2`
