# 2026-12-07_215232Z_runtime-fetch-models_9242d55 — runtime-fetch-models

- **Date (UTC) / duration:** 2026-12-07T21:52:32Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9242d559e2aa208397c37da8ed061f55a58dcf7a / not recorded
- **Area / components under test:** runtime-fetch-models (unit test)
- **Machine:** cloud container

## What was tested and why

tests/real/runtime/test_fetch_models.py after fixing the 3 failures OGEC reported (run 2026-12-07_213727Z_runtime-ogec_dc818f6): DeepSeek / LFM2 licence notes, pickle and opt-in licence gates tested directly

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9242d559e2aa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_215232Z_runtime-fetch-models_9242d55`
