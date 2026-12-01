# 2026-12-01_015131Z_runtime_70135ed — NNS-4 unit and synthetic tests

- **Date (UTC) / duration:** 2026-12-01T01:51:31Z / 2.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 70135ed7c1925390a83e936526359afcfd6b87d4 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

reuse_cache, speech_asr_candle and neuro_gate unit tests; nns_gate, embeddings_native, vision_native synthetic tests (real-model tests skip without their variables)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (tests); exit code 0; duration 2.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `70135ed7c192` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_015131Z_runtime_70135ed`
