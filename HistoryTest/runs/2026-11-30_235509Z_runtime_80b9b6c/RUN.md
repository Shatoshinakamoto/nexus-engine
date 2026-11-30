# 2026-11-30_235509Z_runtime_80b9b6c — Split GGUF sets in the direct loader and converter

- **Date (UTC) / duration:** 2026-11-30T23:55:09Z / 131.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 80b9b6cef62ca1ab1b04023ac49dc8e5ca9bfa14 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

GgufFile::open_split (complete, ordered, no duplicate tensors, split.tensors.count), direct loader mapping each shard in place, converter accepting a set, listing a set once and hiding it when a shard is linked from outside. Plus nexus-ollama and nexus-runtime lib suites for regressions (big_model ShardSet, compiler).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 876, failed 0, skipped 3 (tests); exit code 0; duration 131.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80b9b6cef62c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_235509Z_runtime_80b9b6c`
