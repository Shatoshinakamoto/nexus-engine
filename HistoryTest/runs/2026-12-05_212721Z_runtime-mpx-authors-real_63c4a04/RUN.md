# 2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04 — MPX-12 authors and a context feed on real Qwen 2.5 0.5B over HTTP

- **Date (UTC) / duration:** 2026-12-05T21:27:21Z / 8.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 63c4a04f / not recorded
- **Area / components under test:** runtime-mpx-authors-real (integration test)
- **Machine:** cloud container

## What was tested and why

Owner adds author Ana and feed notes to a live /api/chat stream; Ana queues a labelled follow-up question, the feed a labelled context chunk; both accepted with labels, follow-up attached and answered

## How it was run

NEXUS_REAL_AUTHORS_MODEL exported (Qwen 2.5 0.5B Instruct Q4_K_M GGUF, hard-linked into a scratch models folder, direct load); release build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `63c4a04f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04`
