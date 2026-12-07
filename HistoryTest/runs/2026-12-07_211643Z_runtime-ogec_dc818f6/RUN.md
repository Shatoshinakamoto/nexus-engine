# 2026-12-07_211643Z_runtime-ogec_dc818f6 — OGEC-14 quick-preview image decode: HTTP field + Studio task route

- **Date (UTC) / duration:** 2026-12-07T21:16:43Z / 225.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc818f6dcbe9ec394da8eae9d7004c24a439ce0e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (e2e test)
- **Machine:** cloud container

## What was tested and why

decode: preview|full on /v1/nexus/image/generate and the new POST /v1/nexus/tasks/image desktop task (Studio Image card)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped not counted; exit code 0; duration 225.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dc818f6dcbe9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211643Z_runtime-ogec_dc818f6`
