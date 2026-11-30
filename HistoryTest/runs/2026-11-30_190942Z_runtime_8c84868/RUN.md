# 2026-11-30_190942Z_runtime_8c84868 — Runtime grow job, grow scan and LoRA routes over HTTP

- **Date (UTC) / duration:** 2026-11-30T19:09:42Z / 65.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c84868564cc80b6af4cfe90d52d973bfab11a82 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime desktop_routes end-to-end tests (lora job, adapters; grow scan and depth grow job published to the models folder; token, '..' and unconfirmed refusals) plus the native_work and desktop_routes unit tests.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (tests); exit code 0; duration 65.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c84868564cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_190942Z_runtime_8c84868`
