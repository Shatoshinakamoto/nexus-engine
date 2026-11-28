# 2026-11-28_170253Z_runtime-prefix-sharing-real_f411114 — Real model: prefix sharing equal replies and faster warm requests, plus serving suites

- **Date (UTC) / duration:** 2026-11-28T17:02:53Z / 341.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f41111432156dccf9bb488508bbd1aef42125459 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-prefix-sharing-real (e2e test)
- **Machine:** cloud container

## What was tested and why

SmolLM2-135M chats with a shared system prompt against a plain server and a prefix-cache server (serial and batching); plus the existing real serving, batching and supervisor suites

## How it was run

test_prefix_sharing_real.py then serving, batching, supervisor, batched-forward real tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 341.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_prefix_sharing_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_170253Z_runtime-prefix-sharing-real_f411114`
