# 2026-12-07_080505Z_runtime-gemma4-batched_4a76a44 — Gemma 4 E2B batched prefill equals the token path (real GGUF)

- **Date (UTC) / duration:** 2026-12-07T08:05:05Z / 55.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a76a44702dd21517d7c5b9e633b4f0f75e18ce0 / not recorded
- **Area / components under test:** runtime-gemma4-batched (integration test)
- **Machine:** cloud container

## What was tested and why

gemma4_e2b_native: both tests (answers natively; new gemma4_e2b_batched_prefill_matches_token_path comparing every position's logits of forward_chain vs forward_token on 6- and 146-token prompts)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 55.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4a76a44702dd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080505Z_runtime-gemma4-batched_4a76a44`
