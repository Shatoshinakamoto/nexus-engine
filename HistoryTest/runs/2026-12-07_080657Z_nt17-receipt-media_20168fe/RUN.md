# 2026-12-07_080657Z_nt17-receipt-media_20168fe — NT-17 b/c/d: replay receipts, DP replay refusal, media training rows

- **Date (UTC) / duration:** 2026-12-07T08:06:57Z / 235.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 20168fece335e75ef419e5508f6e0e0653e33417 (plus uncommitted changes) / not recorded
- **Area / components under test:** nt17-receipt-media (unit test)
- **Machine:** cloud container

## What was tested and why

replay_receipt unit tests; lora_train media_tests (path checks, media digest, span checks); lora_native suite incl. update_replay (receipt replay with only data, wrong data / other update / tamper refused, DP update refused, DP+receipt refused)

## How it was run

cargo test --release -p nexus-runtime --lib replay_receipt; --lib media_tests; --test lora_native

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 235.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `20168fece335` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_080657Z_nt17-receipt-media_20168fe`
