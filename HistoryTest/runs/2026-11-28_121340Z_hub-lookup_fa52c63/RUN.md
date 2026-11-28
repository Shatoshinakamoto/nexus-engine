# 2026-11-28_121340Z_hub-lookup_fa52c63 — UNX-DET-10 live Hub lookup over the new HTTPS transport

- **Date (UTC) / duration:** 2026-11-28T12:13:40Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa52c6384e6c366c23f0cf599e9ae6f3655f9982 (plus uncommitted changes) / not recorded
- **Area / components under test:** hub-lookup (integration test)
- **Machine:** cloud container

## What was tested and why

run_lookup with consent, allow-list (openai-community) and the new HttpsTransport against huggingface.co for the public repo openai-community/gpt2

## How it was run

cargo test -p nexus-runtime --lib live_hub -- --ignored, from the cloud container through its egress proxy

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fa52c6384e6c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_121340Z_hub-lookup_fa52c63`
