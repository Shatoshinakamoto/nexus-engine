# 2026-12-01_155941Z_site_0abba69 — Example apps and live panel against a real runtime, after merging main

- **Date (UTC) / duration:** 2026-12-01T15:59:41Z / 35.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0abba695740f5907955c4436afd0b0ae88fdbd82 (plus uncommitted changes) / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

Five example web apps plus the first-chat live panel, driven in Chromium against nexus-runtime with Qwen2.5 0.5B

## How it was run

test-examples.cjs serves site/ on loopback and checks each app's real response

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 35.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

start nexus-runtime serve on :11436, then node site/tools/test-examples.cjs <outdir> --model qwen2.5-0.5b-instruct-q4_k_m

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_155941Z_site_0abba69`
