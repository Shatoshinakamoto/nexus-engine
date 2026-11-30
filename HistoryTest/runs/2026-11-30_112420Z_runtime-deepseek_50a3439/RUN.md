# 2026-11-30_112420Z_runtime-deepseek_50a3439 — NRT-3 full suite (rerun after freeing disk): nexus-runtime and nexus-ollama

- **Date (UTC) / duration:** 2026-11-30T11:24:20Z / 646.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 50a34390e2af4a2a91e9191008621d67419c46c5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-deepseek (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of both crates after the MLA engine path, DeepSeek routing, the deepseek-llm pre-tokenizer and the converter mapping, real gated tests included; rerun of the previous suite run whose training-job tests were refused by the free-disk guard

## How it was run

cargo test --release --no-fail-fast -p nexus-runtime -p nexus-ollama with real-model env vars

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 969, failed 0, skipped 6 (tests); exit code 0; duration 646.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `50a34390e2af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_112420Z_runtime-deepseek_50a3439`
