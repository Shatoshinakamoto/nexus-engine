# 2026-12-05_201752Z_runtime_8576f21 — Regression: nexus-runtime + nexus-ollama test suites after NRT-2b

- **Date (UTC) / duration:** 2026-12-05T20:17:52Z / 251.4 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8576f2171a217f4305f00e0516e89480071d8bce (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full test suites of the two crates NRT-2b changed (converter classify/emit path, tokenizer, engine embed path, embedding prompts), to show nothing else moved.

## How it was run

cargo test --release -p nexus-runtime -p nexus-ollama with NEXUS_GROWTH_MIN_FREE_GIB=1 (the cloud box has ~5 GB free; growth tests otherwise refuse on the free-space floor).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1047, failed 1, skipped 4 (tests); exit code 101; duration 251.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `8576f2171a21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201752Z_runtime_8576f21`
