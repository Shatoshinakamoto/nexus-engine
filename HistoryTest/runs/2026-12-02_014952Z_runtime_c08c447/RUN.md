# 2026-12-02_014952Z_runtime_c08c447 — nexus-runtime lib and bin tests after LoRA DP

- **Date (UTC) / duration:** 2026-12-02T01:49:52Z / 21.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c08c447 / claude/project-thread-ys5ujq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

all nexus-runtime lib and bin unit tests

## How it was run

cargo test --release -p nexus-runtime --lib --bins

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 867, failed 0, skipped 3 (tests); exit code 0; duration 21.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c08c447` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_014952Z_runtime_c08c447`
