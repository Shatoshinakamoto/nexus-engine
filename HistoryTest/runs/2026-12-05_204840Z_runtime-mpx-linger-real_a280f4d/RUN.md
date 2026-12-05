# 2026-12-05_204840Z_runtime-mpx-linger-real_a280f4d — MPX-10 hot session on Qwen 2.5 0.5B Instruct Q4_K_M

- **Date (UTC) / duration:** 2026-12-05T20:48:40Z / 37.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a280f4d92d877d20d236e009ea5196ab3c78ac88 / not recorded
- **Area / components under test:** runtime-mpx-linger-real (eval test)
- **Machine:** cloud container

## What was tested and why

Second chat turn resumes the lingering first turn: reused tokens, time to first token, exact equality with a fresh request

## How it was run

NEXUS_REAL_LINGER_MODEL exported to the cloud copy of qwen2.5-0.5b-instruct-q4_k_m.gguf

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 37.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a280f4d92d87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_204840Z_runtime-mpx-linger-real_a280f4d`
