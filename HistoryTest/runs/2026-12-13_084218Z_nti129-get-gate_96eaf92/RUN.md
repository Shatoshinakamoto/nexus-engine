# 2026-12-13_084218Z_nti129-get-gate_96eaf92 — nexus get: real HF + Ollama downloads with digest checks, refusals

- **Date (UTC) / duration:** 2026-12-13T08:42:18Z / 7.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 96eaf92eba735cdca65e37fcb8d56fbf09224592 / not recorded
- **Area / components under test:** nti129-get-gate (e2e test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `96eaf92eba73` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/get-out/1-hf.log`: result file
- `results/get-out/2-ollama.log`: result file
- `results/get-out/3-no-yes.log`: result file
- `results/get-out/4-search.log`: result file
- `results/get-out/5-bad-0.log`: result file
- `results/get-out/5-bad-1.log`: result file
- `results/get-out/5-bad-2.log`: result file
- `results/get-out/5-bad-3.log`: result file
- `results/get-out/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_084218Z_nti129-get-gate_96eaf92`
