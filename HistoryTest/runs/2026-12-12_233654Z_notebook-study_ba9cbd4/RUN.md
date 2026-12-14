# 2026-12-12_233654Z_notebook-study_ba9cbd4 — NTI-65 notebook: cited answers from picked sources on a local model (cite vs verified)

- **Date (UTC) / duration:** 2026-12-12T23:36:54Z / 813.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ba9cbd42a429b6331945640abe0272bd2a1263e4 / not recorded
- **Area / components under test:** notebook-study (eval test)
- **Machine:** cloud container

## What was tested and why

24 questions (20 in scope, 4 out of scope) over 4 picked feature pages; BM25 over the picked sources only; Qwen2.5-1.5B on the native runtime answers with [S#] citations; verified mode keeps only sentences whose citations resolve and are supported

## How it was run

nexus-runtime release serve on loopback 11560, temperature 0; CPU shared with the NTI-53 mutation run (timings inflated)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 813.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ba9cbd42a429` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nti65.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_233654Z_notebook-study_ba9cbd4`
