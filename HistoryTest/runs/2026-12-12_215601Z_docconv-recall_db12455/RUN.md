# 2026-12-12_215601Z_docconv-recall_db12455 — NTI-45 recall compare re-run after NTI-72 (PDF table shape)

- **Date (UTC) / duration:** 2026-12-12T21:56:01Z / 0.3 s
- **Requested by / task or thread:** NTI-72 thread
- **Commit / branch / PR:** db124555eeede13fc7a2b939bb75c10cdf308638 / not recorded
- **Area / components under test:** docconv-recall (eval test)
- **Machine:** cloud container

## What was tested and why

Re-run of the NTI-45 fixture recall comparison; the PDF table shape check failed before NTI-72

## How it was run

scripts/research/nti45_recall_compare.py with the docconv build at this commit, MarkItDown not installed (-)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `db124555eeed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215601Z_docconv-recall_db12455`
