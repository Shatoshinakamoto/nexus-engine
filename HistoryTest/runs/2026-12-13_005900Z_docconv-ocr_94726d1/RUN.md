# 2026-12-13_005900Z_docconv-ocr_94726d1 — NTI-104 gate (re-run with corrected check c)

- **Date (UTC) / duration:** 2026-12-13T00:59:00Z / 403.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 94726d19082e4d506613ff87a671e92b4e986c94 / not recorded
- **Area / components under test:** docconv-ocr (eval test)
- **Machine:** cloud container

## What was tested and why

Same as run 004613Z; check (c) now compares only PDFs that converted with OCR off, and requires all to convert with OCR on

## How it was run

scripts/research/nti104_ocr_gate.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 403.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `94726d19082e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_005900Z_docconv-ocr_94726d1`
