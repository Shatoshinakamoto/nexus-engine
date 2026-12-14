# 2026-12-13_004613Z_docconv-ocr_0e52b07 — NTI-104 gate: scanned-PDF OCR fallback (CER, mixed doc, text PDFs unchanged)

- **Date (UTC) / duration:** 2026-12-13T00:46:13Z / 405.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0e52b071c6682366baae3a8646db63615eca7499 / not recorded
- **Area / components under test:** docconv-ocr (eval test)
- **Machine:** cloud container

## What was tested and why

nexus-docconv with the Tesseract 5.3.4 fallback on scanned PDFs made from 16 self-made pages (8 docs x 2 pages; clean 300 dpi and simulated scan) in 4 encodings (Flate grey, JPEG, Flate 1-bit-look, CCITT G4); mixed text+scan document; text-layer PDFs with OCR on vs off

## How it was run

scripts/research/nti104_ocr_gate.py; release nexus-docconv built with --features docconv

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 405.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `0e52b071c668` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_004613Z_docconv-ocr_0e52b07`
