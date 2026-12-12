# 2026-12-12_225848Z_ocr-study_51fa454 — NTI-47 study: OCR CER, tesseract 5.3.4 vs ocrs 0.14.0 (Rust), 8 repo docs x 2 pages, clean 300 dpi and scan-like 200 dpi

- **Date (UTC) / duration:** 2026-12-12T22:58:48Z / 152.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 51fa454c985738cbc5516177692cae0c3693fedf / not recorded
- **Area / components under test:** ocr-study (eval test)
- **Machine:** cloud container

## What was tested and why

Which CPU OCR engine NEXUS should use for scanned PDFs (no text layer)

## How it was run

python3 -I scripts/research/nti47_ocr_study.py with both engines; ground truth = pdftotext of the born-digital page

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 152.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

apt-get install tesseract-ocr tesseract-ocr-eng; cargo install ocrs-cli@0.14.0 --locked; then the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/models.sha256`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/study.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_225848Z_ocr-study_51fa454`
