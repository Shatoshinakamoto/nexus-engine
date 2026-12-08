# 2026-12-08_055800Z_unx-run14-ocr_d3751c1 — UNX-RUN-14 nx:ocr: native TrOCR reads image-only pages

- **Date (UTC) / duration:** 2026-12-08T05:58:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** d3751c10a27786e8dc3a65067f0ce0edd1202cfb / not recorded
- **Area / components under test:** unx-run14-ocr (e2e test)
- **Machine:** cloud container

## What was tested and why

Line finder + native TrOCR (trocr-base-printed, candle copy with layernorm_embedding) read rendered printed pages; compared with ground truth and with transformers TrOCR on the same boxes; an image-only page ingested and found by search with a citation; refusals.

## How it was run

cargo test -p nexus-runtime --lib -- documents:: ocr::; python3 -I tests/real/production/live_ocr.py --bin target/release/nexus-runtime --models-dir <tmp> --pages <tmp> --boxes-out <tmp> --reference-json <tmp>/reference.json (reference = scripts/real/trocr_reference.py read, transformers in the reference venv, same boxes); pages from scripts/real/trocr_reference.py render. Release build of this commit's code apart from one added unit test; cloud 4 vCPU.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

unit 12/12 (documents + ocr incl. ingest_recognized); live 11/11: 5/5 lines found on 2 pages, case-insensitive CER 0.0045 (one letter: LAZY read LAY, transformers reads the same), output identical to transformers on both pages, 16.6 s and 8.9 s per page, scan-a.png found by 'invoice' with citation, refusals ocr-model-name-invalid / ocr-model-not-found / image-invalid / unknown field / page without picture. The model writes capitals (trained on receipts).

passed 23, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Image-only pages are now read natively, exactly like the reference implementation, and indexed with citations.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch trocr-base-printed --allow-large; trocr_reference.py render --out P; live_ocr.py ...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/all.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_055800Z_unx-run14-ocr_d3751c1`
