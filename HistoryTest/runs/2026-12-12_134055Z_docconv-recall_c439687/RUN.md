# 2026-12-12_134055Z_docconv-recall_c439687 — NTI-1/NTI-2 recall gate: nexus-docconv vs MarkItDown 0.1.10 on 11 self-written fixtures

- **Date (UTC) / duration:** 2026-12-12T13:40:55Z / 10.1 s
- **Requested by / task or thread:** NTI-45 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** c4396878da8684c12198bce4a45dbcb458f5e1c4 / not recorded
- **Area / components under test:** docconv-recall (eval test)
- **Machine:** cloud container

## What was tested and why

Plan gate for NTI-1/NTI-2: word recall >= 98% against the self-written ground truth and the budget table kept as 4 rows x 3 cells. MarkItDown 0.1.10 (Microsoft, MIT; pip venv outside the product, study only, sends no telemetry) is the comparison baseline.

## How it was run

python3 -I scripts/research/nti45_recall_compare.py target/debug/nexus-docconv crates/nexus-runtime/tests/fixtures/docconv /tmp/nti45_cmp2 <venv>/bin/markitdown. Each tool converts a private copy of each fixture in its own temp dir. Fixtures from scripts/research/nti45_make_fixtures.py (pandoc + LibreOffice).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.1 s.

## Failures and analysis

PDF table structure: nexus-docconv (pdf-inspector) merged the numbered list after the budget table into its last row and added an empty column; MarkItDown kept the table 4x3. Text recall on the PDF is 100%. Tracked as NTI-72. All office/e-book/spreadsheet fixtures pass both parts of the gate.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

python3 -m venv v && v/bin/pip install 'markitdown[docx,pptx,xlsx,xls,pdf]==0.1.10'; cargo build -p nexus-runtime --features docconv --bin nexus-docconv; python3 -I scripts/research/nti45_recall_compare.py target/debug/nexus-docconv crates/nexus-runtime/tests/fixtures/docconv OUT v/bin/markitdown

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134055Z_docconv-recall_c439687`
