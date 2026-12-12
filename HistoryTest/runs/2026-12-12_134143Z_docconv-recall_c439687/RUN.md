# 2026-12-12_134143Z_docconv-recall_c439687 — NTI-1/NTI-2 recall gate re-run with converted outputs archived (nexus-docconv vs MarkItDown 0.1.10)

- **Date (UTC) / duration:** 2026-12-12T13:41:43Z / 10.9 s
- **Requested by / task or thread:** NTI-45 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** c4396878da8684c12198bce4a45dbcb458f5e1c4 / not recorded
- **Area / components under test:** docconv-recall (eval test)
- **Machine:** cloud container

## What was tested and why

Identical re-run of 2026-12-12_134055Z_docconv-recall_c439687 so every converted Markdown file (both tools) and recall.json/recall.md are kept as artifacts for review.

## How it was run

python3 -I scripts/research/nti45_recall_compare.py target/debug/nexus-docconv crates/nexus-runtime/tests/fixtures/docconv /tmp/nti45_cmp3 <venv>/bin/markitdown

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.9 s.

## Failures and analysis

PDF table structure only (NEXUS table [4,4,4,4], MarkItDown 4x3); NTI-72. Text recall gate passes on all 11 fixtures (min 0.9925).

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

see 2026-12-12_134055Z_docconv-recall_c439687

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nti45_cmp3/md/report.doc.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.doc.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/report.docx.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.docx.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/report.epub.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.epub.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/report.odt.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.odt.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/report.pdf.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.pdf.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/report.rtf.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/report.rtf.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/slides.pptx.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/slides.pptx.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/table.csv.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/table.csv.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/table.ods.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/table.ods.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/table.xls.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/table.xls.nexus.md`: other evidence
- `artifacts/nti45_cmp3/md/table.xlsx.markitdown.md`: other evidence
- `artifacts/nti45_cmp3/md/table.xlsx.nexus.md`: other evidence
- `artifacts/nti45_cmp3/recall.json`: other evidence
- `artifacts/nti45_cmp3/recall.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134143Z_docconv-recall_c439687`
