# 2026-12-12_215530Z_docconv_db12455 — NTI-72 PDF table repair gate (48 self-made PDFs, stock vs repair)

- **Date (UTC) / duration:** 2026-12-12T21:55:30Z / 11.8 s
- **Requested by / task or thread:** NTI-72 thread
- **Commit / branch / PR:** db124555eeede13fc7a2b939bb75c10cdf308638 / not recorded
- **Area / components under test:** docconv (eval test)
- **Machine:** cloud container

## What was tested and why

Does the NTI-72 table repair keep each table's rows x columns and move the following list/paragraph out of the table, without losing words?

## How it was run

scripts/research/nti72_pdf_table_gate.py: 24 self-written Markdown docs -> pandoc DOCX -> LibreOffice PDF tagged and untagged (48 PDFs); converters: stock nexus-docconv (anydoc 0.2.5, pdf-inspector 1.27.2, built from the parent commit) and the repaired build at this commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.8 s.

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
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215530Z_docconv_db12455`
