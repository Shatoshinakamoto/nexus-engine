# 2026-12-12_150527Z_catdb-docs-cli_a8d93e7 — NTI-71: nexus-catdb teach converts PDF/DOCX through the real nexus-docconv helper (CLI smoke, 6 checks)

- **Date (UTC) / duration:** 2026-12-12T15:05:27Z / 0.3 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-71)
- **Commit / branch / PR:** a8d93e7f87dc7f1469c2153fcd474ee7ba6c92fc / not recorded
- **Area / components under test:** catdb-docs-cli (e2e test)
- **Machine:** cloud container

## What was tested and why

The person CLI path of NTI-71: nexus-catdb teach with a PDF and a DOCX (real isolated helper), routed context answers from the document and cites the file; refusals: no helper next to the program, relative NEXUS_DOCCONV_BIN ignored (CWE-426), corrupt .docx.

## How it was run

Debug builds of nexus-catdb and nexus-docconv (feature docconv) in target/debug; scripts/research/nti71_cli_smoke.sh with a private mktemp scratch folder; fixtures crates/nexus-runtime/tests/fixtures/docconv. Passed/failed counts are the script's ok/FAIL lines.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-catdb --bin nexus-catdb && cargo build -p nexus-runtime --features docconv --bin nexus-docconv && scripts/research/nti71_cli_smoke.sh target/debug crates/nexus-runtime/tests/fixtures/docconv

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_150527Z_catdb-docs-cli_a8d93e7`
