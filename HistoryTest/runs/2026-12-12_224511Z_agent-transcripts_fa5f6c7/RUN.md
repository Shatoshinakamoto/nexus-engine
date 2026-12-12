# 2026-12-12_224511Z_agent-transcripts_fa5f6c7 — NTI-84 regression: nexus-redact, nexus-catdb, claude-rust-core lib + pack window + parity, NTI-5 pack secret comparison 

- **Date (UTC) / duration:** 2026-12-12T22:45:11Z / 75.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa5f6c7260a88e4a05c3bd0573dd842d7cc6f04c / not recorded
- **Area / components under test:** agent-transcripts (unit test)
- **Machine:** cloud container

## What was tested and why

The redaction rules moved from claude-rust core into crates/nexus-redact; check nothing changed for nexus pack and the claude-rust tests, and the new importer tests

## How it was run

bash regress.sh (cargo tests + scripts/research/nti5_pack_compare.py on crates/nexus-catdb)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 579, failed 0, skipped 2 (tests); exit code 0; duration 75.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt; the script body is in artifacts/regress.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/regress.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224511Z_agent-transcripts_fa5f6c7`
