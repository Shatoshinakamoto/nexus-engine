# 2026-12-08_074759Z_claude-rust_e8d6004 — G-20 cross-repo: the IDE's own export_develop output imported with nexus-develop boardImport

- **Date (UTC) / duration:** 2026-12-08T07:47:59Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI
- **Commit / branch / PR:** e8d6004b5bb76eadfe513c60bcd5c7ac19559ab0 / not recorded (test harness at 843dd47281cede9d091f49d604cb07f7e113f318)
- **Area / components under test:** claude-rust (integration test)
- **Machine:** cloud container

## What was tested and why

Goal G-20: a board made with the P2P-AI IDE core's own actions (goal + approved check + todo + note) and exported by its export_develop is imported into a NEXUS Develop project; ids keep their hex; the IDE approval does not travel; a second import updates instead of duplicating.

## How it was run

Scratch crate (artifacts/main.rs) linked to P2P-AI-IDE core at 843dd47281cede9d091f49d604cb07f7e113f318 prints the export; nexus-develop --nexus-data-dir=<tmp> act projectCreate, act boardImport - (twice), show. Plus cargo test -p claude-rust-core --lib (363 pass incl. 3 develop_import tests) and tests/develop_channel_cli.rs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

import 1: 2 items, 1 check, 1 note added; import 2: 0 added, 4 updated; board shows the IDE ids and 'unit tests not passed' (approval not imported). core lib 363/363.

passed 367, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e8d6004b5bb7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/Cargo.toml`: other evidence
- `artifacts/main.rs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core-unit.log`: log of the run
- `logs/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/2-ide-export.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_074759Z_claude-rust_e8d6004`
