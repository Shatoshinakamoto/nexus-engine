# 2026-12-26_164643Z_sheets_0ad2ec0 — Sheets in results, settings, reports, the agent and the Develop tab

- **Date (UTC) / duration:** 2026-12-26T16:46:43Z / not recorded
- **Requested by / task or thread:** finish-spreadsheet-rows
- **Commit / branch / PR:** 0ad2ec0c98ff4035c177c82c69313b5288eba137 / claude/project-thread-atmgfo
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The crates and interface parts that rows OMS-E2 to OMS-E10 changed

## How it was run

Rust 1.100.1, debug build, real-model test in release with the three pinned models. The runtime's other integration test files were not run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

sheet, bench, detect 388; proxy 638; runtime 1744; real models 5; desktop core 837; interface 750 (3 skipped); no failure. The npm workspace tests also passed and are not in the count. Golden outputs equal

passed 4362, failed 0, skipped 57.

## Failures and analysis

None. In js.log the suite 'NEXUS workflow-v1 contract' of packages/mcp-gateway reports 'not ok' because Ajv refuses its schema, but the runner still counts 0 failures. That file is not part of this change

## Verdict: pass

No failure

## How to reproduce

See the command

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/claude-rust-core.log`: log of the run
- `logs/claude-ui.log`: log of the run
- `logs/js.log`: log of the run
- `logs/proxy.log`: log of the run
- `logs/runtime-lib.log`: log of the run
- `logs/runtime-real-models.log`: log of the run
- `logs/sheet-bench-detect.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164643Z_sheets_0ad2ec0`
