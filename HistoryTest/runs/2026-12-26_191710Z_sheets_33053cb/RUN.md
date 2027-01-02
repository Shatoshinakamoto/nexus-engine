# 2026-12-26_191710Z_sheets_33053cb — PR 601 after merging main e6627d6a (606)

- **Date (UTC) / duration:** 2026-12-26T19:17:10Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 33053cbfc7c86922c3773337056b3df5c6ef8281 / 601
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The sheet rows again after main brought the distillation batch (606).

## How it was run

Cloud container; the changed crates and the interface.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

sheet, bench, detect, distil 498; runtime (library, unit_settings, distil, lora_service) 1809; desktop core 875; interface 819. Workspace clippy and fmt clean, golden outputs of nexus equal, conflict and roadmap checks pass. Skipped tests need models or a GPU.

passed 4001, failed 0, skipped 42.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `33053cbfc7c8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e-c-601b.log`: log of the run
- `logs/e-t1-601b.log`: log of the run
- `logs/e-t2-601b.log`: log of the run
- `logs/e-t3-601b.log`: log of the run
- `logs/e-u-601b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_191710Z_sheets_33053cb`
