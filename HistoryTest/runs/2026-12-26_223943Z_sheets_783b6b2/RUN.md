# 2026-12-26_223943Z_sheets_783b6b2 — PR 601: the workflow's commands on the final tree with main through 612

- **Date (UTC) / duration:** 2026-12-26T22:39:43Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 783b6b20eff52231ea0e5548d5da6e9770ebb4c0 / 601
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The whole workflow before merging, because GitHub's own run was still queued.

## How it was run

Cloud container, head 783b6b20: web jobs, release build, golden outputs, E2E tiers 1-4, bridge, real-model tests, every nexus-runtime test file in batches, the other workspace packages, deprecated desktop crates, desktop core, interface.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust 6,243, desktop core 882, interface 821, E2E 234 passed.

passed 8180, failed 0, skipped 175.

## Failures and analysis

First pass: 9 failures. 7 were the 16 GiB disk floor or an unset MariaDB folder, 2 were time limits (wake 28 ms against 25 ms, yield 4.6 ms against 2 ms on an earlier head). Each file passed when repeated alone with room on the disk.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `783b6b20eff5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/a-br.log`: log of the run
- `logs/a-real.log`: log of the run
- `logs/a3-1.log`: log of the run
- `logs/a3-2.log`: log of the run
- `logs/a3-3.log`: log of the run
- `logs/a3-4.log`: log of the run
- `logs/a3-5.log`: log of the run
- `logs/a3-6.log`: log of the run
- `logs/a3-7.log`: log of the run
- `logs/a3-8.log`: log of the run
- `logs/a5.log`: log of the run
- `logs/all.log`: log of the run
- `logs/e2e1.log`: log of the run
- `logs/e2e2.log`: log of the run
- `logs/e2e3.log`: log of the run
- `logs/e2e4.log`: log of the run
- `logs/f-d.log`: log of the run
- `logs/f-u.log`: log of the run
- `logs/f1.log`: log of the run
- `logs/f2.log`: log of the run
- `logs/r1.log`: log of the run
- `logs/r2.log`: log of the run
- `logs/r3.log`: log of the run
- `logs/r4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_223943Z_sheets_783b6b2`
