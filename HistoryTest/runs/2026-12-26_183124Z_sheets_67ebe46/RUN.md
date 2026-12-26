# 2026-12-26_183124Z_sheets_67ebe46 — Sheet rows after merging main with 602

- **Date (UTC) / duration:** 2026-12-26T18:31:24Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 67ebe464a1f069c484c7f1ac86074c7cba31d704 / not recorded
- **Area / components under test:** sheets (integration test)
- **Machine:** cloud container

## What was tested and why

The branch of PR 601 after merging main fa87e122.

## How it was run

Steps of ci.yml in the cloud container. Not run: the runtime's other integration files, fuzz, container and Windows jobs, which GitHub runs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Workspace format and clippy clean; sheet, bench and detect 393; desktop core 873; proxy 646; runtime unit 1785; interface 807; end-to-end tiers 100, 100, 22 and 12; golden outputs equal. The suite workflow-v1 contract prints one known 'not ok' (Ajv strictTypes), as on main.

passed 4738, failed 0, skipped 57.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `67ebe464a1f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e-t1.log`: log of the run
- `logs/e-t2.log`: log of the run
- `logs/e-t3.log`: log of the run
- `logs/e-t4.log`: log of the run
- `logs/e-u.log`: log of the run
- `logs/e2e1.log`: log of the run
- `logs/e2e2.log`: log of the run
- `logs/e2e3.log`: log of the run
- `logs/e2e4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183124Z_sheets_67ebe46`
