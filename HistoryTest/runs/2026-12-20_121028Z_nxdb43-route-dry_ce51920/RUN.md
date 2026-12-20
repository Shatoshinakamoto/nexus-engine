# 2026-12-20_121028Z_nxdb43-route-dry_ce51920 — PC-NXDB-43-1 prep: routed tool_loop_bench dry run (no model)

- **Date (UTC) / duration:** 2026-12-20T12:10:28Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ce5192007823f245bb722cacf5f36ec52d785fcd (plus uncommitted changes) / not recorded
- **Area / components under test:** nxdb43-route-dry (unit test)
- **Machine:** cloud container

## What was tested and why

tool_loop_bench.py --catalog/--route routing only: the needed tool is in the routed set for every task at 13/36/120 tools, lean and recall; nxdb c214456

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

NXDB_BIN=<nxdb> python3 target/hist/route_dry.py (copy in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/route_dry.py`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_121028Z_nxdb43-route-dry_ce51920`
