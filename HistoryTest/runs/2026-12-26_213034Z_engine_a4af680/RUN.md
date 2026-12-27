# 2026-12-26_213034Z_engine_a4af680 — Free-space floor of the update commands: tests through the real program

- **Date (UTC) / duration:** 2026-12-26T21:30:34Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** a4af68036 / not pushed yet
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The repair of the Windows finding X-12: update sign, aggregate, pack, unpack and train-lora keep the floor of growth-limits.

## How it was run

Tests that set the floor with the growth-limits command and then run each command; the other command tests of the runtime; tier 2 of the end-to-end tests.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

22 runtime tests and 100 end-to-end tests of tier 2 passed; clippy and format have no finding. The other runtime tests did not run again, because only the command line changed.

passed 122, failed 0, skipped 0.

## Failures and analysis

First runs: the check refused an output in a folder that does not exist yet, and two new tests in one file shared a folder; both fixed.

## Verdict: pass

Everything passed at the end.

## How to reproduce

Run the commands on the commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/x12-tests.log`: log of the run
- `logs/x12-tier2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_213034Z_engine_a4af680`
