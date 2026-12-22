# 2026-12-22_115238Z_bench_a5d0512 — Tally gate with the real nexus-bench binary (NBS-33)

- **Date (UTC) / duration:** 2026-12-22T11:52:38Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5d0512806f3139c91fdbe6f8f09dc9aeed3dd32 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_tally_check.sh: a job, results of four providers, re-run claims with real signed draws, all signed by the real binary; queue tally must give the hand-worked verdicts (confirmed, rejected with the producer struck, disputed with nobody struck, unchecked), ignore a self-check, a key that is not admitted and a ticket drawn for another result, change with the admitted list and the tolerance, and skip a tampered claim.

## How it was run

the script with the built debug binary

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a5d0512806f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115238Z_bench_a5d0512`
