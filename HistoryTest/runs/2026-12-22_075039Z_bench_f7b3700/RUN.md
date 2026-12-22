# 2026-12-22_075039Z_bench_f7b3700 — NBS-37 gate: reviewer trust lists with the real binary

- **Date (UTC) / duration:** 2026-12-22T07:50:39Z / 0.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f7b370005cb2ff7522578d6b6d2980493883c99b / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

The client's own trust file and quorums decide which signed imports count; strangers, tampering and unreachable quorums stop the run; single-key flags unchanged.

## How it was run

scripts/real/nbs_review_trust_check.sh: real nexus-bench binary, lists signed by openssl with throw-away keys.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f7b370005cb2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_075039Z_bench_f7b3700`
