# 2026-12-22_103057Z_bench_c570d5e — NBS-47 local model pick: nexus-bench crate tests

- **Date (UTC) / duration:** 2026-12-22T10:30:57Z / 3.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c570d5ee4f0c71e42b6472fbd0e3e7bb569b5262 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-bench tests after adding host::local_score and host::pick_smallest (the smallest installed model whose own score on this computer meets a minimum) and moving the shared rule of check_host into one private function. The 28 shared host vectors still pass unchanged.

## How it was run

cargo test --locked -p nexus-bench on the cloud machine (4 cores, no GPU)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 100, failed 0, skipped 0 (tests); exit code 0; duration 3.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c570d5ee4f0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_103057Z_bench_c570d5e`
