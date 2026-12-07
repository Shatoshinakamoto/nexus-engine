# 2026-12-07_220100Z_runtime-eco_4b9792b — RTM-14 energy counters + Eco thread choice: unit tests and cloud smoke

- **Date (UTC) / duration:** 2026-12-07T22:01:00Z / 18.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4b9792b66cd4bea0ded0a3236b2cb9e81820aeb1 / not recorded
- **Area / components under test:** runtime-eco (unit test)
- **Machine:** cloud container

## What was tested and why

powercap parsing (package zones, wrap-around, hostile values), eco thread bounds; cloud bench shows energy not measured (no RAPL in the VM) and eco = knee = 4 threads, same tokens

## How it was run

cargo test --release -p nexus-runtime --lib energy; thread_curve.py --threads default,eco --reps 3

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 18.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4b9792b66cd4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/r.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220100Z_runtime-eco_4b9792b`
