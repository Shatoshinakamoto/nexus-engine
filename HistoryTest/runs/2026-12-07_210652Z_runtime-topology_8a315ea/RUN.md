# 2026-12-07_210652Z_runtime-topology_8a315ea — MDC-1/RTM-1 CPU topology + measured bandwidth unit tests and cloud values

- **Date (UTC) / duration:** 2026-12-07T21:06:52Z / 232.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8a315ea5e19abc7f2052fc5b3da749fa539dcda7 / not recorded
- **Area / components under test:** runtime-topology (unit test)
- **Machine:** cloud container

## What was tested and why

cpu_topology fixtures (2-socket NUMA, hybrid, hostile input), mem_bandwidth knee rule and bounds, tune uses measured bandwidth; cloud nexus-fit --hardware output attached

## How it was run

cargo test --release -p nexus-runtime --lib -- cpu_topology mem_bandwidth hardware

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 0 (tests); exit code 0; duration 232.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a315ea5e19a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cloud-hardware.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210652Z_runtime-topology_8a315ea`
