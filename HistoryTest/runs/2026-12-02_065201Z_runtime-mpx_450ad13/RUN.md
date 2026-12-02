# 2026-12-02_065201Z_runtime-mpx_450ad13 — MPX-1..3 fixtures and mid-prompt injection regression

- **Date (UTC) / duration:** 2026-12-02T06:52:01Z / 118.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 450ad1339f0cfe388d091ae7b218d25e685690d9 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mpx (integration test)
- **Machine:** cloud container

## What was tested and why

New tests/mpx_follow_up.rs (follow-up equals two-turn prompt on session, serial and batched paths with preemption replay; length end not continued; extension equals larger budget; context update carries the answer and equals the longer prompt; bounds and undo), mpi_inject_http (new route fields), and the existing RCR-4/RCR-6/MPI injection suites plus the runtime library tests, to check nothing regressed.

## How it was run

cargo test -p nexus-runtime --lib and the injection test targets

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 923, failed 0, skipped 4 (tests); exit code 0; duration 118.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `450ad1339f0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_065201Z_runtime-mpx_450ad13`
