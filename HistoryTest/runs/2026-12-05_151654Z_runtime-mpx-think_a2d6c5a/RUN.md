# 2026-12-05_151654Z_runtime-mpx-think_a2d6c5a — MPX-7 fixtures plus mid-prompt and serving regression

- **Date (UTC) / duration:** 2026-12-05T15:16:54Z / 113.7 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-7
- **Commit / branch / PR:** a2d6c5affbfe3f1a65430b26f2a2721408694b99 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-mpx-think (unit test)
- **Machine:** cloud container

## What was tested and why

tests/mpx_think.rs (refusal without a thinking block, caps, serial and batched fail-closed), tests/mpx_follow_up.rs, tests/mpi_inject_http.rs and the nexus-runtime library unit tests after the think-longer change.

## How it was run

cargo test -p nexus-runtime --lib --test mpx_think --test mpx_follow_up --test mpi_inject_http (debug build, real-model test skipped without NEXUS_REAL_THINK_MODEL).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 909, failed 0, skipped 3 (tests); exit code 0; duration 113.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a2d6c5affbfe` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_151654Z_runtime-mpx-think_a2d6c5a`
