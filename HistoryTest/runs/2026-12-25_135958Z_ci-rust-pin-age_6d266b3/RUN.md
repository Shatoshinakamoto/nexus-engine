# 2026-12-25_135958Z_ci-rust-pin-age_6d266b3 — The weekly check of the pinned Rust release: its first run on GitHub and its first run by schedule

- **Date (UTC) / duration:** 2026-12-25T13:59:58Z / 14.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 6d266b38b918a65d15d5de9acac4f71e80b6f0c7 / main
- **Area / components under test:** ci-rust-pin-age (integration test)
- **Machine:** CI runner

## What was tested and why

Whether the workflow 'Rust pin age' runs on GitHub and starts by itself every Friday.

## How it was run

Run 51080915087 (2026-12-22, commit d99ca92eb) and run 51796187680 (2026-12-25, started by the schedule). Job records and logs were read with the GitHub API.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both jobs ended with success. 2026-12-22: pin 1.100.1 is the newest release. 2026-12-25: 1.101.0 came out one day before; the job passes and says that the pin has to be raised within 13 days.

passed 2, failed 0, skipped 0; duration 14.0 s.

## Failures and analysis

None.

## Verdict: pass

The check runs by schedule and reports the new release in time.

## How to reproduce

python3 -I scripts/rust_toolchain.py freshness

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pinlogs/first-2026-12-22/job.json`: log of the run
- `logs/pinlogs/first-2026-12-22/job.log`: log of the run
- `logs/pinlogs/scheduled-2026-12-25/job.json`: log of the run
- `logs/pinlogs/scheduled-2026-12-25/job.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-25_135958Z_ci-rust-pin-age_6d266b3`
