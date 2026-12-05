# 2026-12-02_205324Z_runtime_4eb55d3 — nexus-runtime voice_clone_worker SWP-B6 Windows fix verification (2026-12-02)

- **Date (UTC) / duration:** 2026-12-02T20:53:24Z / 87.3 s
- **Requested by / task or thread:** Pass 3 M# reconciliation verification
- **Commit / branch / PR:** 4eb55d342352bdc6997efe1bf65895d1fda2f9ff (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Verify SWP-B6 fix in voice_clone_worker::the_arguments_hold_only_runtime_made_paths and Windows test compilation in image_produce.rs.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 87.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4eb55d342352` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_205324Z_runtime_4eb55d3`
