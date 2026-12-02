# 2026-12-02_013008Z_runtime_47ba8a6 — desktop_routes rerun with a lower free-space floor

- **Date (UTC) / duration:** 2026-12-02T01:30:08Z / 0.7 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5)
- **Commit / branch / PR:** 47ba8a6907025ac86e5e30c4235e7e94f6ccdb5e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Rerun of the two desktop_routes tests that failed in 2026-12-02_012731Z_runtime_47ba8a6 because the cloud disk had less than the default 10 GiB growth free-space floor.

## How it was run

NEXUS_GROWTH_MIN_FREE_GIB=2 (the documented setting) on the same commit; cargo test --release --test desktop_routes.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `47ba8a690702` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_013008Z_runtime_47ba8a6`
