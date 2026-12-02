# 2026-12-02_013604Z_runtime_65319bc — native_backends rerun with a lower free-space floor

- **Date (UTC) / duration:** 2026-12-02T01:36:04Z / 3.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5)
- **Commit / branch / PR:** 65319bcb12152dfc7e15fe3837eab6acaa327aa5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Rerun of the four native_backends training tests refused for disk space in 2026-12-02_013524Z_runtime_65319bc.

## How it was run

NEXUS_GROWTH_MIN_FREE_GIB=1 on the same commit; cargo test --release --test native_backends.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped 0 (tests); exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `65319bcb1215` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_013604Z_runtime_65319bc`
