# 2026-11-30_083322Z_runtime-embeddings_c9e00fe — NRT-2 after merging #342: aggregate, embeddings and vision tests

- **Date (UTC) / duration:** 2026-11-30T08:33:22Z / 682.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c9e00fecca509e23ef44eae902701bb3d50ddd4e / PR #341
- **Area / components under test:** runtime-embeddings (integration test)
- **Machine:** cloud container

## What was tested and why

After main's #342 (main.rs, nxu.rs, aggregation only; no file shared with NRT-2 code) was merged in: its new aggregate_cli tests plus the NRT-2 embeddings and NRT-1 vision tests, real models included

## How it was run

cargo test --release -p nexus-runtime --test aggregate_cli --test embeddings_native --test vision_native --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 682.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c9e00fecca50` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_083322Z_runtime-embeddings_c9e00fe`
