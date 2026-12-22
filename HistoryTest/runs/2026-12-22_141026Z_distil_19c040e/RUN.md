# 2026-12-22_141026Z_distil_19c040e — Docs and records change of the distillation work (pilot, fixed PC settings, doubled roadmap row): lock, format, crate te

- **Date (UTC) / duration:** 2026-12-22T14:10:26Z / 94.7 s
- **Requested by / task or thread:** distillation thread
- **Commit / branch / PR:** 19c040e72d4589e7209752b70cfcf4ad795d3d86 (plus uncommitted changes) / not recorded
- **Area / components under test:** distil (integration test)
- **Machine:** cloud container

## What was tested and why

No code changed. The change adds the pilot's record, writes the fixed settings of the PC lesson into the docs, adds plan row DST-15 and removes a doubled row of the master roadmap. Checked: lock file, format of the whole tree, the nexus-distil crate tests on the Rust release that main now pins, the runner tests, the roadmap tests, the link check, the inventory and the coverage audit. The nexus-runtime tests were not repeated because no code changed.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 94.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `19c040e72d45` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141026Z_distil_19c040e`
