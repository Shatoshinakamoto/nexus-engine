# 2026-12-12_122644Z_drive-safeguards_b5926e8 — DRV-14 GPU source, DIAG-2 GPU power, DRV-9 reclaimable RAM fix

- **Date (UTC) / duration:** 2026-12-12T12:26:44Z / 131.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b5926e8ddcb66be27db1a5797068aa8e7346ce52 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

gpu_telemetry parsers (sysfs, nvidia-smi, typeperf), resource guard GPU readings and pauses, paging guard room_without_paging with the owner's PC numbers; gpu-read on a GPU-less container (all null expected); nexus-runtime still compiles

## How it was run

nexus-ollama lib tests, CLI gpu-read, cargo check nexus-runtime; gpu_telemetry.rs also type-checked for x86_64-pc-windows-gnu with rustc

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 171, failed 0, skipped 0 (tests); exit code 0; duration 131.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b5926e8ddcb6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_122644Z_drive-safeguards_b5926e8`
