# 2026-12-12_134431Z_runtime-mirage_b8e8264 — PC-MRG-2 Windows build, weight check and timing

- **Date (UTC) / duration:** 2026-12-12T13:44:31Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** b8e8264d7 / not recorded
- **Area / components under test:** runtime-mirage (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-mirage on Windows.

## How it was run

Release build; verify-cact and describe on two drawn pictures and COCO 231049 (digest matches the 2026-12-08 run). Model revision 3d03cee8, file hashes match the published ones.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

match_fraction 0.999945 (bar 0.9999), 60 matrices, 248 of 4521984 weights with another code, max abs diff 0.00099. encode_ms 176, 186, 164; read_ms 32, 0, 8 (one run each).

passed 4, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The build works and the match fraction is above the bar.

## How to reproduce

Check out commit `b8e8264d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/build-stack.log`: log of the run
- `logs/verify-cact.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/native_coco_231049.jpg.json`: result file
- `results/native_gray.png.json`: result file
- `results/native_synth1.png.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134431Z_runtime-mirage_b8e8264`
