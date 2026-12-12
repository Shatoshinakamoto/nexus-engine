# 2026-12-12_123434Z_fourth-mode-gpu-col_250df00 — GPU column 16 module unit tests + cell tests compile and stay ignored in the cloud

- **Date (UTC) / duration:** 2026-12-12T12:34:34Z / 1.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 250df00d781d980983818d267501b0fc7b69ae3b / not recorded
- **Area / components under test:** fourth-mode-gpu-col (unit test)
- **Machine:** cloud container

## What was tested and why

fourth_mode_gpu_coexec unit tests (CPU reference, consent/size refusal); 45 col-16 cell tests (360 ids) must report ignored, never ok, without a GPU

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 45 (tests); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `250df00d781d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123434Z_fourth-mode-gpu-col_250df00`
