# 2026-12-07_210050Z_drive-safeguards_d4791e0 — DRV-4b macOS drive type, DRV-15 LoRA outputs guarded, DIAG-1 slice facts in export, BENCH-5 review

- **Date (UTC) / duration:** 2026-12-07T21:00:50Z / 4.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d4791e0d1bed6334f26d3c1ca7ab930f8ab71322 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

storage_guard diskutil plist parse; passive trainer and train-lora inside a write-guard scope (.nxu tests incl. floor refusal); diagnostics export carries last_slice_run; benchmark archive verify after the second review

## How it was run

cargo test subsets in the cloud container; macOS branch type-checked separately with rustc --target x86_64-apple-darwin earlier this session

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 4.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash run.sh (see command.txt)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210050Z_drive-safeguards_d4791e0`
