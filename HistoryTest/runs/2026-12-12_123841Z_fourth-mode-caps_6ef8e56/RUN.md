# 2026-12-12_123841Z_fourth-mode-caps_6ef8e56 — Domain XII GPU texture-to-tensor: CPU side + XII/XIII profile and deep suites (GPU tests ignored in cloud)

- **Date (UTC) / duration:** 2026-12-12T12:38:41Z / 390.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6ef8e5690b90c870de481bd85665bfdb50572ca3 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

New module fourth_mode_gpu_texture (CPU reference, opt-in refusal, cancel) and the unchanged XII/XIII extended + deep suites after adding the GPU topic; the 18 new GPU tests are #[ignore] in the cloud

## How it was run

bash /tmp/xii_run.sh (cargo test, CARGO_INCREMENTAL=0, debug info off)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 89, failed 0, skipped 18 (tests); exit code 0; duration 390.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123841Z_fourth-mode-caps_6ef8e56`
