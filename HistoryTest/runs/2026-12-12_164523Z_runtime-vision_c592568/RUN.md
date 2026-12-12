# 2026-12-12_164523Z_runtime-vision_c592568 — PRC-18 Qwen3-VL regressions: vision_native, mpi_inject_image, nexus-ollama lib (without the disk-floor-bound lora_native

- **Date (UTC) / duration:** 2026-12-12T16:45:23Z / 21.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c592568f90b49111046af5ab1a5751016d6ea0b4 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

The suites the two earlier regression runs could not reach after lora_native stopped on the cloud disk floor.

## How it was run

cargo test --release --no-fail-fast, cloud box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 182, failed 0, skipped 0 (tests); exit code 0; duration 21.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c592568f90b4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_164523Z_runtime-vision_c592568`
