# 2026-12-12_163959Z_runtime-vision_c592568 — PRC-18 Qwen3-VL regressions: runtime lib (vision, tokenizer, mrope, engine), vision_native, mpi_inject_image, lora_nativ

- **Date (UTC) / duration:** 2026-12-12T16:39:59Z / 287.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c592568f90b49111046af5ab1a5751016d6ea0b4 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

Tests touched by ImageSpan.deepstack, the interleaved M-RoPE and the qwen3vl_merger layout.

## How it was run

cargo test --release, cloud box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 122, failed 1, skipped 1 (tests); exit code 101; duration 287.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_163959Z_runtime-vision_c592568`
