# 2026-11-30_104425Z_runtime-training_ebb919f — NRT-10 checks after merging main (NT-13 .nxz)

- **Date (UTC) / duration:** 2026-11-30T10:44:25Z / 182.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ebb919f4fecda235ff7d3603bcc38be45ba07b56 / not recorded
- **Area / components under test:** runtime-training (unit test)
- **Machine:** cloud container

## What was tested and why

Training tests and the merged NT-13 pack/unpack tests on the merged tree

## How it was run

cargo test --release -p nexus-runtime --test lora_native --test nxz_cli and the library unit tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 730, failed 0, skipped 3 (tests); exit code 0; duration 182.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ebb919f4fecd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_104425Z_runtime-training_ebb919f`
