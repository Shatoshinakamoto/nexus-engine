# 2026-12-07_032857Z_runtime-cpu-kernels_fbda864 — Auto per-machine exact decode pick vs fixed settings, cloud

- **Date (UTC) / duration:** 2026-12-07T03:28:57Z / 581.4 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-2, RTM-5)
- **Commit / branch / PR:** fbda864cde150c8a34b87f7ca4eadb8e8eeae40e / not recorded
- **Area / components under test:** runtime-cpu-kernels (bench test)
- **Machine:** cloud container

## What was tested and why

Checks that NEXUS_EXACT_TRANSPOSED_HSUM=auto (calibrate_exact_hsum at first use) picks the variant that is fastest on real models, with identical greedy tokens; also records nexus-fit --kernel-pick.

## How it was run

nexus-fit --kernel-pick --json x3, then python3 -I tests/real/runtime/exact_hsum_ab.py --settings 1,rows,auto --no-prefill --reps 3 on 3 models, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 581.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

target/release/nexus-fit --kernel-pick --json; python3 -I tests/real/runtime/exact_hsum_ab.py --models <dir> --runtime target/release/nexus-runtime --out r.json --settings 1,rows,auto --no-prefill

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_032857Z_runtime-cpu-kernels_fbda864`
