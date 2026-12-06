# 2026-12-06_214614Z_runtime-cpu-kernels_1b28e76 — exact decode: per-block vs 8-rows vs 8-blocks horizontal sums, cloud A/B

- **Date (UTC) / duration:** 2026-12-06T21:46:14Z / 700.3 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5)
- **Commit / branch / PR:** 1b28e768386d1fc4de89ca6e4b46116cc2159444 / not recorded
- **Area / components under test:** runtime-cpu-kernels (bench test)
- **Machine:** cloud container

## What was tested and why

After the PC run 2026-12-06_210000Z_runtime-latency_ffa8190-2 found the 8-row decode path slower on a Ryzen 5900X, compares decode tok/s and greedy tokens for NEXUS_EXACT_TRANSPOSED_HSUM=0 (per block), 1 (new default: 8 blocks of one row) and rows (8 rows). Prefill is not timed: the batched kernel did not change.

## How it was run

python3 -I tests/real/runtime/exact_hsum_ab.py --settings 0,1,rows --no-prefill --reps 3, settings alternated per round, 5 GGUF models, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 700.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/exact_hsum_ab.py --models <dir> --runtime target/release/nexus-runtime --out r.json --settings 0,1,rows --no-prefill

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_214614Z_runtime-cpu-kernels_1b28e76`
