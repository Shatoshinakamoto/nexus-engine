# 2026-12-05_143156Z_kernels-q8lab_66f341b — Q8_0 matvec lab: shipped kernel vs deferred-hsum (A) and int8-dot (B), 1 GiB weights

- **Date (UTC) / duration:** 2026-12-05T14:31:56Z / 8.4 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5)
- **Commit / branch / PR:** 66f341bea0ec032fa2a63e6eca11419cea89f21e / not recorded
- **Area / components under test:** kernels-q8lab (eval test)
- **Machine:** cloud container

## What was tested and why

Measures weight GB/s of the shipped AVX2 Q8_0 matvec against two restructured kernels on 1 GiB of synthetic Q8_0 weights (Phi-4-mini FFN-up shape 8192x3072, 4 threads, DRAM-resident), with error vs an f64 reference. Decides RTM-5.

## How it was run

cargo run --release -p nexus-ternary-kernels --example q8_kernel_lab -- 1024, run twice in one command. Same machine as runtime-fit run (4 vCPU Xeon, AVX2+FMA+AVX-512 VNNI present but unused).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo run --release -p nexus-ternary-kernels --example q8_kernel_lab -- 1024

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143156Z_kernels-q8lab_66f341b`
