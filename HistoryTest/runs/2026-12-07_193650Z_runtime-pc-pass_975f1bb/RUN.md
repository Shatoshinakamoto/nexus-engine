# 2026-12-07_193650Z_runtime-pc-pass_975f1bb — PC pass: kernel modes, auto exact pick, speculation, fit predictor (Ryzen 9 5900X)

- **Date (UTC) / duration:** 2026-12-07T19:36:50Z / 1126.0 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (PC pass)
- **Commit / branch / PR:** 975f1bbe9d07fb182d42d9f3790de8ef91f906c8 / not recorded
- **Area / components under test:** runtime-pc-pass (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

The four PC checks listed in RUNTIME-METHODS-PLAN.md section 5: kernel modes on real models, NEXUS_EXACT_TRANSPOSED_HSUM auto pick, prompt-lookup/adaptive/early-exit speculation, fit predictor.

## How it was run

Remote Control session on the owner's PC, detached worktree of main 975f1bbe on A:, release build, CPU only; cpu_kernels_real.py, nexus-fit --kernel-pick x3, exact_hsum_ab.py --settings 0,1,rows,auto --no-prefill, spec_remeasure.py --reps 3, fit_predict_real.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Checks: exact==classic tokens 3/3 models (pass); fast==classic tokens 3/3 (pass); speculation same tokens in every row (pass); fit predictor calibrated error <=5.2 % (pass); kernel-pick stable pick 3/3 (FAIL: picked 1, 0, rows with timings within 6 %).

passed 4, failed 1, skipped not counted; duration 1126.0 s.

## Failures and analysis

kernel-pick unstable on this PC: the three variants are within noise on a memory-bound 64 MiB matvec, so the 3 % tie guard is too small. int8 mode changed tokens on 2 of 3 models (known, int8 is lossy) and was slower than classic on SmolLM2 Q8_0.

## Verdict: partial

Correctness checks all pass; the automatic kernel pick is not stable on this PC, so it must not become the default as is.

## How to reproduce

See command list in the log; python -I tests/real/runtime/<script>.py --models <A: models> --runtime <target>/release/nexus-runtime.exe ...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_193650Z_runtime-pc-pass_975f1bb`
