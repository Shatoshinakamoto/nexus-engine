# 2026-12-22_182555Z_runtime-media-plan_66a80cc — LTX-E32: fast SD-Turbo kernels against the default, pictures, times and memory

- **Date (UTC) / duration:** 2026-12-22T18:25:55Z / not recorded
- **Requested by / task or thread:** thread Bring LTX Desktop ideas into NEXUS
- **Commit / branch / PR:** 66a80cc870e94b0c5e85d94564a9519fb017b91a / not recorded
- **Area / components under test:** runtime-media-plan (bench test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_SD_KERNELS=fast (own convolution, attention and activation kernels) makes real SD-Turbo pictures faster without changing them, and that the default is untouched. Measured with the code of f4acbd038; the kernels, the engine and the examples are unchanged up to the commit under test (git diff is empty for them).

## How it was run

Real SD-Turbo and TAESD weights (pinned by scripts/real/models.lock.json), CPU only, 4 cores with AVX-512. media_plan_probe: one process per cell, 2 steps, sides 256, 512 and 768, decoders banded, full and tiny, both kernels. sd_turbo_paths kernels: the same prompt and seed with both kernels, pixel by pixel. Then the whole-workspace lint, every test program of nexus-runtime, the release build and end-to-end tiers 1 and 2.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Whole picture, full decoder: 256 px 13.0 -> 4.0 s, 512 px 40.0 -> 10.5 s, 768 px 83.5 -> 24.7 s; peak at 768 px 8.35 -> 6.60 GiB. Ten comparisons: at most 1 of 255 apart, 0.063 percent of the values in the worst case, 80.2 to 87.3 dB. Table in results/summary.txt. Lint clean. Tests: 3,525 passed and 11 failed in the first full run on 492654ab0; 6 of the 11 stopped on the free-disk floor and pass in tests-rerun.log; 1,651 passed again on the commit under test in the programs that the merge touched (tests-merge.log). End to end: 199 of 200.

passed 3525, failed 5, skipped 120.

## Failures and analysis

5 tests of fourth_mode_ix_x_real need chat models that are not on this machine (test setup, known). 6 tests refused to run below the 16 GiB free-disk floor (test setup; passed after space was freed). End-to-end check T2-F20-04 and docs test test_t2_f20_04 failed because the pages under test still held a placeholder where the name of this run belongs; filled in by the commit that adds this run.

## Verdict: partial

Every product check passed; the open failures are test setup: missing chat models, and a link that could only be written once this run had a name.

## How to reproduce

cargo build --release -p nexus-runtime --example media_plan_probe --example sd_turbo_paths; NEXUS_SD_KERNELS=fast media_plan_probe <sd-turbo> ...; sd_turbo_paths kernels <sd-turbo> 256,256,1,2 512,512,1,4 768,768,1,2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e32logs/clippy3.log`: log of the run
- `logs/e32logs/e2e-1.log`: log of the run
- `logs/e32logs/e2e-2.log`: log of the run
- `logs/e32logs/final.log`: log of the run
- `logs/e32logs/release3.log`: log of the run
- `logs/e32logs/tests-merge.log`: log of the run
- `logs/e32logs/tests-rerun.log`: log of the run
- `logs/e32logs/tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/e32-final.jsonl`: result file
- `results/e32-paths.jsonl`: result file
- `results/e32-paths768.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_182555Z_runtime-media-plan_66a80cc`
