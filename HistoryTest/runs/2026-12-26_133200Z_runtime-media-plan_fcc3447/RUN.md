# 2026-12-26_133200Z_runtime-media-plan_fcc3447 — LTX-PC-4: fast SD-Turbo kernels on a Windows PC without AVX-512

- **Date (UTC) / duration:** 2026-12-26T13:32:00Z / not recorded
- **Requested by / task or thread:** LTX concepts thread, run by the PC pass
- **Commit / branch / PR:** fcc344719a384633c68b3558120b80908aaf37a6 / not recorded
- **Area / components under test:** runtime-media-plan (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the opt-in kernels of LTX-E32 (NEXUS_SD_KERNELS=fast) are also faster on a processor without AVX-512, and whether the picture stays the same up to one step of 255.

## How it was run

Engine fcc344719, release build on the owner's PC: Windows 11, Ryzen 9 5900X (12 cores, AVX2), 96 GB. CPU only, no GPU work. 24 pictures: 256, 512 and 768 pixels, 2 steps, full and banded decoder, default and fast kernels, two rounds. Ten picture comparisons. 14 unit tests of the kernels. Other programs used 20 to 28 % of the processor. Steps: pc-pass/ltx-pc-4-steps.md of the project files.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Seconds per picture, default to fast, two rounds. Full decoder: 256 pixels 9.7 to 5.2 and 9.7 to 4.5; 512 pixels 26.4 to 11.3 and 28.5 to 12.4; 768 pixels 56.2 to 26.2 and 72.3 to 29.5. Banded decoder: 256 pixels 21.8 to 9.1 and 11.1 to 5.8; 512 pixels 32.9 to 23.9 and 37.2 to 18.1; 768 pixels 86.5 to 61.4 and 81.7 to 50.6. Peak memory at 768 pixels: 8.21 to 6.69 GiB (full), 8.08 to 5.93 GiB (banded); equal at 256 pixels within 0.1 GiB. All ten comparisons differ by at most 1 of 255, in at most 909 of 1,769,472 values. The same setting gives the same digest in both rounds.

passed 14, failed 0, skipped 0.

## Failures and analysis

None. Two banded pairs of round one gained only 1.4 times; the PC was in use at the same time.

## Verdict: pass

Faster in all twelve pairs (1.4 to 2.5 times), same picture up to one step of 255, less memory at the larger sizes.

## How to reproduce

Check out commit `fcc344719a38` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc4-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc4-cells.jsonl`: result file
- `results/pc4-paths.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133200Z_runtime-media-plan_fcc3447`
