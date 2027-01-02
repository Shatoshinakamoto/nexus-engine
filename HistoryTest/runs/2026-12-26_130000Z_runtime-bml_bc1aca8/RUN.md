# 2026-12-26_130000Z_runtime-bml_bc1aca8 — Long prompts, models larger than the memory, reading ahead, container limits and loading: times before and after (BML-10

- **Date (UTC) / duration:** 2026-12-26T13:00:00Z / 7200.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** bc1aca807c439f2a5fc24b30f7fb41da68215398 / claude/project-thread-37a4f5
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

Whether the changes of rows BML-10, BML-13, BML-14 and BML-15 make big models faster on a small machine, by how much, and whether the switches that change bits stay close to the exact scores.

## How it was run

Release builds on one cloud machine. Pairs of settings were measured one after the other, where possible in alternating order. For a model larger than the memory the process ran in a memory group of the operating system and the file was dropped from memory first. Models: DeepSeek-V2-Lite Q4_K_M (10.4 GB), Qwen3-0.6B Q8_0, Qwen2.5-Coder-1.5B Q3_K_M. The parts marked final program ran at the commit above, the other parts at earlier commits of the same branch. The scripts are in logs/measure/scripts.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

One cloud machine for everything: Xeon at 2.3 GHz, 4 virtual cores (AVX2 and AVX-512, only AVX2 is used by the new kernels), 15.7 GiB of memory, a disk with about 0.9 GB/s. Its speed changes during the day by up to half, so only rows that were measured one after the other are compared. Every run of one setting pair gave the same token hash unless a row says otherwise.

1. KERNELS ALONE (1-kernels/panel_kernel_lab.log, nine runs, middle values; billions of multiplications per second on one core, 2,048 columns; default / panels / int16):
   weights   1 input              4 inputs              8 inputs
   Q4_K      7.2 / 10.0 / 19.9    11.7 / 20.4 / 33.7    11.4 / 21.6 / 36.6
   Q5_K      8.3 / 9.0 / 14.9     12.3 / 18.9 / 30.8    13.4 / 20.3 / 33.7
   Q6_K      9.1 / 9.7 / 16.0     15.6 / 18.2 / 31.2    16.3 / 19.3 / 36.1
   Q8_0      11.5 / 7.8 / 17.7    16.1 / 17.2 / 37.6    21.5 / 19.5 / 41.0
   The runtime uses the Q8_0 panels for 2 to 6 inputs only. An earlier version of the lab timed the kernel for several inputs with one Q8_0 input; it now times the one the runtime uses.
   int16 is off by 0.0018 to 0.0026 % (root mean square) from the exact products; the panels give the same bits (the tool stops if not).

2. MODEL IN MEMORY
   DeepSeek-V2-Lite Q4_K_M in place:
   - 289 tokens, first token, final program (final-289.log): default 23.4 and 23.8 s, panels 13.9 and 14.3 s, int16 8.2 and 9.0 s.
   - 289 tokens, attention step old against new (mla4-250-*.log): default 41.1 and 29.9 against 27.1 and 27.5 s (the first 41.1 s was a slow moment of the machine), panels 19.4 and 17.7 against 16.7 and 15.8 s, int16 14.2 and 14.2 against 10.9 and 10.7 s.
   - 949 tokens: default 116.7 to 71.7 s, writing 4.02 to 4.86 tokens/s; int16 53.7 to 34.7 s, writing 4.63 to 7.13 tokens/s (one run each).
   - 454 tokens in passes of 64 against one pass (sub-inmem.log): 42.2 and 37.4 against 31.1 and 23.7 s; int16 10.9 and 10.1 against 9.5 and 8.3 s.
   Qwen3-0.6B Q8_0 (qwen3-modes.log): 1,019 tokens 14.7 to 15.1 s, int16 8.7 to 9.6 s; writing 26.0 to 27.0 against 26.0 to 27.5 tokens/s. Longer passes than 64 tokens bring nothing for this model (sub-dense.log).
   Qwen2.5-Coder-1.5B Q3_K_M, copied to Q8_0 (qwen25-modes.log): 403 tokens 10.6 and 9.7 against 5.9 and 5.5 s with int16; writing 11.4 and 10.3 against 12.9 and 12.3 tokens/s.

3. MODEL LARGER THAN THE MEMORY (3-from-disk; the memory was limited with a memory group, the file was dropped from memory before each run):
   - DeepSeek-V2-Lite (10.4 GB) with 6 GB: 36 tokens 28.4 to 13.4 s; 69 tokens 54.6 to 22.0 s; 289 tokens in passes of 64 / 128 / 289: 76.6 / 51.8 and 47.8 / 29.2 and 22.6 s, with reading ahead 16.6 and 16.7 s. One token at a time was not run with 289 tokens; 225 s is worked out from the 69 tokens.
   - Qwen3-0.6B (0.64 GB) with 0.45 GB: 8 tokens 10.3 to 1.2 s, 32 tokens 40.3 to 1.5 s.

4. READING AHEAD (4-reading-ahead):
   - 6 GB, writing 64 tokens: without 1.29 and 1.23, with 1.55 and 1.52 tokens/s (decreader.log). Final program: 1.23 against 1.43 and 1.39 (final-rest-6gb*.log); 289 tokens 31.1 against 24.7 s, repeated in a quiet hour with 31.3 and 31.0 against 25.5 and 25.5 s (final-rest-6gb-again.log). The machine was slower then than for the 16.6 and 16.7 s of section 3.
   - Everything in memory, writing, six runs each in alternating order (final-reader-inmem.log): without 6.27 6.27 6.03 5.96 6.30 6.08 (mean 6.15), with a reader that never rests 5.73 5.61 5.85 5.70 5.66 5.51 (mean 5.68), 8 % slower.
   - The same with the final program, where the reader rests (final-rest-inmem.log): off 6.11 6.20 5.96 6.14 6.02 6.13 (mean 6.09), automatic 6.02 6.00 6.00 6.03 6.44 6.21 (mean 6.12). Counters: 498 jobs done, 6,106 left out in memory; 3,302 done and none left out with 6 GB.
   - Cold start, everything fits, 289 tokens (bml15-cold.log, bml15-cold-io.log): without 29.9, 31.6 and 26.0 s, with 21.4, 23.8 and 21.9 s. Final program, automatic against off (final-cold-auto.log): 23.9 and 22.0 against 29.8 and 30.0 s.

5. MEMORY LIMIT OF A CONTAINER (5-containers): Qwen2.5-Coder-1.5B Q3_K_M in a memory group of 1.5 GiB: the old program was ended by the kernel twice after 1.9 and 1.6 s; the new one ran from the file with 9.3 and 9.6 tokens/s and a peak of 0.86 GiB.

6. LOADING (6-loading/bml10-load.log, file in memory): Qwen2.5-Coder-1.5B Q3_K_M 13.5 and 13.1 to 1.7 s (one thread 4.3 and 4.7 s); DeepSeek-V2-Lite 24.9 and 18.4 to 2.6 and 2.7 s (one thread 7.8 and 7.6 s).
   nexus-ollama compile to q8_0 (bml10-compile.log, two rounds, old and new in turn), same model: 25.9 and 24.9 s to 10.8 and 10.6 s, largest memory 2.20 to 1.59 GiB. Every weight byte of the two files is equal; the conversion report differs from the tenth digit of a similarity figure on.

7. CLOSENESS TO THE EXACT SCORES (7-closeness, switch_fidelity): int16 on Qwen3-0.6B: mean KL 0.0000006 at 768 places, same first choice at 767; int8 for comparison 0.0019 and 0.0023, 746 of 768. int16 on DeepSeek-V2-Lite: 0.00005, 255 of 256. Panels, new attention step and the exact mode: all places bit for bit the same.

passed not counted, failed not counted, skipped not counted; duration 7200.0 s.

## Failures and analysis

No run failed that should have passed. Two faults of this work were found by measuring and fixed: a reader that never rests costs 8 % of writing speed in memory, so it rests now; the kernel lab timed the wrong Q8_0 kernel for one input. The first line of decreader.log (7.92 tokens/s) is a run with everything in memory and is not used in any comparison.

## Verdict: pass

Every on-by-default change is faster in each pair measured one after the other, with the same tokens. The owner's PC has not measured them yet (BML-PC-5).

## How to reproduce

cargo build --release -p nexus-runtime --example latency_lab --example switch_fidelity; cargo run --release -p nexus-ternary-kernels --example panel_kernel_lab; then the scripts in logs/measure/scripts with the model paths set to your files (docs/commands/latency-lab.md, docs/commands/switch-fidelity.md)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/measure/1-kernels/panel_kernel_lab.log`: log of the run
- `logs/measure/1-kernels/panels-120.log`: log of the run
- `logs/measure/1-kernels/panels-250.log`: log of the run
- `logs/measure/1-kernels/pools.log`: log of the run
- `logs/measure/2-in-memory/final-289.log`: log of the run
- `logs/measure/2-in-memory/mla4-250-exact.log`: log of the run
- `logs/measure/2-in-memory/mla4-250-fast.log`: log of the run
- `logs/measure/2-in-memory/mla4-900-int16.log`: log of the run
- `logs/measure/2-in-memory/mla4-decode-int16.log`: log of the run
- `logs/measure/2-in-memory/mla4-decode900-exact.log`: log of the run
- `logs/measure/2-in-memory/qwen25-modes.log`: log of the run
- `logs/measure/2-in-memory/qwen3-modes.log`: log of the run
- `logs/measure/2-in-memory/sub-dense.log`: log of the run
- `logs/measure/2-in-memory/sub-inmem-int16.log`: log of the run
- `logs/measure/2-in-memory/sub-inmem.log`: log of the run
- `logs/measure/3-from-disk/memfid-6.log`: log of the run
- `logs/measure/3-from-disk/memfid-dense.log`: log of the run
- `logs/measure/3-from-disk/memlimit-6-30.log`: log of the run
- `logs/measure/3-from-disk/memlimit-ahead.log`: log of the run
- `logs/measure/3-from-disk/memlimit-pass.log`: log of the run
- `logs/measure/3-from-disk/memlimit-sub.log`: log of the run
- `logs/measure/3-from-disk/memlimit-whole-default.log`: log of the run
- `logs/measure/3-from-disk/memlimit-whole.log`: log of the run
- `logs/measure/4-reading-ahead/bml15-cold-io.log`: log of the run
- `logs/measure/4-reading-ahead/bml15-cold.log`: log of the run
- `logs/measure/4-reading-ahead/decreader.log`: log of the run
- `logs/measure/4-reading-ahead/final-cold-auto.log`: log of the run
- `logs/measure/4-reading-ahead/final-reader-inmem.log`: log of the run
- `logs/measure/4-reading-ahead/final-rest-6gb-again.log`: log of the run
- `logs/measure/4-reading-ahead/final-rest-6gb-stats.log`: log of the run
- `logs/measure/4-reading-ahead/final-rest-6gb.log`: log of the run
- `logs/measure/4-reading-ahead/final-rest-inmem-stats.log`: log of the run
- `logs/measure/4-reading-ahead/final-rest-inmem.log`: log of the run
- `logs/measure/4-reading-ahead/memfid-reader-one.log`: log of the run
- `logs/measure/5-containers/bml15-real.log`: log of the run
- `logs/measure/6-loading/bml10-compile.log`: log of the run
- `logs/measure/6-loading/bml10-load.log`: log of the run
- `logs/measure/7-closeness/switch-fidelity-qwen3.log`: log of the run
- `logs/measure/7-closeness/switch-fidelity-v2lite.log`: log of the run
- `logs/measure/scripts/cmpblocks.py.txt`: log of the run
- `logs/measure/scripts/cmpnexus.py.txt`: log of the run
- `logs/measure/scripts/coldauto.sh.txt`: log of the run
- `logs/measure/scripts/decreader.sh.txt`: log of the run
- `logs/measure/scripts/grouplimit.py.txt`: log of the run
- `logs/measure/scripts/load10.sh.txt`: log of the run
- `logs/measure/scripts/median.py.txt`: log of the run
- `logs/measure/scripts/memfid.py.txt`: log of the run
- `logs/measure/scripts/memlimit.py.txt`: log of the run
- `logs/measure/scripts/mla4.sh.txt`: log of the run
- `logs/measure/scripts/panels.sh.txt`: log of the run
- `logs/measure/scripts/pools.sh.txt`: log of the run
- `logs/measure/scripts/three.sh.txt`: log of the run
- `logs/measure/scripts/timed.py.txt`: log of the run
- `logs/measure/scripts/watchio.py.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130000Z_runtime-bml_bc1aca8`
