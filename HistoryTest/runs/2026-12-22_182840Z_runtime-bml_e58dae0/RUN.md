# 2026-12-22_182840Z_runtime-bml_e58dae0 — Big models whose memory copy does not fit run from the file (BML-12); IQ4_XS, Q3_K_M and IQ2_M measured

- **Date (UTC) / duration:** 2026-12-22T18:28:40Z / 3600.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** e58dae067 / main
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

Two things. (1) BML-12: when the Q8_0 copy of a GGUF is larger than the computer can hold (or than max_transcoded_mb), every tensor with a kernel now stays in the file. Tested with small files and with a real 15.7-billion-weight model on a machine where the copy does not fit. (2) Three more formats read from the file against their Q8_0 copy: speed, memory and distance to the file's exact weights, to decide which format gets the default next.

## How it was run

Clippy for the whole workspace, unit and integration tests in debug builds on the merged tree. Real model: the release test program bml12_copy_over_memory with NEXUS_BIG_COPY_MODEL, built from 46e0a077e (the loader code of the commit named here is the same). Copy against in place: copy_script.py.txt starts a release server from before BML-12 once with NEXUS_KQUANT_NATIVE=1, which for this file is what the new rule does by itself, and once with NEXUS_KQUANT_NATIVE=0, which makes the copy as before. Three formats: ab_script.py.txt with the release server of 51d4d3732 (same loader and kernels), a fresh process for every run, two prompts of 34 tokens and one of 1,236 tokens, 48 greedy tokens each, two rounds with the order reversed in the second, nothing else running; the comparison with F16 is the release test program bml1_lowbit_native.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All tests passed. Clippy for the whole workspace with warnings as errors: exit 0, twice (b339fe849 and e58dae067).

Tests: nexus-ollama 280 passed, 0 failed, 1 ignored (b339fe849; the crate did not change afterwards). nexus-runtime unit tests and 14 integration programs 1,710 passed, 0 failed, 12 ignored (b339fe849). After the last merge of main, which changed nexus-runtime (e58dae067): unit tests and 6 programs 1,722 passed, 0 failed, 11 ignored. claude-ui on e58dae067: type check exit 0, 693 passed, 0 failed, 3 skipped. The totals of this run count each test program once, with its last result, plus the four checks with real models. Public site: 1,550 files, 802 pages, 143,960 links, no problems.

Real model for BML-12: DeepSeek-Coder-V2-Lite-Instruct Q4_K_M, 10,364,416,768 bytes, 15.7 GiB of memory, no switch set. Copy 13.3 GiB, limit 11.7 GiB, so the file is used in place: 10.55 GiB of tensors, 5.77 GiB run as stored, 2.56 GiB copied (Q5_0, no kernel). Loaded in 25.8 s, answer " Paris.\n\nThe capital".

Same model, server, one prompt: in place 25.0 s to load, 24 tokens at 5.6 tokens per second, 2.82 GiB of private memory; with NEXUS_KQUANT_NATIVE=0 the copy is made and the kernel kills the server for lack of memory (exit -9).

Three formats, Qwen2.5-Coder-1.5B-Instruct, two rounds each, 1,236 prompt tokens, copy against in place:
Q3_K_M  read 32.5 / 28.4 s against 37.5 / 35.9 s, write 8.21 / 8.96 against 12.66 / 12.59 tokens per second, peak 2,563 against 972 MiB
IQ4_XS  read 28.4 / 27.9 s against 28.5 / 28.6 s, write 8.95 / 9.08 against 12.09 / 11.57 tokens per second, peak 2,631 against 1,040 MiB
IQ2_M   read 28.0 / 28.3 s against 36.7 / 36.6 s, write 8.94 / 8.99 against 8.59 / 8.45 tokens per second, peak 2,350 against 759 MiB
Largest logit error against the file's exact weights (all tensors decoded to F16), as a part of the logit range, in place against copy: Q3_K_M 9.00e-4 against 2.40e-2, IQ4_XS 6.00e-4 against 1.96e-2, IQ2_M 2.75e-4 against 1.11e-2. In place is closer in all three.

passed 2745, failed 0, skipped 17; duration 3600.0 s.

## Failures and analysis

None in the final runs. The end of the server with exit -9 is the expected result of the run that makes the copy: it is the problem that BML-12 removes. A first version of the real-model test expected that nothing is copied; the file holds Q5_0 tensors, a type without a kernel, so the test now checks that most weights stay as stored and that the copied part is not larger than the rest.

## Verdict: pass

All tests pass. The real model that was killed before now loads without a switch and answers. No default changes for the three formats before the PC check BML-PC-4.

## How to reproduce

cargo test -p nexus-ollama --locked; cargo test -p nexus-runtime --locked --lib --test bml12_copy_over_memory --test bml1_default_q2k --test direct_load --test kquant_native; NEXUS_BIG_COPY_MODEL=<DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M.gguf> cargo test --release -p nexus-runtime --test bml12_copy_over_memory a_real_model -- --nocapture (needs a computer whose memory is smaller than about 17 GiB, or max_transcoded_mb below the copy); NEXUS_LOWBIT_MODEL=<file.gguf> cargo test --release -p nexus-runtime --test bml1_lowbit_native -- --nocapture; python3 -I logs/ab_script.py.txt <nexus-runtime> <models dir> out.jsonl 2 <model>:<setting>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/ab-three-formats.jsonl`: log of the run
- `logs/logs/ab-three-formats.log`: log of the run
- `logs/logs/ab_script.py.txt`: log of the run
- `logs/logs/bml12-copy-against-in-place.jsonl`: log of the run
- `logs/logs/bml12-real-model.log`: log of the run
- `logs/logs/clippy-workspace-1.log`: log of the run
- `logs/logs/clippy-workspace-2.log`: log of the run
- `logs/logs/copy_script.py.txt`: log of the run
- `logs/logs/real-IQ2_M.log`: log of the run
- `logs/logs/real-IQ4_XS.log`: log of the run
- `logs/logs/real-Q3_K_M.log`: log of the run
- `logs/logs/real-exits.log`: log of the run
- `logs/logs/site-check.log`: log of the run
- `logs/logs/tests-nexus-ollama.log`: log of the run
- `logs/logs/tests-nexus-runtime-2.log`: log of the run
- `logs/logs/tests-nexus-runtime.log`: log of the run
- `logs/logs/types-by-weight.log`: log of the run
- `logs/logs/ui-merged-tree.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_182840Z_runtime-bml_e58dae0`
