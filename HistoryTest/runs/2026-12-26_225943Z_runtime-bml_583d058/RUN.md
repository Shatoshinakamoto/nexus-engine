# 2026-12-26_225943Z_runtime-bml_583d058 — BML-3: grouped checking of drafts on a mixture-of-experts model larger than the memory limit

- **Date (UTC) / duration:** 2026-12-26T22:59:43Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 583d058c482ab5c2701e1cc6c03b614c023ebf18 / PR 614
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

Whether NEXUS_BATCHED_VERIFY=1 makes prompt-lookup drafting faster on a model over half of the memory, and gives the same tokens.

## How it was run

Release nexus-runtime run --chat, DeepSeek-Coder-V2-Lite Q4_K_M in place (NEXUS_KQUANT_NATIVE=1), memory group of 6 GiB, 4 processor threads, 64 new tokens of a task that repeats a log. Two rounds in alternating order, first with the default draft length, then with NEXUS_SPEC_DRAFT=4 (run.py in the logs was edited between the two).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Default draft length (about 10 drafts a round, longer than the windows the switch touches): plain 0.82 and 0.83 tok/s, drafting 0.66 and 0.67, drafting with the switch 0.63 and 0.63. Draft length 4: drafting 0.73 and 0.78 tok/s, with the switch 0.80 and 0.80; plain in the first series 0.82 and 0.83. All runs gave the same 64 tokens.

passed 10, failed 0, skipped 0.

## Failures and analysis

None. A first try without --chat ended after one token and was thrown away.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 -I run.py <memory group folder> <nexus-runtime> <model.gguf>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec5/draft-4.log`: log of the run
- `logs/rec5/draft-default.log`: log of the run
- `logs/rec5/run.py.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225943Z_runtime-bml_583d058`
