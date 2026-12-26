# 2026-12-22_153300Z_runtime-bml_c75a02b — BML-PC-3 tried once in the cloud: every step of the PC check runs, in a short form

- **Date (UTC) / duration:** 2026-12-22T15:33:00Z / 8800.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** c75a02b408aa437f1f6bffe0db3942e27ae7952e / claude/project-thread-37a4f5
- **Area / components under test:** runtime-bml (eval test)
- **Machine:** cloud container

## What was tested and why

The PC check BML-PC-3 compares three ways to store the memory of a conversation (f32, f16, int8c) on DeepSeek-Coder-V2-Lite. Before the PC spends hours on it, every step was run once here in a short form, to find mistakes in the steps themselves: loading the model, one needle case (a fact hidden in the middle of 1,993 tokens), one LiveCodeBench problem, the grading in the sandbox, the comparison, and the closeness tool.

## How it was run

One fresh server per setting, greedy, one after the other, with NEXUS_KQUANT_NATIVE=1 and NEXUS_BATCHED_FORWARD=1 (the same bits as without it). Needle check with one context length and one depth, LiveCodeBench problem 3704 with 256 tokens, bsl16_kv_fidelity with 512 + 16 tokens. Other builds ran on the machine at the same time.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Six checks: three needle cases, the comparison, the grading, the closeness tool. All three settings found the needle. Memory of that case: f32 119.1 MiB, f16 59.8 MiB (50.2 %), int8c 32.5 MiB (27.3 %); compare says PASS. Next-token distribution against f32: mean KL 0.000006 (f16) and 0.000396 (int8c), the same top token in 16 of 16 steps. LiveCodeBench: the three answers are the same text, cut at 256 tokens before a code block was complete, so the grader marks all three as not solved. Peak memory 11.42, 11.34 and 11.31 GB. The text of step 4 is long enough for 8,192 + 2,048 tokens.

passed 6, failed 0, skipped 0; duration 8800.0 s.

## Failures and analysis

None in the steps. The LiveCodeBench answer was cut by the short limit of 256 tokens, on purpose; the real check uses 768.

## Verdict: pass

Every command of the PC steps works and the numbers have the expected size. One case per setting is far too little for the pass bar, so this says nothing about whether f16 or int8c lose facts. The times are not comparable, because builds ran beside it.

## How to reproduce

docs/research/tpu-big-model-lessons.md, BML-PC-3 steps, with --context-tokens 2000 --depths 50, one problem, --max-tokens 256 and bsl16_kv_fidelity ... 512 16; logs/trial2.sh.txt is the script that ran

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/build.log`: log of the run
- `logs/logs/compare.log`: log of the run
- `logs/logs/fidelity_short.txt`: log of the run
- `logs/logs/grade/f16.results.jsonl`: log of the run
- `logs/logs/grade/f32.results.jsonl`: log of the run
- `logs/logs/grade/int8c.results.jsonl`: log of the run
- `logs/logs/lcb_f16.log`: log of the run
- `logs/logs/lcb_f16.samples.jsonl`: log of the run
- `logs/logs/lcb_f32.log`: log of the run
- `logs/logs/lcb_f32.samples.jsonl`: log of the run
- `logs/logs/lcb_int8c.log`: log of the run
- `logs/logs/lcb_int8c.samples.jsonl`: log of the run
- `logs/logs/lcb_select.log`: log of the run
- `logs/logs/needle_f16.json`: log of the run
- `logs/logs/needle_f16.log`: log of the run
- `logs/logs/needle_f32.json`: log of the run
- `logs/logs/needle_f32.log`: log of the run
- `logs/logs/needle_int8c.json`: log of the run
- `logs/logs/needle_int8c.log`: log of the run
- `logs/logs/peak.txt`: log of the run
- `logs/logs/serve_f16.err.log`: log of the run
- `logs/logs/serve_f16.out.log`: log of the run
- `logs/logs/serve_f32.err.log`: log of the run
- `logs/logs/serve_f32.out.log`: log of the run
- `logs/logs/serve_int8c.err.log`: log of the run
- `logs/logs/serve_int8c.out.log`: log of the run
- `logs/logs/text.log`: log of the run
- `logs/logs/text_tokens.log`: log of the run
- `logs/logs/trial2.log`: log of the run
- `logs/logs/trial2.sh.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153300Z_runtime-bml_c75a02b`
