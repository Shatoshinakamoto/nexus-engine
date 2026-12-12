# 2026-12-12_124403Z_twil-dbrt_3589a9e — TwIL-8B Q4_K_M runs natively on NEXUS (gguf-direct, CPU) and packs to .dbrt

- **Date (UTC) / duration:** 2026-12-12T12:44:03Z / not recorded
- **Requested by / task or thread:** thread: Design the new database LLM architecture (TWL-1, TWL-2)
- **Commit / branch / PR:** 3589a9e9 / not recorded
- **Area / components under test:** twil-dbrt (manual test)
- **Machine:** cloud container

## What was tested and why

TWL-1/TWL-2: does the downloaded TwIL-8B GGUF (GraniteForCausalLM) load and generate on the native NEXUS runtime, and can it be packed into the current .dbrt container.

## How it was run

nexus-runtime run --model TwIL-8B-Q4_K_M-verbose.gguf, chat prompt asking for a Python Fibonacci function, 48 tokens, temperature 0, JSON output; then nexus-runtime dbrt-pack to twil-8b-verbose.dbrt

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Coherent answer (Python Fibonacci function with docstring). 44 prompt tokens, 48 generated, TTFT 15.2 s, 1.46 tokens/s on 4 vCPU, mean top-1 probability 0.976, KV 29.8 MB. Loaded gguf-direct: 81 of 363 tensors used in place, 8,908 MiB transcoded into RAM. dbrt-pack took 2 min 01 s and wrote 9,344,401,408 bytes.

passed 2, failed 0, skipped not counted.

## Failures and analysis

Gap found (not a failure of this run): the output starts with an empty <think></think>. TwIL's chat template adds '<|im_start|>assistant\n<think>\n' when thinking is on (the default), and the NEXUS template renderer does not add that generation prefix, so the model skips thinking. The vendor's benchmark numbers were measured with thinking on, so LiveCodeBench comparisons need this fixed first (row TWL-4b).

## Verdict: pass

No reason recorded.

## How to reproduce

Download webAI/TwIL-8B-GGUF TwIL-8B-Q4_K_M-verbose.gguf (sha256 in environment.md), run the same command.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dbrt-pack.log`: log of the run
- `logs/gguf-run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gguf-run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124403Z_twil-dbrt_3589a9e`
