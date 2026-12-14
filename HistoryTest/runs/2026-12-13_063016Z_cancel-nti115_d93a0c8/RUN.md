# 2026-12-13_063016Z_cancel-nti115_d93a0c8 — NTI-115 stop on disconnect + prefill speed gate

- **Date (UTC) / duration:** 2026-12-13T06:30:16Z / not recorded
- **Requested by / task or thread:** NTI-115 (thread Run tool, router and client studies)
- **Commit / branch / PR:** d93a0c83 / not recorded
- **Area / components under test:** cancel-nti115 (bench test)
- **Machine:** cloud container

## What was tested and why

Does nexus-runtime stop prefill/decode when the client disconnects, for every request kind, and how fast is prefill on 4 cloud cores (NTI-115).

## How it was run

Release nexus-runtime serve on 127.0.0.1:11500 (NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1). scripts/research/nti115_cancel_gate.py: prefill = max_tokens 1 requests with unique filler prompts; per kind, send a ~1,650-token request on a raw socket, hard-close after 4 s, read the runtime's CPU time from /proc until it is idle (<10% of a core over 0.5 s). Models: Qwen2.5-Coder-1.5B-Instruct Q4_K_M (gate.json = first build, 6 kinds; gate2.json = final build, 9 kinds incl. Ollama routes) and Qwen2.5-Coder-7B-Instruct Q4_K_M (gate7b.json, 3 kinds, 800-word prompts, limit 15 s, first build).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1.5B final build: prefill 58.6 / 54.5 / 51.1 tok/s at 217 / 695 / 1,339 prompt tokens; all 9 kinds (stream, plain, tools-stream, tools-plain, completions, decode-plain, ollama-chat-stream, ollama-chat, ollama-generate) idle within 1.0 s of the drop (0.1-3.1 CPU-s after); /health counter 0 -> 9; still serving. 7B: prefill 11.6 / 9.0 tok/s at 211 / 692 tokens; stream/plain/tools-plain idle in 5.0 / 4.0 / 3.0 s; counter 0 -> 3. An uninterrupted 1,650-token prompt needs ~30 s more of 4-core work on the 1.5B, so each drop saves about that.

passed 18, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cargo build --release -p nexus-runtime --bin nexus-runtime; NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1 ./target/release/nexus-runtime serve --models-dir <dir with the GGUF> --port 11500 & python3 -I scripts/research/nti115_cancel_gate.py --pid <pid> --model <id> --report out.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nti115_cancel_gate.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate.log`: log of the run
- `logs/gate2.log`: log of the run
- `logs/gate7b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/gate2.json`: result file
- `results/gate7b.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_063016Z_cancel-nti115_d93a0c8`
