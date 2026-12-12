# 2026-12-12_133759Z_twil-thinking_6239385 — TwIL-8B answers with its reasoning after the TWL-4b template fix

- **Date (UTC) / duration:** 2026-12-12T13:37:59Z / 67.0 s
- **Requested by / task or thread:** Design the new database LLM architecture (BUILD-6a)
- **Commit / branch / PR:** 6239385f / not recorded
- **Area / components under test:** twil-thinking (manual test)
- **Machine:** cloud container

## What was tested and why

Check that TwIL-8B, run natively with --chat, now starts its answer with reasoning. Before TWL-4b (commit 4eedb61f) NEXUS left out the template's '<think>\n' generation prefix, so TwIL answered with thinking off; LiveCodeBench runs of TwIL need thinking on.

## How it was run

Release build of nexus-runtime at 6239385f; model TwIL-8B-Q4_K_M-verbose.gguf (sha256 5646abbb...e64ef0, webAI Non-Commercial 1.0, weights not committed); prompt 'What is 17 * 23? Answer briefly.' with --chat, --temp 0, --max-tokens 96, --json; 4 vCPU cloud box.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

96 tokens in 67.1 s (1.43 tok/s, TTFT 12.5 s, 26 prompt tokens). The answer starts 'We need to compute 17 * 23.' and works it out two ways before concluding 391: the model is reasoning, as its template intends with thinking on. Generation stopped at the 96-token cap (finish_reason length) before the closing think tag, as expected for a short cap.

passed 1, failed 0, skipped not counted; duration 67.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

target/release/nexus-runtime run --chat --prompt 'What is 17 * 23? Answer briefly.' --max-tokens 96 --temp 0 --json <TwIL GGUF>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/stderr.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133759Z_twil-thinking_6239385`
