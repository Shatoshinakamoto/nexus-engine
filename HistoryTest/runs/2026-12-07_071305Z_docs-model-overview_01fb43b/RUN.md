# 2026-12-07_071305Z_docs-model-overview_01fb43b — DOC-12 model-written project overview on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)

- **Date (UTC) / duration:** 2026-12-07T07:13:05Z / 273.0 s
- **Requested by / task or thread:** DOC-12
- **Commit / branch / PR:** 01fb43bcc53eaf7c6a4bff7237e204faf4ad541b (plus uncommitted changes) / not recorded
- **Area / components under test:** docs-model-overview (eval test)
- **Machine:** cloud container

## What was tested and why

DOC-12: the prompt from 'nexus-develop docs summary --model-prompt' on nexus-engine (the same text the Develop Docs button sends) run through the native NEXUS runtime (no Ollama/llama.cpp). Checks: the overview uses only facts from the summary, stays under 180 words, plain sentences, no invented numbers.

## How it was run

nexus-runtime run gemma-4-E2B-it-Q4_0.gguf (sha256 8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52, apache-2.0) --chat --temp 0 --seed 7 --json. First try --max-tokens 400 (cut inside the answer after the model's reasoning, kept as doc12_out_400.json), then --max-tokens 1000. Prompt 1040 tokens.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1000-token run stopped by itself after 474 tokens (reasoning, then a 121-word answer after <channel|>). Every number in the answer matches the summary (372 pages, 80 features, 67 commands, 805 runs: 670 pass / 37 partial / 14 invalid / 84 fail, 351 security entries, 14 accepted risks, 11 drafts, 237 open, 1 deferred). One slip: it calls the Coordinator-panel unit-test run 'partial' while the summary lists it as fail. Did not list next roadmap items (the summary has none; it said so in its reasoning). TTFT 177 s, 1.74 tok/s. The 400-token try ran out of tokens mid-answer: the Docs button leaves the token budget to the chat settings.

passed not counted, failed not counted, skipped not counted; duration 273.0 s.

## Failures and analysis

none blocking; one mislabelled run verdict in the model text (that is why the chat is titled model-written)

## Verdict: pass

No reason recorded.

## How to reproduce

cd claude-rust && cargo build --bin nexus-develop && target/debug/nexus-develop docs summary --root=REPO --model-prompt > prompt.txt; nexus-runtime run MODEL --chat --prompt "$(cat prompt.txt)" --max-tokens 1000 --temp 0 --seed 7 --json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run_model.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/doc12_err.log`: log of the run
- `logs/doc12_err_400.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/diff.patch`: unified diff from the test project (input) to the finished project (output)
- `projects/input/doc12_prompt.txt`: test project as it was given to the test
- `projects/output/doc12_answer.md`: finished project after the run
- `projects/output/doc12_out.json`: finished project after the run
- `projects/output/doc12_out_400.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_071305Z_docs-model-overview_01fb43b`
