# 2026-12-01_154742Z_site_4dd58e5 — Example web apps and a live API panel against a real NEXUS runtime (Chromium)

- **Date (UTC) / duration:** 2026-12-01T15:47:42Z / 36.9 s
- **Requested by / task or thread:** Rebuild the public NEXUS website
- **Commit / branch / PR:** 4dd58e5d20ab602905ed5b6882ffa31873ca018d / claude/project-thread-b7tykl
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The five example web apps in site/examples/apps (hello, chat-stream, mid-prompt-inject, semantic-search, sweep) and the first live panel of tutorials/first-chat.html, driven in headless Chromium against a real nexus-runtime release build serving Qwen2.5 0.5B Instruct q4_k_m from GGUF (direct loading). Checks each app reaches its success state and that no console error or CSP violation occurs.

## How it was run

nexus-runtime built with cargo build --release -p nexus-runtime; started with NEXUS_DIRECT_LOAD=1 serve --models-dir <models>/qwen2.5-0.5b-instruct-gguf on 127.0.0.1:11436; site served by node site/tools/serve.mjs --port 8765 (production headers); then node site/tools/test-examples.cjs <shots> --model qwen2.5-0.5b-instruct-q4_k_m. 4-core cloud CPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 36.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Same three steps; models from scripts/real/fetch_models.py or any GGUF chat model (pass --model).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/e2e/app-chat-stream.png`: other evidence
- `artifacts/e2e/app-hello.png`: other evidence
- `artifacts/e2e/app-inject.png`: other evidence
- `artifacts/e2e/app-search.png`: other evidence
- `artifacts/e2e/app-sweep.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_154742Z_site_4dd58e5`
