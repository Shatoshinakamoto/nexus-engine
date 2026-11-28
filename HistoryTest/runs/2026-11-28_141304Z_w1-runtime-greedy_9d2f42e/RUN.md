# 2026-11-28_141304Z_w1-runtime-greedy_9d2f42e — RR-W1 real greedy and chat parity vs transformers (SmolLM2 inst/base, Qwen2.5-0.5B)

- **Date (UTC) / duration:** 2026-11-28T14:13:04Z / 313.9 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Area / components under test:** w1-runtime-greedy (e2e test)
- **Machine:** cloud container

## What was tested and why

Compile three real safetensors models to .nexus (F16) and compare prompt token ids, 24 greedy tokens x 4 prompts and the chat-template prompt and reply with a pinned transformers 5.24.1 / torch 2.15.0 reference (fixtures/greedy_reference.json).

## How it was run

scripts/real/fetch_models.py fetch; nexus-ollama compile --policy f16; nexus-runtime run --json --temp 0; model revisions are in scripts/real/models.lock.json.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 1 (tests); exit code 0; duration 313.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_REAL_MODELS=<dir> python3 -I tests/real/runtime/test_greedy_real.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_141304Z_w1-runtime-greedy_9d2f42e`
