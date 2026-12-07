# 2026-12-07_234237Z_qa03-conformance_b435a91 — UNX-QA-03 conformance with FIM suffix (Qwen2.5-Coder-0.5B for fill-in-middle)

- **Date (UTC) / duration:** 2026-12-07T23:42:37Z / 5.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b435a9169f9c32883bb3c49aec549de3a089aacd / not recorded
- **Area / components under test:** qa03-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

All conformance suites live against nexus-runtime b435a916: qwen-0.5b (Qwen2.5-0.5B-Instruct Q8_0) chat/code/reasoning/tools, minilm embeddings/rerank, qwen-coder-0.5b (Qwen2.5-Coder-0.5B-Instruct Q8_0, HF rev ebb20151, sha256 e1a77721...44d1) fill-in-middle via the OpenAI suffix field

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b435a9169f9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_234237Z_qa03-conformance_b435a91`
