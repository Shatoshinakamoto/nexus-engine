# 2026-12-13_001007Z_codegraph-nti6_8188d3d — NTI-6 code-graph study: grep/read vs EMB-3 (before/after callers) vs TokenSave 7.19.1 vs Serena 2.1.0

- **Date (UTC) / duration:** 2026-12-13T00:10:07Z / 11.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8188d3d69e35a41398464c595e0546faaab6d9b2 / not recorded
- **Area / components under test:** codegraph-nti6 (eval test)
- **Machine:** cloud container

## What was tested and why

Tokens and tool calls to answer code-navigation questions (definition, type, callers, outline, route) with each tool; scripted agent policy per arm, no model in the loop.

## How it was run

scripts/research/nti6_codegraph_study.py on copies of crates/nexus-router9/src (12 design questions) and crates/nexus-airlock/src (6 held-out questions, written after the EMB-3 change). Tokens = chars/4 of tool output. Third-party tools telemetry off (TOKENSAVE_TELEMETRY=off, upload counter disabled, DO_NOT_TRACK=1, Serena dashboard off); Serena uses rust-analyzer 1.97.0. EMB-3 before the change: results/emb3-before-change-design.jsonl (same harness, old binary).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8188d3d69e35` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/emb3-before-change-design.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tokensave-map.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_001007Z_codegraph-nti6_8188d3d`
