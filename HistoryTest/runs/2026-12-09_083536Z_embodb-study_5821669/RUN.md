# 2026-12-09_083536Z_embodb-study_5821669 — EMB-17 fact vault study: blind form filling with Qwen2.5-Coder-1.5B Q4_K_M (nexus-runtime serve)

- **Date (UTC) / duration:** 2026-12-09T08:35:36Z / 86.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5821669120e77c1515c4b0630b689494b7c722e0 / not recorded
- **Area / components under test:** embodb-study (eval test)
- **Machine:** cloud container

## What was tested and why

Does a model that sees only vault field names fill 12 everyday forms correctly via {vault:name} handles, with zero values in its output, versus pasting facts into the prompt?

## How it was run

scripts/research/emb17_vault_study.py against nexus-runtime serve (loopback, model coder = Qwen2.5-Coder-1.5B-Instruct Q4_K_M), temperature 0; made-up random test values passed to vault-put on stdin; vault-scan over the transcript

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 86.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5821669120e7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/emb17_run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_083536Z_embodb-study_5821669`
