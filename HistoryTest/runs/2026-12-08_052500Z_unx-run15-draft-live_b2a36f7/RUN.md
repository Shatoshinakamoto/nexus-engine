# 2026-12-08_052500Z_unx-run15-draft-live_b2a36f7 — UNX-RUN-15 draft model on real Qwen models (live HTTP)

- **Date (UTC) / duration:** 2026-12-08T05:25:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b2a36f739824908cff87ec0782aaa898ccfb57af / not recorded
- **Area / components under test:** unx-run15-draft-live (e2e test)
- **Machine:** cloud container

## What was tested and why

POST/GET /v1/nexus/adapters/draft on a real server: Qwen2.5-0.5B-Instruct target with Qwen2.5-Coder-0.5B-Instruct draft (.nexus Q8_0, same tokenizer); answers with and without the draft; refusals and the management guard.

## How it was run

python3 -I tests/real/production/live_draft_model.py --bin target/release/nexus-runtime --models-dir <tmp models> --target qwen-0.5b --draft qwen-coder-0.5b (release build of this commit's code, cloud 4 vCPU, max_tokens 48, temperature 0).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15/15 checks. Answers byte-identical plain / drafted / after detach for 3 prompts; 21 rounds, 82 drafts proposed, 61 accepted (74%); refusals: self-draft 422, unknown 422, traversal name 422, no token 401 (POST and GET), unknown field 422. Timing informative only (equal-size draft): plain 1.69/1.86/0.44 s, drafted 1.76/2.87/0.76 s.

passed 15, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Draft attaches without reload, is used, and never changes an answer; the first run's DM-014 found the GET unguarded, fixed before this run.

## How to reproduce

python3 -I tests/real/production/live_draft_model.py --bin target/release/nexus-runtime --models-dir DIR --target qwen-0.5b --draft qwen-coder-0.5b

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_052500Z_unx-run15-draft-live_b2a36f7`
