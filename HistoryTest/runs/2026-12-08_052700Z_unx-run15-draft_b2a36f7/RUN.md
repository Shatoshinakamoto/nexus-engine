# 2026-12-08_052700Z_unx-run15-draft_b2a36f7 — UNX-RUN-15 draft-model role: engine tests

- **Date (UTC) / duration:** 2026-12-08T05:27:00Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b2a36f739824908cff87ec0782aaa898ccfb57af / not recorded
- **Area / components under test:** unx-run15-draft (integration test)
- **Machine:** cloud container

## What was tested and why

Attaching a same-vocabulary draft model to a loaded engine without reload; greedy output must equal plain decoding for an identical and a differing (ternary) draft; self-drafts and chains refused.

## How it was run

cargo test -p nexus-runtime --test draft_model_speculation -- --nocapture; --lib; --test runtime_integration serving_session (cloud 4 vCPU, synthetic transformer).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

draft_model_speculation 3/3 (identical draft: every draft accepted, same tokens; ternary draft 5/72 accepted, same tokens); lib 1108 passed 5 ignored; serving_session 10/10.

passed 1121, failed 0, skipped 5.

## Failures and analysis

None recorded.

## Verdict: pass

Lossless draft-verify holds for matching and non-matching drafts; existing speculation tests unchanged.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 cargo test -p nexus-runtime --test draft_model_speculation

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_052700Z_unx-run15-draft_b2a36f7`
