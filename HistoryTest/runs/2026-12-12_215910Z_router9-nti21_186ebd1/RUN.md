# 2026-12-12_215910Z_router9-nti21_186ebd1 — NTI-21 router9 rate-limit cooldown gate (+ NTI-28 output cap unit test)

- **Date (UTC) / duration:** 2026-12-12T21:59:10Z / 3.1 s
- **Requested by / task or thread:** thread: Run tool, router and client studies
- **Commit / branch / PR:** 186ebd10094cde3359b63aaf76502d8ed7b4a032 / not recorded
- **Area / components under test:** router9-nti21 (integration test)
- **Machine:** cloud container

## What was tested and why

NTI-21 build gate: a combo member that answers HTTP 429 must be cooled down for Retry-After so the next requests go straight to the fallback member. Baseline = same router with cooldown off (identical to router9 before NTI-21). Also runs the whole nexus-router9 test suite (incl. NTI-28 max_output_tokens trim test).

## How it was run

cargo test -p nexus-router9 -- --nocapture. Gate test tests/nti21_cooldown.rs: two loopback upstreams in OpenAI streaming format (limited: always 429 Retry-After 2; healthy: answers), fallback combo [limited, healthy], 20 non-streaming client requests per arm.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gate: baseline (cooldown off) 20/20 requests ok, limited upstream hit 20 times; with cooldown 20/20 ok, limited upstream hit 1 time (95% fewer wasted upstream calls). Cooldown ends after Retry-After (next request served by the recovered member). A cooled member is still tried when it is the only one left. Whole crate suite passes.

passed 37, failed 0, skipped 0 (tests); exit code 0; duration 3.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-router9 --test nti21_cooldown -- --nocapture (look for NTI21_GATE / NTI21_BASELINE lines)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215910Z_router9-nti21_186ebd1`
