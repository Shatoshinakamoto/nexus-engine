# 2026-12-07_081318Z_runtime-latency_f2a6568 — nexus-runtime full suite: server-side default prefix cache (LC-40, second build)

- **Date (UTC) / duration:** 2026-12-07T08:13:18Z / 451.9 s
- **Requested by / task or thread:** Find latency improvements (LC-40)
- **Commit / branch / PR:** f2a65688ae0766e274d57ef9b7f7e344f521264f (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Second build after the first suite run (075346Z, 6 failures) showed the engine-wide default changed tests about KV formats, tight batching budgets and session resume. The default now lives in the HTTP server only (not with batching, not in p2p-ai), a KV format switch drops cached pages, and a pre-existing folder race in lat_prefill_logits is fixed.

## How it was run

cargo test --release -p nexus-runtime --no-fail-fast, NEXUS_GROWTH_MIN_FREE_GIB=1 (cloud disk floor)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1330, failed 2, skipped 8 (tests); exit code 101; duration 451.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `f2a65688ae07` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_081318Z_runtime-latency_f2a6568`
