# 2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0 — Gemma 4 E2B prefill A/B through the sweep route with the Q4_0 multi-input kernel

- **Date (UTC) / duration:** 2026-12-07T08:56:54Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cfd17d0da4abe4fe5202303b64dfc42ba9374f38 / not recorded
- **Area / components under test:** runtime-gemma4-batched (bench test)
- **Machine:** cloud container

## What was tested and why

One ranked sweep cycle (4 real-doc slices, 1,999 prompt tokens, 16 reply tokens) through POST /v1/nexus/sweep/run on Gemma 4 E2B (Q4_0), NEXUS_BATCHED_FORWARD=0 (token by token) vs default (batched + Q4_0 multi-input kernel), two calls each; the first call includes the model load.

## How it was run

prefill_ab.sh (artifact): nexus-runtime serve on 127.0.0.1:11498 per mode, then python urllib POSTs. Run directly (not under history_test run) after a container restart stopped the first attempt; archived with add.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

token: 549.3 s (incl. load), 361.0 s; batched: 152.7 s (incl. load), 144.0 s. Steady state 2.5x faster in this run (361 -> 144 s); against the token-path times of run 080600Z on the previous container (300-308 s) it is 2.1x. Same reply ('8', ungrounded at 16 reply tokens) in both modes.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `cfd17d0da4ab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/prefill_ab.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ab2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0`
