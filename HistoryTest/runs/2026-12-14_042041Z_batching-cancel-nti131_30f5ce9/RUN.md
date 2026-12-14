# 2026-12-14_042041Z_batching-cancel-nti131_30f5ce9 — NTI-131: stop-on-disconnect with continuous batching

- **Date (UTC) / duration:** 2026-12-14T04:20:41Z / 147.1 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 30f5ce92af8bf00dfd5e65a087bcdb1e7a89627a (plus uncommitted changes) / not recorded
- **Area / components under test:** batching-cancel-nti131 (integration test)
- **Machine:** cloud container

## What was tested and why

A dropped request in batching mode (NEXUS_BATCHING=1) must free its batch slot within one step; nti115_cancel_gate.py must pass with batching on. Before: the batched caller blocked in recv() while its prompt was prefilled and never asked the cancel probe until a token arrived.

## How it was run

Release nexus-runtime with NEXUS_BATCHING=1 NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1 on loopback, Qwen2.5-1.5B-Instruct Q4_K_M, all 9 request kinds of the NTI-115 gate (~1,650-token prompt, client hard-closes after 4 s, runtime CPU read from /proc until idle).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 147.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/research/nti131_batching_cancel_gate.sh <models-dir> qwen2.5-1.5b-instruct-q4_k_m out.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate2.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_042041Z_batching-cancel-nti131_30f5ce9`
