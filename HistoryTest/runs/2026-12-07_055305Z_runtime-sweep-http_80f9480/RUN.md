# 2026-12-07_055305Z_runtime-sweep-http_80f9480 — Sweep HTTP bench on Gemma 4 E2B, stopped after 2 questions: the chat prompt made it reason out loud

- **Date (UTC) / duration:** 2026-12-07T05:53:05Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 80f9480d0538c3cde388526b835ebe274e69edfa / not recorded
- **Area / components under test:** runtime-sweep-http (bench test)
- **Machine:** cloud container

## What was tested and why

until_ranked_k4 and until_ranked_doubling on the real-docs corpus through POST /v1/nexus/sweep/run, Gemma 4 E2B direct-load GGUF, with the parser fix (80f9480) but the old Gemma 4 chat prompt (empty thought channel).

## How it was run

nexus-runtime serve on 127.0.0.1; tests/real/runtime/sweep_bench_http.py --configs until_ranked_k4,until_ranked_doubling; stopped by hand after 2 questions (about 40 min).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

q1: answered '1500 ms' after 3 cycles (equivalent to the expected 1.5 s, but the fixture did not list it yet). q2: exhausted, 6 cycles. 7 of 9 cycles 'unparsed', each using the whole 160-token reply budget.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Root cause: the runtime opened Gemma 4 replies with an empty thought channel that the GGUF's own template (canonical 2026-07-09) does not write; E2B then wrote plain-text reasoning and ran out of reply tokens before ANSWER. Fixed in e158430 (reply opened as the template writes it); the bench was re-run after it.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `80f9480d0538` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench-e2b-stopped.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_055305Z_runtime-sweep-http_80f9480`
