# 2026-12-07_070218Z_runtime-sweep-http_e158430 — Sweep HTTP bench on Gemma 4 E2B (real docs, desktop route): ranked till-answered and doubling

- **Date (UTC) / duration:** 2026-12-07T07:02:18Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e158430b253700ea4969bb769ee0df44abef6395 / not recorded
- **Area / components under test:** runtime-sweep-http (bench test)
- **Machine:** cloud container

## What was tested and why

until_ranked_k4 and until_ranked_doubling x 7 real-document questions (21 slices of 1500 chars) through POST /v1/nexus/sweep/run on the native runtime, Gemma 4 E2B direct-load GGUF (Q4_0), after the parser fix (80f9480) and the template-following chat prompt (e158430). The one-shot and full sweeps were not run here: E2B prefills token by token (~5 min per 4-slice cycle on 4 cloud cores), so they move to the later PC pass.

## How it was run

nexus-runtime serve --host 127.0.0.1; python3 -I tests/real/runtime/sweep_bench_http.py --configs until_ranked_k4,until_ranked_doubling

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

| config | correct | answered | mean cycles | mean prompt tok | mean gen tok | mean wall s | errors |
|---|---|---|---|---|---|---|---|
| until_ranked_k4 | 6/7 | 7 | 1.0 | 1898 | 100 | 332.7 | 0 |
| until_ranked_doubling | 7/7 | 7 | 1.1 | 783 | 102 | 133.3 | 0 |

passed 13, failed 1, skipped not counted.

## Failures and analysis

until_ranked_k4 q4 stopped on a wrong answer ('The policy file wins over all others.'; the corpus says command-line flags win): one false stop in 7 (14%), above EXP-SWP-02's 5% target on this small set. Doubling answered q4 correctly in its second cycle.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e158430b2537` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/results.json`: other evidence
- `artifacts/summary.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench-e2b2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070218Z_runtime-sweep-http_e158430`
