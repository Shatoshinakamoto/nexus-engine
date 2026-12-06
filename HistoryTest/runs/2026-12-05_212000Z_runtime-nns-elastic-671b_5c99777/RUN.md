# 2026-12-05_212000Z_runtime-nns-elastic-671b_5c99777 — DeepSeek 671B first token with the faster Q2A kernel, cold start off vs on

- **Date (UTC) / duration:** 2026-12-05T21:20:00Z / 1400.0 s
- **Requested by / task or thread:** NNS-9 part 3
- **Commit / branch / PR:** 5c997777730b56ab07bf998cf9afd957b96472b0 / main
- **Area / components under test:** runtime-nns-elastic-671b (eval test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the faster 2-bit kernel and opt-in sidecar cold start cut the 671B first-token delay seen on 2026-12-02 (run c: 236.6 s first token, ~0.062 tok/s, ~66 GB read).

## How it was run

Remote Control on the owner's PC, release build of main 5c997777 on A:, run-all-5c99777.ps1 (copy of run-all.ps1). Same prompt, --chat, 8-token limit, greedy, token-by-token prefill, 40 GB private / 1500 s limits, sidecar A:\nexus-tests\nns9-sidecar\ds671b.q2a. d: budget=8 + sidecar; e: d plus NEXUS_NNS_ELASTIC_COLD_START=1. NEXUS_* cleared between steps. CPU only.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

d: first token 381.6 s, total 576.1 s, decode ~0.034 tok/s, ~239 GB read, peak WS 66.7 GB, private 2.32 GB. e: first token 339.7 s, total 782.5 s, decode ~0.014 tok/s, ~228 GB read, peak WS 66.8 GB. Both answered ' The capital of France is Paris.' Cold start: first token -42 s, decode 2.4x slower.

passed 2, failed 0, skipped not counted; duration 1400.0 s.

## Failures and analysis

Not comparable with 2026-12-02: a nexus-ollama process held ~16.5 GB private and committed memory at start was 51/58 GB vs 25 GB, so both runs read ~3.5x more from disk than run c. Elastic counters are not printed by the CLI.

## Verdict: partial

No reason recorded.

## How to reproduce

On the PC: A:\nexus-tests\nns9-sidecar\results\run-all-5c99777.ps1 with the 5c997777 build, after stopping other memory-heavy processes.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_212000Z_runtime-nns-elastic-671b_5c99777`
