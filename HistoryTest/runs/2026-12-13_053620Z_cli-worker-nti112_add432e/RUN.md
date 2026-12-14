# 2026-12-13_053620Z_cli-worker-nti112_add432e — NTI-112 gate: CLI workers run end to end through the Develop board actions with tokens recorded

- **Date (UTC) / duration:** 2026-12-13T05:36:20Z / not recorded
- **Requested by / task or thread:** NTI-112
- **Commit / branch / PR:** add432eb67cebe789cb122892b637f2aafe06f7e / not recorded
- **Area / components under test:** cli-worker-nti112 (e2e test)
- **Machine:** cloud container

## What was tested and why

Gate of plan row NTI-112: a Develop board item handed to a real coding CLI through develop.act cliWorkerRun (the card's action) runs end to end, sandboxed, with tokens recorded on the board.

## How it was run

claude-rust test bridge::tests::cli_worker_real_flow (ignored; NEXUS_REAL_CLI_WORKER=1). Project: greet.py + a failing unittest; approved check 'python3 -m unittest -q test_greet' linked to the item. Runtime: nexus-runtime serve on 127.0.0.1:11500 (dialects on, clamp on), Qwen2.5-Coder 1.5B Q4_K_M or 7B Q4_K_M (one model loaded at a time). Tools from /opt/nti112-clients: Codex CLI 0.177.3, Qwen Code 0.29.10; short instructions on; bubblewrap sandbox. 4-core cloud box.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gate MET for Codex and Qwen Code: every run exited 0, the relay counted tokens and the note on the board records them (Codex+1.5B 2,071 tokens/1 call/68 s; Qwen Code+1.5B 6,162 tokens/2 calls (1 answer without usage numbers)/163 s; Codex+7B 1,899 tokens/1 call/266 s); each run added a subagent thread linked to the item. No model changed greet.py, so the approved check failed on the copy every time (model floor, not the worker shape). Qwen Code+7B did not answer within the 597 s test limit (about 6k prompt tokens on 4 cores).

passed 3, failed 1, skipped not counted.

## Failures and analysis

Qwen Code + 7B: stopped at the time limit (CPU prefill). No run produced an edit.

## Verdict: pass

No reason recorded.

## How to reproduce

Install bubblewrap and the CLIs outside /tmp (bwrap mounts a fresh /tmp), start the runtime with one model and both dialects, put the CLIs' bin folder on PATH, then: cd claude-rust && NEXUS_REAL_CLI_WORKER=1 NEXUS_REAL_CLI_WORKER_PRESET=codex NEXUS_REAL_CLI_WORKER_REPORT=out.json cargo test -p claude-rust-core --lib cli_worker_real_flow -- --ignored --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/codex-1.5b.json`: other evidence
- `artifacts/codex-7b.json`: other evidence
- `artifacts/qwen-1.5b.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_053620Z_cli-worker-nti112_add432e`
