# 2026-11-28_134856Z_w4-proxy-gateway-cli_3534a17 — W4 real runtime, gateway, CLI and P2P suite (54 tests)

- **Date (UTC) / duration:** 2026-11-28T13:48:56Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** 3534a176552db75ff696193fcfe923031f14b03f / claude/project-thread-lxmm9h
- **Area / components under test:** w4-proxy-gateway-cli (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy in front of a real nexus-runtime serving compiled SmolLM2; MCP gateway with the official reference filesystem and memory servers; airlock boundary, workflows, offline mode, P2P-AI profile, every CLI command and documented flag.

## How it was run

NEXUS_REF_MCP=<dir> python3 -I -m unittest discover -s tests/e2e/real_w4 -v. No mock mode, no mock_output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

54 tests: 52 pass, 2 expected failures (known gaps RRB-W4-01 /api/embed, RRB-W4-02 /api/ps). Runtime direct vs proxy numbers are in the benchmark run.

passed 52, failed 0, skipped 0.

## Failures and analysis

Expected failures are product gaps: the runtime serves /v1/embeddings but not /api/embed; no /api/ps, so the proxy answers 502.

## Verdict: partial

All checks pass; two documented routes do not work against the real runtime.

## How to reproduce

see how; needs target/release built, models via scripts/real/fetch_models.py fetch smollm2-135m-instruct tiny-llama-260k

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-w4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_134856Z_w4-proxy-gateway-cli_3534a17`
