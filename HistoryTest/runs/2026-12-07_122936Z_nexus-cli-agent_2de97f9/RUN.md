# 2026-12-07_122936Z_nexus-cli-agent_2de97f9 — CLI-2 nexus agent real run, Qwen2.5-Coder 7B, three modes

- **Date (UTC) / duration:** 2026-12-07T12:29:36Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-2)
- **Commit / branch / PR:** 2de97f9a98faaf78d25765c376d30d968b1a9a35 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

Plan acceptance for CLI-2: the nexus terminal agent edits a file and runs the test in a sample repo with a local model, in auto-edit, ask and plan modes.

## How it was run

scripts in artifacts: run.sh builds a 2-file Python repo with a one-line median bug; agdrive.py runs nexus on a pseudo-terminal and answers y to each question. nexus-runtime serve on loopback with the 7B Q4_K_M GGUF, --warm, --check python3 test_stats.py, max 10 steps. Unit tests at the same commit: cargo test -p claude-rust-core --lib -- agent_cli work_loop: 14 passed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

auto-edit: fixed median (return (s[mid - 1] + s[mid]) / 2), ran the test, check passed, 5 steps, 173 s, 1 question. ask: same fix, 6 steps, 198 s, 2 questions (write + run). plan: 4 TODO plan items, DONE, no files changed, 131 s.

passed 3, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

/tmp path: run.sh <nexus bin> http://127.0.0.1:PORT qwen2.5-coder-7b-instruct-q4_k_m OUTDIR

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/agdrive.py`: other evidence
- `artifacts/run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ask.log.txt`: log of the run
- `logs/auto-edit.log.txt`: log of the run
- `logs/plan.log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ask.diff`: result file
- `results/auto-edit.diff`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_122936Z_nexus-cli-agent_2de97f9`
