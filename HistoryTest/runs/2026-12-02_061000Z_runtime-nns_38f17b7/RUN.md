# 2026-12-02_061000Z_runtime-nns_38f17b7 — NNS-9 RAM-held expert fix: nns_moe and nexus-ollama tests pass

- **Date (UTC) / duration:** 2026-12-02T06:10:00Z / 90.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** 38f17b78 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Same regression test and the rest of nns_moe and nexus-ollama with the fix.

## How it was run

cargo test --release -p nexus-runtime --test nns_moe; cargo test --release -p nexus-ollama --lib.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nns_moe 7 passed (released_bytes 0 on RAM-held experts; weights intact afterwards); nexus-ollama lib 73 passed.

passed 80, failed 0, skipped not counted; duration 90.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `38f17b78` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ollama_lib.log`: log of the run
- `logs/ramfix_after.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_061000Z_runtime-nns_38f17b7`
