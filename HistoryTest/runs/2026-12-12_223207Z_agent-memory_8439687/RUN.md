# 2026-12-12_223207Z_agent-memory_8439687 — NTI-58 gate: Agency workflow-with-memory against nexus-catdb mcp (official MCP Python SDK 2.3.0)

- **Date (UTC) / duration:** 2026-12-12T22:32:07Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8439687ef26fe91d9c4012ce5e3f52f98b2e6593 / not recorded
- **Area / components under test:** agent-memory (eval test)
- **Machine:** cloud container

## What was tested and why

Every memory operation of third_party/agency-agents/examples/workflow-with-memory.md (7 steps + rollback after a failed check), across four server processes, plus a planted secret and a read-only server

## How it was run

python3 -I scripts/research/nti58_memory_gate.py with the debug nexus-catdb binary

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-catdb --bins && mkdir -p /tmp/w && python3 -I scripts/research/nti58_memory_gate.py --catdb target/debug/nexus-catdb --work /tmp/w --out /tmp/gate.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_223207Z_agent-memory_8439687`
