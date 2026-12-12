# 2026-12-12_234229Z_command-risk_b65522e — NTI-95 clean-tree check: GEVA-560 replay in scratch trees

- **Date (UTC) / duration:** 2026-12-12T23:42:29Z / 2.8 s
- **Requested by / task or thread:** Claude (NTI-95 thread)
- **Commit / branch / PR:** b65522eee4f4963e069338d6ffa79b3dcff42e89 (plus uncommitted changes) / not recorded
- **Area / components under test:** command-risk (eval test)
- **Machine:** cloud container

## What was tested and why

Replays gstack GEVA-560 (50 destructive, 51 near-twins; fixture sha pinned, read as data) and every HistoryTest command through command_risk/command_risk_in with the new git_index clean-tree check. NTI-95 gate set before the run: near-twins flagged with folder known < 12 of 51 (NTI-85: 12), 50/50 destructive stopped under Bypass and by the agent, 0 everyday argument lists flagged with folder known.

## How it was run

python3 -I scripts/research/nti81_command_risk_gate.py (scratch git trees with aged mtimes, empty HOME, no system config) -> cargo test claude-rust-core --test nti81_command_risk_gate -- --ignored gate_replay

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti81_command_risk_gate.py --gstack <gstack checkout at 2359c02> --repo . --repo ../P2P-AI --repo ../P2P-AI-IDE --out <new dir>

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/gate/gstack_rows.jsonl`: other evidence
- `artifacts/gate/history_cases.jsonl`: other evidence
- `artifacts/gate/history_flagged.jsonl`: other evidence
- `artifacts/gate/history_flagged_in_folder.jsonl`: other evidence
- `artifacts/gate/report.jsonl`: other evidence
- `artifacts/gate/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_234229Z_command-risk_b65522e`
