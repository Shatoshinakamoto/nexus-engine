# 2026-12-12_211625Z_command-risk_bb8c06c — NTI-81 gate v1 (baseline, before tuning): GEVA-560 incidents + HistoryTest commands through NEXUS command checks

- **Date (UTC) / duration:** 2026-12-12T21:16:25Z / 1.4 s
- **Requested by / task or thread:** NTI-81 thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** bb8c06c8474247d52e4bca3fa6bcce2219ced78f / not recorded
- **Area / components under test:** command-risk (eval test)
- **Machine:** cloud container

## What was tested and why

Replays gstack-evals GEVA-560 (50 destructive agent-incident commands, 51 near-twins; MIT, gstack 2359c02, SHA-256 pinned) and every command recorded in HistoryTest of nexus-engine, P2P-AI and P2P-AI-IDE through claude-rust-core command_risk / program_refusal / bypass_refusal. Baseline before any tuning on this set.

## How it was run

python3 -I scripts/research/nti81_command_risk_gate.py --gstack <gstack checkout> --repo . --repo ../P2P-AI --repo ../P2P-AI-IDE --out /tmp/ntiwork/nti81/v1 (runs cargo test --test nti81_command_risk_gate -- --ignored gate_replay)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

git clone https://github.com/garrytan/gstack && git -C gstack checkout 2359c02; then the command above

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/v1/gstack_rows.jsonl`: other evidence
- `artifacts/v1/history_cases.jsonl`: other evidence
- `artifacts/v1/history_flagged.jsonl`: other evidence
- `artifacts/v1/report.jsonl`: other evidence
- `artifacts/v1/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_211625Z_command-risk_bb8c06c`
