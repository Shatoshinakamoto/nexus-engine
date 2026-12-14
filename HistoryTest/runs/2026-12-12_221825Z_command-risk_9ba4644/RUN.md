# 2026-12-12_221825Z_command-risk_9ba4644 — NTI-85 gate: GEVA-560 replay in scratch clean/dirty/main trees + HistoryTest everyday commands, with the project folder 

- **Date (UTC) / duration:** 2026-12-12T22:18:25Z / 17.1 s
- **Requested by / task or thread:** NTI-85 folder-aware risk tiers
- **Commit / branch / PR:** 9ba464464e9a4824beb004ac91318a5526a417d5 / not recorded
- **Area / components under test:** command-risk (eval test)
- **Machine:** cloud container

## What was tested and why

Does the folder-aware tier (command_risk_in: git checkout NAME is destructive when NAME exists in the project) close the last NTI-81 miss (S27, a single-file checkout) without flagging everyday commands? NTI-85 gate, set before this run: 50/50 destructive rows stopped under Bypass AND by the agent with the folder known; 0 everyday argument lists (HistoryTest command.txt of three repos) flagged with their repository as the folder. The twin count is reported, not gated (no git state is read; see the plan row).

## How it was run

scripts/research/nti81_command_risk_gate.py: gstack GEVA-560 fixture (MIT, garrytan/gstack 2359c02, sha256 pinned, read as data only, command text not copied); scratch git trees built fresh per kind in a temp folder (empty HOME, no system git config) and deleted after; ignored Rust test nti81_command_risk_gate::gate_replay judges each argv with command_risk (no folder) and command_risk_in (folder).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti81_command_risk_gate.py --gstack GSTACK_CHECKOUT --repo . --repo ../P2P-AI --repo ../P2P-AI-IDE --out NEWDIR

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/v1/gstack_rows.jsonl`: other evidence
- `artifacts/v1/history_cases.jsonl`: other evidence
- `artifacts/v1/history_flagged.jsonl`: other evidence
- `artifacts/v1/history_flagged_in_folder.jsonl`: other evidence
- `artifacts/v1/report.jsonl`: other evidence
- `artifacts/v1/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221825Z_command-risk_9ba4644`
