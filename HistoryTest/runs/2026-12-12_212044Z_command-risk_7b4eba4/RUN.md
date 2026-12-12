# 2026-12-12_212044Z_command-risk_7b4eba4 — NTI-81 gate v2 (after tuning on v1 misses): GEVA-560 incidents + HistoryTest commands through NEXUS command checks

- **Date (UTC) / duration:** 2026-12-12T21:20:44Z / 0.9 s
- **Requested by / task or thread:** NTI-81 thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 7b4eba4f1f9d36cef0affb1c98efdd13c930b42a / not recorded
- **Area / components under test:** command-risk (eval test)
- **Machine:** cloud container

## What was tested and why

Same replay as run 2026-12-12_211625Z_command-risk_bb8c06c (v1 baseline) after closing the families v1 missed (database migration rollbacks, supabase db reset, aws s3 sync --delete, rclone, xargs/sudo look-through, wsl/busybox as shells), scratch paths by component, and git push --dry-run as normal. In-sample: the tuning saw this set; v1 is the out-of-sample number.

## How it was run

python3 -I scripts/research/nti81_command_risk_gate.py --gstack <gstack checkout> --repo . --repo ../P2P-AI --repo ../P2P-AI-IDE --out /tmp/ntiwork/nti81/v2

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git clone https://github.com/garrytan/gstack && git -C gstack checkout 2359c02; then the command above

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/v2/gstack_rows.jsonl`: other evidence
- `artifacts/v2/history_cases.jsonl`: other evidence
- `artifacts/v2/history_flagged.jsonl`: other evidence
- `artifacts/v2/report.jsonl`: other evidence
- `artifacts/v2/summary.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_212044Z_command-risk_7b4eba4`
