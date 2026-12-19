# 2026-12-14_061429Z_recovery-packet-nti83_847be0b — NTI-83 recovery packet vs free-text summary after Compact (Qwen2.5-1.5B, 12 scripted sessions)

- **Date (UTC) / duration:** 2026-12-14T06:14:29Z / 462.9 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 847be0bb931d36234a9b1af516af0f771e42f9b9 / not recorded
- **Area / components under test:** recovery-packet-nti83 (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a code-built structured recovery packet (goal, person's decisions, files changed/read, last checks, task files not changed) helps the nexus agent continue after /compact better than the model's free-text summary. Arms A summary, B packet, C both; next-action correctness + 4 recall answers, scored mechanically.

## How it was run

scripts/research/nti83_recovery_packet.py against a loopback nexus-runtime serving qwen2.5-1.5b-instruct-q4_k_m (temperature 0); 12 sessions seed 83, run in resumable chunks of <=10 min (sessions 0-9 in earlier chunks, this command finishes 10-11 and writes the report over all 12).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 462.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

./target/release/nexus-runtime serve --models-dir MODELS --port 11500 & ; python3 -I scripts/research/nti83_recovery_packet.py --model qwen2.5-1.5b-instruct-q4_k_m --sessions 12 --out OUT.jsonl --report REPORT.json (re-run until 12/12)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/qwen15.json`: other evidence
- `artifacts/qwen15.jsonl`: other evidence
- `artifacts/sessions.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_061429Z_recovery-packet-nti83_847be0b`
