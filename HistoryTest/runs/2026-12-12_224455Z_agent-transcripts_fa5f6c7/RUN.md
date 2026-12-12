# 2026-12-12_224455Z_agent-transcripts_fa5f6c7 — NTI-84/NTI-46 gate: Claude Code + Codex transcripts into catdb with 20 planted secrets; lessons recalled in a later run

- **Date (UTC) / duration:** 2026-12-12T22:44:55Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa5f6c7260a88e4a05c3bd0573dd842d7cc6f04c / not recorded
- **Area / components under test:** agent-transcripts (eval test)
- **Machine:** cloud container

## What was tested and why

Opt-in switch, read-only import, redaction (pack rules vs pack rules + scrubber), raw database scan for planted secrets, keep facts, link refusal, lessons recalled by a new process, idempotent re-import, forget

## How it was run

python3 -I scripts/research/nti84_transcripts_gate.py with debug nexus-catdb and the nti84_redaction_probe example

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-catdb --bins --examples && mkdir -p /tmp/w && python3 -I scripts/research/nti84_transcripts_gate.py --catdb target/debug/nexus-catdb --probe target/debug/examples/nti84_redaction_probe --work /tmp/w --out /tmp/gate.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224455Z_agent-transcripts_fa5f6c7`
