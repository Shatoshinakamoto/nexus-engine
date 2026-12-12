# 2026-12-12_215942Z_claude-rust_8967f79 — NTI-23/51/52/63/64/20 end-to-end gate (real nexus binary, Lean 4.22.0, bubblewrap)

- **Date (UTC) / duration:** 2026-12-12T21:59:42Z / 8.7 s
- **Requested by / task or thread:** NTI verification rows
- **Commit / branch / PR:** 8967f7941926f15f4edbc3ed85ca7b0f88e3ecba / not recorded
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

Lean checker (sample proof, sorry, extra axiom, pinned challenge), Cogentic receipt, nexus --challenge (checkers, blindness, tamper, frozen file), nexus schedule (record, unanswered side effects, pause), nexus usage, nexus run-code (yes gate, sandbox escape)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped not counted; exit code 0; duration 8.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NEXUS_BIN=claude-rust/target/debug/nexus LEAN=/opt/lean-4.22.0/bin/lean bash scripts/research/nti_verification_gate.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215942Z_claude-rust_8967f79`
