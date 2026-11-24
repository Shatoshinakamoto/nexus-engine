# 2026-11-24_110500Z_claude-rust_a48444b — PC: FIDO-locked signing key enroll, check and sign

- **Date (UTC) / duration:** 2026-11-24T11:05:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a48444b / not recorded (test harness at e2fc5c1)
- **Area / components under test:** claude-rust (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Enroll a FIDO2-PRF-locked self-signed code-signing key, unlock it, sign an exe with signtool, and confirm the key leaves the store

## How it was run

Remote Control session on the owner's PC; throwaway worktree and venv; commands in command.txt

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

enroll pass (Windows Hello), check pass, sign attempt 1 fail (PSModulePath, fixed e2fc5c1), attempt 2 pass, tamper detected, cleanup done; negative check skipped

passed 4, failed 1, skipped 1.

## Failures and analysis

Sign attempt 1 failed on an inherited PSModulePath; first enroll printed a traceback when the dialog was closed. Both fixed.

## Verdict: partial

Owner asked to test code signing locked by their FIDO security key

## How to reproduce

See docs/commands/fido-signing-key.md

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-fido-key.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_110500Z_claude-rust_a48444b`
