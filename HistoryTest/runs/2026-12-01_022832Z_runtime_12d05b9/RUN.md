# 2026-12-01_022832Z_runtime_12d05b9 — NNS-6 .nxn profile on Qwen2.5 0.5B (real model, CLI)

- **Date (UTC) / duration:** 2026-12-01T02:28:32Z / 81.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 12d05b9fd710e3f05f7892c322c8eb0312f9356f / claude/project-thread-d4u7oq
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime nxn profile writes a signed profile for Qwen2.5 0.5B Q8_0; nxn inspect verifies it; a one-byte tamper, a different model and an untrusted key are refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 81.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `12d05b9fd710` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nxnrun/inspect.json`: other evidence
- `artifacts/nxnrun/nxn_real.sh`: other evidence
- `artifacts/nxnrun/profile.json`: other evidence
- `artifacts/nxnrun/qwen05.nxn`: other evidence
- `artifacts/nxnrun/r.json`: other evidence
- `artifacts/nxnrun/tampered.nxn`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022832Z_runtime_12d05b9`
