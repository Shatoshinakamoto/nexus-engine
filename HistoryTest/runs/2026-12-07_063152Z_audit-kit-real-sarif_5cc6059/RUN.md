# 2026-12-07_063152Z_audit-kit-real-sarif_5cc6059 — Real scanners SARIF read-back, rerun after the gitleaks CWE-798 mapping (QAH-9)

- **Date (UTC) / duration:** 2026-12-07T06:31:52Z / 4.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5cc6059719a6d32ef5422f6e78b1962029faf4f2 / not recorded
- **Area / components under test:** audit-kit-real-sarif (integration test)
- **Machine:** cloud container

## What was tested and why

Same as run 2026-12-07_063122Z_audit-kit-real-sarif_ae0614f, after gitleaks findings were mapped to CWE-798.

## How it was run

real_sarif.py (artifact) with the debug nexus-develop binary; gitleaks 8.30.1, bandit 1.8.6, semgrep 1.188.0

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I real_sarif.py target/debug/nexus-develop /tmp/demo <tool dir>

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/real_sarif.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063152Z_audit-kit-real-sarif_5cc6059`
