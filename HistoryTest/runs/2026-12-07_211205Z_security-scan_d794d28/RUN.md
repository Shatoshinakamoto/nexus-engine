# 2026-12-07_211205Z_security-scan_d794d28 — cargo-audit on all four lockfiles after the 2026-12-07 updates

- **Date (UTC) / duration:** 2026-12-07T21:12:05Z / 5.5 s
- **Requested by / task or thread:** Finish desktop redesign and release checklists
- **Commit / branch / PR:** d794d282ff4c12cc9a7787f0dd9c6df22c89c447 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

AUD-NEX-02 and the new serde_json / cookie advisories: confirm 0 vulnerabilities in Cargo.lock, claude-rust/Cargo.lock and both deprecated desktop lockfiles; warnings are recorded accepted risks.

## How it was run

cargo-audit 0.22.0 (advisory DB fetched at run time), --color never

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo audit; (cd claude-rust && cargo audit); (cd deprecated/desktop-rust && cargo audit); (cd deprecated/nexus-desktop/src-tauri && cargo audit)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211205Z_security-scan_d794d28`
