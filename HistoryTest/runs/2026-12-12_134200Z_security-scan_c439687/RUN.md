# 2026-12-12_134200Z_security-scan_c439687 — OSV.dev check of the workspace Cargo.lock after adding anydoc 0.2.5 (18 new crates)

- **Date (UTC) / duration:** 2026-12-12T13:42:00Z / 1.8 s
- **Requested by / task or thread:** NTI-45 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** c4396878da8684c12198bce4a45dbcb458f5e1c4 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

CLAUDE.md section 2 dependency check for NTI-45. The GitHub advisory API is 403 from cloud sessions, so OSV.dev querybatch is used for every crates.io package in Cargo.lock.

## How it was run

python3 -I scripts/research/osv_cargo_lock.py Cargo.lock (sends crate names and versions only).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1.8 s.

## Failures and analysis

Exit code 1 means advisories exist. New from the anydoc tree: only ttf-parser 0.25.1 RUSTSEC-2026-0192 (informational: unmaintained, no vulnerability) - accepted risk, contained by the helper sandbox (SECURITY-LOG). The other six hits (chrono, p521, paste, proc-macro-error, rsa, rustls-pemfile) were in the lock before this change and are triaged in SECURITY-LOG or by the security-scan owner.

## Verdict: pass

The command ended with exit code 1.

## How to reproduce

Check out commit `c4396878da86` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134200Z_security-scan_c439687`
