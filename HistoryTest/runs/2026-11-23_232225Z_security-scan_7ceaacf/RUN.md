# 2026-11-23_232225Z_security-scan_7ceaacf — Dependency advisories at the first-run setup commit: desktop lockfiles and the gateway's packages

- **Date (UTC) / duration:** 2026-11-23T23:22:25Z / 1.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

No dependency was added, removed or changed by this commit (no package.json, package-lock.json, Cargo.toml or Cargo.lock differs from 9e3fbe2); the lookup is repeated because advisories are published all the time: whether the desktop lockfiles (claude-rust/Cargo.lock, claude-ui and claude-electron package-lock.json) still hold only the six accepted Rust advisories of docs/SECURITY-LOG.md, and whether any package bundled into the MCP gateway (gateway-packages.json) has one. Advisories on root-lockfile packages that are not bundled are listed for information.

## How it was run

python3 -I check_osv_gateway.py (in artifacts/) runs osv-scanner scan source --format json over the root package-lock.json and the three desktop lockfiles, then classifies each finding; the bundle folder is claude-rust/target/release/gateway (built at 1a29e77). Exit 0 when nothing fails.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_gateway.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-desktop.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_232225Z_security-scan_7ceaacf`
