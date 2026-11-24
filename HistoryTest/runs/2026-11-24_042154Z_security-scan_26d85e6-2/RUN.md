# 2026-11-24_042154Z_security-scan_26d85e6-2 — Dependency advisories at the PR 4c records commit 26d85e6: desktop lockfiles and the gateway's packages

- **Date (UTC) / duration:** 2026-11-24T04:21:54Z / 4.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, last checks before push
- **Commit / branch / PR:** 26d85e66a486f63265686b89e8737987771cce40 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

No dependency was added, removed or changed by PR 4c (no package.json, package-lock.json, Cargo.toml or Cargo.lock differs from db39c82); the lookup is repeated because advisories are published all the time: whether the desktop lockfiles (claude-rust/Cargo.lock, claude-ui and claude-electron package-lock.json) still hold only the six accepted Rust advisories of docs/SECURITY-LOG.md, and whether any package bundled into the MCP gateway (gateway-packages.json) has one. Advisories on root-lockfile packages that are not bundled are listed for information.

## How it was run

python3 -I check_osv_gateway.py (in artifacts/) runs osv-scanner scan source --format json over the root package-lock.json and the three desktop lockfiles, then classifies each finding; the bundle folder is claude-rust/target/release/gateway (built at 1a29e77). Exit 0 when nothing fails.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `26d85e66a486` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_osv_gateway.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/osv-desktop.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_042154Z_security-scan_26d85e6-2`
