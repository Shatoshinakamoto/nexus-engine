# 2026-12-22_114641Z_sites2-secret-scan_ec0ad64 — sites2 prototype: gitleaks over the new site folder, its docs pages and its five test-run folders

- **Date (UTC) / duration:** 2026-12-22T11:46:41Z / 0.9 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-secret-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether anything added with the sites2 prototype holds a secret: the sites2/ folder (pages, style, scripts, tools, media manifest), the five new docs pages, and the five HistoryTest run folders recorded for this work.

## How it was run

gitleaks 8.30.1, built from source with Go (go install github.com/zricethezav/gitleaks/v8@v8.30.1) because no prebuilt binary is in the cloud container, so it prints no version. One scan per target with: gitleaks detect --no-git --no-banner --redact --source <target>. Default rules. The loop exits 1 if any scan reports a finding.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

11 targets scanned, no leaks found in any.

passed 11, failed 0, skipped 0; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

for t in sites2 docs/features/sites2-prototype.md docs/commands/sites2-tools.md docs/configuration/sites2-vercel-json.md docs/files/sites2-media-provenance.md docs/files/sites2-link-allowlist.md HistoryTest/runs/2026-12-22_*_sites2-*; do gitleaks detect --no-git --no-banner --redact --source "$t" || echo FOUND; done

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114641Z_sites2-secret-scan_ec0ad64`
