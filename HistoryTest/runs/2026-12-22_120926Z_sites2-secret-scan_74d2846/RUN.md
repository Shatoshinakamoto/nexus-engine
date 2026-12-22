# 2026-12-22_120926Z_sites2-secret-scan_74d2846 — sites2 prototype: gitleaks over the site folder, its docs pages and the four new run folders

- **Date (UTC) / duration:** 2026-12-22T12:09:26Z / 1.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 74d28468c4664ac45b3116c8b1ad0a70b18f0559 (plus uncommitted changes) / PR 529
- **Area / components under test:** sites2-secret-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether the follow-up change (automatic Git deployments off in sites2/vercel.json, two new checker cases, docs) or the four run folders recorded for it hold a secret. Same targets as run 2026-12-22_114641Z_sites2-secret-scan_ec0ad64 for the site and docs, plus the new run folders.

## How it was run

gitleaks 8.30.1, built from source with Go because no prebuilt binary is in the cloud container, so it prints no version. One scan per target with: gitleaks detect --no-git --no-banner --no-color --redact --source <target>. Default rules. The loop exits 1 if any scan reports a finding.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

11 targets scanned, no leaks found in any.

passed 11, failed 0, skipped 0; exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

for t in sites2 docs/features/sites2-prototype.md docs/commands/sites2-tools.md docs/configuration/sites2-vercel-json.md docs/files/sites2-media-provenance.md docs/files/sites2-link-allowlist.md docs/files/gitattributes.md HistoryTest/runs/2026-12-22_*_sites2-*_74d2846; do gitleaks detect --no-git --no-banner --redact --source "$t" || echo FOUND; done

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120926Z_sites2-secret-scan_74d2846`
