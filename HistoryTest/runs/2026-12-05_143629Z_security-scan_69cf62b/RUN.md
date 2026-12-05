# 2026-12-05_143629Z_security-scan_69cf62b — Full dependency, secret and hidden-character scan (security audit 2026-12-05)

- **Date (UTC) / duration:** 2026-12-05T14:36:29Z / not recorded
- **Requested by / task or thread:** Finish open roadmap goals across repos (audit fork)
- **Commit / branch / PR:** 69cf62b97e27db2475f83985fb6aa43e739793d4 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Repository-wide audit: Cargo.lock files (cargo-audit), package-lock.json files (npm audit --omit=dev), requirements files (pip-audit), gitleaks over the tree, bidi/zero-width scan. Report: docs/security/audit-2026-12-05.md.

## How it was run

Fresh clone at 69cf62b in a cloud container; deprecated/ lockfiles skipped; tool versions in results/tools.txt.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo-audit: root and claude-rust lockfiles: 0 vulnerabilities; warnings: unmaintained paste, yanked pin-project-lite; claude-rust Tauri GTK3 stack (glib unsound, zbus/zvariant/chrono/proc-macro-error unmaintained). npm audit: 4 lockfiles, 0 vulnerabilities. pip-audit: fido-signing file clean; research/weight-compiler uses ranges (not scanned exactly, AUD-NEX-03). gitleaks: 23 hits, all reviewed as test fixtures, placeholders and documentation examples. Hidden characters: 0 files.

passed 9, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `69cf62b97e27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pack_nexus-engine/cargo_nexus-engine__Cargo_lock.json`: result file
- `results/pack_nexus-engine/cargo_nexus-engine__claude-rust_Cargo_lock.json`: result file
- `results/pack_nexus-engine/gitleaks_nexus-engine.json`: result file
- `results/pack_nexus-engine/hidden_nexus-engine.txt`: result file
- `results/pack_nexus-engine/npm_nexus-engine__.json`: result file
- `results/pack_nexus-engine/npm_nexus-engine___claude-rust.json`: result file
- `results/pack_nexus-engine/npm_nexus-engine___claude-ui.json`: result file
- `results/pack_nexus-engine/npm_nexus-engine___site_tools.json`: result file
- `results/pack_nexus-engine/pip_nexus-engine_claude-rust_scripts_requirements-fido-signing_txt.json`: result file
- `results/pack_nexus-engine/tools.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143629Z_security-scan_69cf62b`
