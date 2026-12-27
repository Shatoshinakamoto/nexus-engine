# 2026-12-26_142216Z_claude-rust-installer_0392c51 — Linux steps of claude-desktop.yml: installer, installed-app window check, glibc check

- **Date (UTC) / duration:** 2026-12-26T14:22:16Z / 302.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 0392c51f97c47f1938ff2887abf798416d48da4e / claude/engine-release-files-179829004319080
- **Area / components under test:** claude-rust-installer (e2e test)
- **Machine:** cloud container

## What was tested and why

The last three steps of the linux job of .github/workflows/claude-desktop.yml, run step by step from the YAML file outside GitHub: build the deb and rpm, install the deb and drive the installed app in a real window, check the glibc need of every installed program. It verifies the repaired workflow and the repaired sidebar.

## How it was run

Ubuntu 24.04 cloud container (glibc 2.39), WebKitGTK under Xvfb. The service programs were built in the trial before it (831 s) from the same crates and reused.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Installers built in 270 s. Window check 31 of 31. 0 of 6 installed programs need more than glibc 2.39 (highest 2.38). The first trial, before the sidebar repair, had 29 of 31: the entries Activity and Settings were cut off and could not be opened.

passed 31, failed 0, skipped 0; duration 302.0 s.

## Failures and analysis

None in this run.

## Verdict: pass

All three steps ended with exit code 0.

## How to reproduce

Run the linux job's steps of .github/workflows/claude-desktop.yml in a clean Ubuntu 24.04 checkout with nexus-database beside it.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/desktop-installer.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142216Z_claude-rust-installer_0392c51`
