# 2026-12-07_112506Z_develop-native-clickthrough_ec2e41a — DEV-11 PC window click-through, run 1

- **Date (UTC) / duration:** 2026-12-07T11:25:06Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (DEV-11 PC pass)
- **Commit / branch / PR:** ec2e41a3f88cf56efa141a244a9430e32b969981 / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

First full Windows pass of the Develop tab checks (DEV-11) plus folded Coordinator, Docs, Quality, Settings backup/share checks.

## How it was run

Worktree on A: at ec2e41a3f88cf56efa141a244a9430e32b969981 (owner tree untouched). Built nexus-proxy+nexus-runtime and claude-rust release, claude-ui npm ci + vite build. node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --develop on the real Windows window (CDP + native dialog approval), Qwen2.5 0.5B Q4_K_M, CPU only.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 4, skipped not counted.

## Failures and analysis

6 Settings import: second native confirmation stayed open (harness waited for one dialog only; chained-dialog bug in harness). 7 Connections: knock-on of 6. 8 npx connector: 'The program could not be started' (app bug: default Windows path passed npx (a .cmd) straight to CreateProcess). 9 Read aloud: no speech backend installed on the PC.

## Verdict: fail

No reason recorded.

## How to reproduce

node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --develop

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run1.tap`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_112506Z_develop-native-clickthrough_ec2e41a`
