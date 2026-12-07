# 2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-3 — DEV-11 PC low-integrity connector run

- **Date (UTC) / duration:** 2026-12-07T11:25:06Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (DEV-11 PC pass)
- **Commit / branch / PR:** ec2e41a3f88cf56efa141a244a9430e32b969981 / not recorded
- **Area / components under test:** develop-native-clickthrough (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Local connector under the opt-in Windows low-integrity sandbox (NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1).

## How it was run

Worktree on A: at ec2e41a3f88cf56efa141a244a9430e32b969981 (owner tree untouched). Built nexus-proxy+nexus-runtime and claude-rust release, claude-ui npm ci + vite build. node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --develop on the real Windows window (CDP + native dialog approval), Qwen2.5 0.5B Q4_K_M, CPU only. Flag --low-integrity.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 1, skipped not counted.

## Failures and analysis

2 npx connector: 'Windows could not label the connector's folder.' The data folder was on A:, whose ACL gives users Modify only (no WRITE_OWNER), so SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION) is refused. Failed closed (program never started). Message now names the Win32 error and the fix (data folder under the user profile). A: ACL left unchanged (owner's decision).

## Verdict: fail

No reason recorded.

## How to reproduce

node claude-rust/tests/e2e/tauri-native-clickthrough.mjs --develop --low-integrity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/run2.tap`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-3`
