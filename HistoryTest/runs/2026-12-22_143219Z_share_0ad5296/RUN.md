# 2026-12-22_143219Z_share_0ad5296 — Hub PC fixes 3 to 5, CSH-59 and SWM-20: the Tauri app compiles, format check and clippy

- **Date (UTC) / duration:** 2026-12-22T14:32:19Z / 139.6 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 0ad5296b8ceb1a6e09df7bbfc16523979b36e96c / main
- **Area / components under test:** share (build test)
- **Machine:** cloud container

## What was tested and why

The three checks that the run 2026-12-22_142259Z_share_0ad5296 did not finish. The Tauri app must compile with the new launch plan and confirmation texts, the whole workspace must be formatted, and clippy must report nothing for the changed crates and the two crates that use nexus-share. The unit tests themselves are in that earlier run and are not repeated.

## How it was run

One script (artifacts/rust-checks-2.sh) with the compiler that rust-toolchain.toml pins (1.100.1): cargo check of the Tauri app (nothing is started), cargo fmt --check for the workspace, clippy --all-targets -D warnings.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 0; duration 139.6 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm --prefix claude-ui run build, then bash rust-checks-2.sh from the repository root (the script is in artifacts/), with ../nexus-database at its main branch. Needs the WebKitGTK development packages for the Tauri compile check.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rust-checks-2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143219Z_share_0ad5296`
