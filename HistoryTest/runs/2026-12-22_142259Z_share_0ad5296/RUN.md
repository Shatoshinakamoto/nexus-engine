# 2026-12-22_142259Z_share_0ad5296 — Hub PC fixes 3 to 5, split models (CSH-59) and an own swarm folder for a desktop copy (SWM-20): Rust unit tests, Tauri c

- **Date (UTC) / duration:** 2026-12-22T14:22:59Z / 488.8 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 0ad5296b8ceb1a6e09df7bbfc16523979b36e96c / main
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

The rest of the faults from the PC check of the community hub on Windows 11, and one wider fault found while fixing them. (1) The fit check described picture encoders and the later files of a split model as models with fewer layers: nexus-share now reads what a file is (whole model, encoder, adapter, part N of M) and reads a split model as one model. (2) The desktop's community confirmations ended with the request as program text: all eight actions now show plain labelled lines. (3) The hub status could name another access key than the one used. (4) NEXUS Desktop started with --nexus-data-dir used the person's usual swarm folder, identity and consent: the launch plan now names a settings file inside that data folder for such a copy only, a new settings folder outside the usual place is owner-only, and the node key file is owner-only by itself. This run checks the Rust side, including hostile listings, crafted split names and counts, links in place of parts, folders that cannot be made private, and that nothing changes for the usual data folder.

## How it was run

One script (artifacts/rust-checks.sh) with the compiler that rust-toolchain.toml pins (1.100.1): cargo test for nexus-share, nexus-redact and nexus-swarm (all), nexus-runtime lib tests for the fit, publish, hub and swarm modules and the management-token scope test, the egress surface audit, claude-rust-core (all, with the parity fixtures); cargo check of the Tauri app (nothing is started); then cargo fmt --check for the workspace and clippy --all-targets -D warnings for the changed crates and the two that use nexus-share.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 982, failed 0, skipped 19 (tests); exit code 101; duration 488.8 s.

## Failures and analysis

None.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

bash rust-checks.sh from the repository root (the script is in artifacts/), with ../nexus-database at its main branch. Needs the WebKitGTK development packages for the Tauri compile check.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rust-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_142259Z_share_0ad5296`
