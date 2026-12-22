# 2026-12-22_125202Z_share_a9c3d75 — Fit grades and full search in the desktop: Rust unit tests, fmt and clippy (CSH-44, CSH-45)

- **Date (UTC) / duration:** 2026-12-22T12:52:02Z / 343.0 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** a9c3d75ed7085b9f7b56a22e3db9a68a03bbe932 / main
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

New runtime routes GET/POST /v1/nexus/swarm/share/fit (a listed LoRA adapter graded against the installed models), the wider search filters with fits=mine, SortBy::Smallest, the bridge actions shareFit and shareFitHash in the Rust table. Includes the review fixes: the one-job hashing lock is freed by the job, and a model file is opened without following a link. Run on the merge of this change with main.

## How it was run

One script (artifacts/rust-checks.sh): cargo test for nexus-share (all), nexus-runtime lib tests share_fit, share_routes and the management-token scope test, the egress surface audit, claude-rust-core (bridge tables and parity fixtures); then cargo fmt --check for the workspace and clippy --all-targets -D warnings for nexus-share and nexus-runtime with Rust 1.100.1, the version the GitHub checks used on 2026-12-22. Tests ran with the container's Rust 1.97.0.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 781, failed 0, skipped 19 (tests); exit code 0; duration 343.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash rust-checks.sh from the repository root (the script is in artifacts/). Needs the Rust 1.100.1 toolchain for the last step.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rust-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125202Z_share_a9c3d75`
