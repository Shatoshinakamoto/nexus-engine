# 2026-12-22_133712Z_share_8b4645a — Hub PC fixes 1 and 2: Rust unit tests, Tauri compile check, fmt and clippy (CSH-PC-3b)

- **Date (UTC) / duration:** 2026-12-22T13:37:12Z / 487.0 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 8b4645aa3872388ff28a42c1a15f806e21c3de1c / main
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

Two faults found by the PC check of the community hub on Windows 11. (1) A SKILL.md with Windows line endings was refused as bad_skill: the header check now reads LF or CRLF and a byte order mark without rewriting any file (nexus-share kinds::front_matter, lineage::card_parents). (2) NEXUS Desktop started with --nexus-data-dir signed with the publisher key in the person's usual ~/.nexus/share-keys: the launch plan now gives the runtime NEXUS_SHARE_KEY_DIR=<data folder>/share-keys for such a copy only. Also the one-pack lock is now held by the job. This run checks the Rust side: accepted and refused header forms with CRLF, signed and installed bytes equal to the source, the cleaning rules with CRLF, the key folder rule, a separate key folder that leaves the usual one alone, the pack lock, the launch plan and its parity fixtures, and that the Tauri app still compiles.

## How it was run

One script (artifacts/rust-checks.sh): cargo test for nexus-share and nexus-redact (all), nexus-runtime lib tests share_routes, share_fit and the management-token scope test, the egress surface audit, claude-rust-core (all, with the parity fixtures); cargo check of the Tauri app (nothing is started); then cargo fmt --check for the workspace and clippy --all-targets -D warnings for nexus-share, nexus-redact and nexus-runtime with Rust 1.100.1, the version the GitHub checks use, after cleaning those crates in the clippy target folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 795, failed 0, skipped 19 (tests); exit code 0; duration 487.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash rust-checks.sh from the repository root (the script is in artifacts/). Needs the Rust 1.100.1 toolchain for the last step and the WebKitGTK development packages for the Tauri compile check.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rust-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133712Z_share_8b4645a`
