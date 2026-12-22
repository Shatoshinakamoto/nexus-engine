# 2026-12-22_122735Z_ci-clippy_bbbf458 — Clippy fix on main for Rust 1.100: constant-size chunks in the IQ1 block writer, checked with the CI runner's toolchain 

- **Date (UTC) / duration:** 2026-12-22T12:27:35Z / 1500.0 s
- **Requested by / task or thread:** BML thread, coordinator request: Rust CI clippy failure on main
- **Commit / branch / PR:** bbbf458eeeeb1edca86dbdbd1ee0faeebdd1995c / main
- **Area / components under test:** ci-clippy (build test)
- **Machine:** cloud container

## What was tested and why

The GitHub Actions Rust job failed on main at the 'cargo clippy' step. The runner's stable toolchain (rustc 1.100.1) has the lint clippy::chunks_exact_to_as_chunks, which rejects out.chunks_exact_mut(8) in crates/nexus-ollama/src/iq_dequant.rs (write_iq1). The cloud container that built that line had rustc 1.97, which does not know the lint, so it was never seen locally. The line now uses out.as_chunks_mut::<8>().0 (commit 2704209d). This run checks that the runner's toolchain accepts the fix, that no other new lint is waiting anywhere in the workspace, that the crate still builds on the minimum Rust version (1.95.0), and that decoded IQ1_S and IQ1_M weights still match llama.cpp's own output.

## How it was run

Cloud container, 4 vCPU. The toolchain was updated with rustup to the runner's version: rustc 1.100.1 (20ddd0171), cargo 1.100.1, clippy 0.1.100. Environment as in the CI job: CARGO_INCREMENTAL=0, CARGO_PROFILE_DEV_DEBUG=0, CARGO_PROFILE_TEST_DEBUG=0, no RUSTFLAGS; sibling nexus-database at its main (bcb5fd4). Steps: (1) the CI lock check and format check; (2) the CI clippy command over the whole workspace with --keep-going, so every lint shows in one pass, first on main faee0c6b plus the fix, then again on the merged tree bbbf458e, where only the crates changed by the merge are checked again; (3) cargo test -p nexus-ollama --no-fail-fast on the merged tree; (4) cargo +1.95.0 check -p nexus-ollama --all-targets --locked in a separate target directory; (5) the static documentation and source-header checks of the end-to-end suite (feature F-20, tiers 1 and 2). logs/ci-failure-excerpt.log is the failing step copied from the GitHub Actions log.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Lock check and format check pass. Clippy with rustc 1.100.1 exits 0 on both trees: all 33 workspace crates were checked and there is no lint error anywhere. The only messages are 8 Cargo manifest notes about unused dependencies, which the CI run prints too and does not fail on. nexus-ollama tests: 18 test binaries, 272 passed, 0 failed, 1 ignored, including iq_decoder_matches_ggml_oracle (the IQ1_S and IQ1_M rows are compared with ggml's reference output) and quant::tests::iq_types_decode_through_oracle_checked_module. Minimum Rust 1.95.0: nexus-ollama builds for all targets, exit 0. End-to-end static checks T1-F20-01..04 and T2-F20-01..04 pass. Count: 272 tests, 8 end-to-end static checks and 6 command checks (lock, format, clippy on the failing crate, clippy on the workspace before and after the merge, minimum Rust build). Timings: whole-workspace clippy 11 min 12 s from a cold target directory and 1 min 34 s after the merge; the tests 46 s.

passed 286, failed 0, skipped 3; duration 1500.0 s.

## Failures and analysis

No product failure. Two end-to-end checks (T1-F20-05 and T2-F20-05) could not run in this container: they need a compiled nexus-proxy binary and none is built here. That is test setup, not a fault; they are counted as skipped and their messages are in the two e2e logs. The CI steps that follow clippy (release build, real-model tests, whole-workspace tests) were not replayed for this one-line change.

## Verdict: pass

The failing CI step passes with the runner's exact toolchain on the merged tree, no other new lint exists in the workspace, the minimum Rust version builds the changed crate, and the oracle test shows the decoded weights are unchanged.

## How to reproduce

rustup update stable (rustc --version must match the CI step 'Install Rust toolchain', 1.100.1 on this date); export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0; cargo metadata --format-version 1 --locked > /dev/null; cargo fmt -- --check; cargo clippy --workspace --all-targets --keep-going -- -D warnings; cargo test -p nexus-ollama --no-fail-fast; rustup toolchain install 1.95.0 --profile minimal; CARGO_TARGET_DIR=<scratch dir> cargo +1.95.0 check -p nexus-ollama --all-targets --locked; python3 -I tests/e2e/run_e2e.py --tier 1 --feature F-20; python3 -I tests/e2e/run_e2e.py --tier 2 --feature F-20

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cifix-logs/ci-failure-excerpt.log`: log of the run
- `logs/cifix-logs/clippy-nexus-ollama-rust-1.100.1-first.log`: log of the run
- `logs/cifix-logs/clippy-workspace-rust-1.100.1-before-merge.log`: log of the run
- `logs/cifix-logs/clippy-workspace-rust-1.100.1-merged.log`: log of the run
- `logs/cifix-logs/e2e-tier1-F-20.log`: log of the run
- `logs/cifix-logs/e2e-tier2-F-20.log`: log of the run
- `logs/cifix-logs/lock-and-fmt.log`: log of the run
- `logs/cifix-logs/msrv-check-nexus-ollama-rust-1.95.0.log`: log of the run
- `logs/cifix-logs/test-nexus-ollama-rust-1.100.1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_122735Z_ci-clippy_bbbf458`
