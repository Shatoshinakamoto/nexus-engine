# 2026-12-22_131800Z_ci-rust-toolchain_a959317 — Rust release pinned in rust-toolchain.toml (1.100.1): pin checks, lock, format and clippy under the pin, rustup behaviou

- **Date (UTC) / duration:** 2026-12-22T13:18:00Z / 420.0 s
- **Requested by / task or thread:** thread Learn big-model speed tricks from TPU video (coordinator request: pin the CI Rust version)
- **Commit / branch / PR:** a9593179602c3b4769ff5ab32712b48f63035df1 / claude/project-thread-37a4f5
- **Area / components under test:** ci-rust-toolchain (integration test)
- **Machine:** cloud container

## What was tested and why

rust-toolchain.toml now names the exact release 1.100.1 instead of the moving name stable, so CI and local checks use the same compiler, clippy and rustfmt. This run checks four things. (1) The new script scripts/rust_toolchain.py and its 30 unit tests. (2) That the workspace still passes the first steps of the CI rust job (lock check, format check, whole-workspace clippy with -D warnings) with the pinned release. (3) How rustup behaves when the pinned release is missing: it must install it on the first cargo call, and it must stop, not use another compiler, when it cannot. (4) That the docs and the Python test job of CI still pass with the new files. Reason for the pin: on 2026-12-22 a clippy lint new in Rust 1.100 failed main with no code change (run 2026-12-22_122735Z_ci-clippy_bbbf458).

## How it was run

Cloud container, 4 vCPU, commit a9593179 on top of main c6c56bff, sibling nexus-database at 734f107. Rust 1.100.1 with clippy 0.1.100 and rustfmt 1.11.0, installed by rustup 1.29.4 from rust-toolchain.toml. Python 3.11.18 (the version of the CI job) and 3.13.18. The lock, format and clippy steps ran on the same files shortly before the commit was made; the commit changes no Rust file and no manifest other than rust-toolchain.toml (logs/commit_under_test.log). Target folder shared with the main checkout and warm, so clippy re-checked only the crates that main had changed since the earlier whole-workspace run. rustup cases: C uninstalls 1.100.1 and calls cargo in the checkout; B sets RUSTUP_AUTO_INSTALL=0 in a scratch folder whose toolchain file names 1.99.0, which is not installed; D points RUSTUP_DIST_SERVER at a closed local port; E runs rustup toolchain install with no name. The release lookup read the stable channel manifest and the Rust blog feed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit tests of the script: 30 of 30 pass on Python 3.11 and on 3.13. All Python tests in the form the CI job uses (python -m unittest discover -s tests -p 'test_*.py'): 250 run, 244 pass, 6 skipped, 0 fail; main without this change runs 220 with the same 6 skipped. Script on the real pin, 8 cases as expected: pinned prints 1.100.1; check passes with 4 ok lines; check --no-rustc passes; freshness says the pin is the newest stable release (published 2026-11-27, 25 days ago); with RUSTUP_TOOLCHAIN=1.95.0 check fails with exit 1; --max-age-days 9999, --url and a non-file manifest are refused with exit 2. Rust steps under 1.100.1: cargo metadata --locked exit 0, cargo fmt -- --check exit 0, cargo clippy --workspace --all-targets --keep-going -- -D warnings exit 0 in 116 s (only the 8 Cargo manifest warnings that CI also prints). rustup, 4 cases as expected: C installed 5 components in 10 s and cargo, clippy and rustfmt then reported 1.100.1; B stopped with 'toolchain is not installed', exit 1, for cargo and rustc; D stopped with 'could not download file', exit 1, and installed nothing; E installed what the file names. Docs: docs-tests.py 6 of 6 pass, master-roadmap-check and inventory pass (732 documents), coverage-audit OK. Static e2e checks of F-20: T1-F20-01..04 and T2-F20-01..04 pass.

passed 275, failed 0, skipped 8; duration 420.0 s.

## Failures and analysis

No failure of the change. Two e2e checks could not run in this container and are counted as skipped, not passed: T1-F20-05 and T2-F20-05 need a compiled nexus-proxy binary, which was not built here; the runner prints them as FAIL for that reason (logs/e2e_static_f20.log). Not run: the release build, the real-model tests and the workspace tests of the CI rust job; they use the same compiler as before, because 1.100.1 is the release that stable named on this day. Side finding, not part of this change and not counted: deploy/nexus-stuns/Containerfile builds with rust:1.90-bookworm, and cargo +1.90.0 check --locked -p nexus-swarm --bin nexus-stuns stops with 'rustc 1.90.0 is not supported ... requires rustc 1.95' (logs/containerfile_rust_1_90_below_minimum.log); the image itself was not built. The automatic install on a GitHub runner is not shown by this run; it is checked on the branch run of CI.

## Verdict: pass

Every check of the change passed: the pin is exact and in use, the first CI steps pass with it, rustup installs it by itself and stops when it cannot, and the new tests run in the CI test job. The two skipped e2e checks do not depend on this change.

## How to reproduce

In the repository root at a9593179 with rustup installed: python3 -I -m unittest discover -s tests -p 'test_rust_toolchain.py'; python3 -m unittest discover -s tests -p 'test_*.py'; python3 -I scripts/rust_toolchain.py check; python3 -I scripts/rust_toolchain.py freshness; cargo metadata --locked --format-version 1 > /dev/null; cargo fmt -- --check; cargo clippy --workspace --all-targets --keep-going -- -D warnings (needs ../nexus-database at its main). rustup cases: see the commands at the top of each part of logs/rustup_behaviour.log.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rustpin-logs/ci_e2e_validate_other_steps.log`: log of the run
- `logs/rustpin-logs/ci_python_tests_all.log`: log of the run
- `logs/rustpin-logs/commit_under_test.log`: log of the run
- `logs/rustpin-logs/containerfile_rust_1_90_below_minimum.log`: log of the run
- `logs/rustpin-logs/docs_checks_commit1.log`: log of the run
- `logs/rustpin-logs/e2e_static_f20.log`: log of the run
- `logs/rustpin-logs/lock_fmt_clippy_pinned.log`: log of the run
- `logs/rustpin-logs/release_lookup.log`: log of the run
- `logs/rustpin-logs/rustup_behaviour.log`: log of the run
- `logs/rustpin-logs/script_on_real_pin.log`: log of the run
- `logs/rustpin-logs/unit_tests_py311.log`: log of the run
- `logs/rustpin-logs/unit_tests_py313.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_131800Z_ci-rust-toolchain_a959317`
