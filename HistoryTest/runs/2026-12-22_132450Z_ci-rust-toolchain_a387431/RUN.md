# 2026-12-22_132450Z_ci-rust-toolchain_a387431 — Rust pin 1.100.1: lock, format, clippy, Python tests and docs checks again after merging main 67cc4e26

- **Date (UTC) / duration:** 2026-12-22T13:24:50Z / 160.0 s
- **Requested by / task or thread:** thread Learn big-model speed tricks from TPU video (coordinator request: pin the CI Rust version)
- **Commit / branch / PR:** a3874312a045161cf9f3ba145767533923193d6f / claude/project-thread-37a4f5
- **Area / components under test:** ci-rust-toolchain (integration test)
- **Machine:** cloud container

## What was tested and why

Main moved while the Rust pin was being prepared (five commits, among them new Rust code in nexus-runtime, nexus-share and claude-rust). This run repeats the first steps of the CI rust job and the Python and docs checks on the merged tree, so that the push does not rest on results from an older tree.

## How it was run

Cloud container, 4 vCPU, merge commit a3874312 (thread branch with main 67cc4e26), sibling nexus-database at 734f107. Rust 1.100.1 chosen by rust-toolchain.toml; clippy 0.1.100; rustfmt 1.11.0. Shared warm target folder, so clippy re-checked the changed crates and the crates that use them. Python 3.11.18 for the test discovery, in the form the CI job uses.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo metadata --locked exit 0. cargo fmt -- --check exit 0. cargo clippy --workspace --all-targets --keep-going -- -D warnings exit 0 in 94 s (only the 8 Cargo manifest warnings that CI also prints). Python tests: 250 run, 244 pass, 6 skipped. compileall exit 0; run_e2e.py --validate-suite passed (234 tests); mend_conflicts.py --check 0 files. docs-tests.py 6 of 6 pass; roadmap inventory current (735 documents); roadmap check 731 of 731 linked; coverage audit OK. rust_toolchain.py check PASS and freshness PASS (pin is the newest stable release, published 2026-11-27). Static e2e checks of F-20: T1-F20-01..04 and T2-F20-01..04 pass.

passed 269, failed 0, skipped 8; duration 160.0 s.

## Failures and analysis

None of the change. T1-F20-05 and T2-F20-05 need a compiled nexus-proxy binary, which was not built here; they are counted as skipped and the runner prints them as FAIL for that reason. Not run: release build, real-model tests and workspace tests of the CI rust job.

## Verdict: pass

Every check that was run passed on the merged tree.

## How to reproduce

At a3874312 with ../nexus-database at its main: cargo metadata --locked --format-version 1 > /dev/null; cargo fmt -- --check; cargo clippy --workspace --all-targets --keep-going -- -D warnings; python3 -m unittest discover -s tests -p 'test_*.py'; python3 -I scripts/docs-tests.py; python3 -I scripts/rust_toolchain.py check; python3 -I scripts/rust_toolchain.py freshness.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rustpin-logs2/clippy_after_merge.log`: log of the run
- `logs/rustpin-logs2/e2e_static_f20_after_merge.log`: log of the run
- `logs/rustpin-logs2/lock_fmt_after_merge.log`: log of the run
- `logs/rustpin-logs2/python_docs_after_merge.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_132450Z_ci-rust-toolchain_a387431`
