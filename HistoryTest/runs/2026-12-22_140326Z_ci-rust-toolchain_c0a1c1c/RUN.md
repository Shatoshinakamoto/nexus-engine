# 2026-12-22_140326Z_ci-rust-toolchain_c0a1c1c — Rust pin 1.100.1: a GitHub runner installs it by itself, and the checks again after merging main 2c61ee32

- **Date (UTC) / duration:** 2026-12-22T14:03:26Z / 433.0 s
- **Requested by / task or thread:** thread Learn big-model speed tricks from TPU video (coordinator request: pin the CI Rust version)
- **Commit / branch / PR:** c0a1c1c975053a14f026841657fe5438fecc3d36 / claude/project-thread-37a4f5 / PR 533
- **Area / components under test:** ci-rust-toolchain (integration test)
- **Machine:** cloud container

## What was tested and why

Two questions. (1) Does a GitHub-hosted runner take the release from rust-toolchain.toml without any change to a workflow? The first CI run on the branch (run 51068970939, commit b77903b1) answers it: its NEXUS Desktop job has no Rust install step. (2) Is the pinned tree still clean after main moved again (merge commits 6b11594e and c0a1c1c9, with other threads' Rust code and a change to ci.yml)?

## How it was run

(1) The log of job 157684319898 was read with gh api after the job had ended; the lines about the toolchain and the test totals are copied into logs. (2) Cloud container, 4 vCPU, merge commit c0a1c1c9 (thread branch with main 2c61ee32), sibling nexus-database at 734f107, Rust 1.100.1 chosen by rust-toolchain.toml, shared warm target folder, Python 3.11.18 for the test discovery as in the CI job. The duration is the GitHub job (228 s) plus clippy (145 s) plus about 60 s for the other checks.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

(1) rustup on the runner printed 'syncing channel updates for 1.100.1-x86_64-unknown-linux-gnu', 'downloading 5 components' and 'the missing active toolchain ... has been auto-installed' within 10 s of the first cargo call; the job then passed (683 Rust tests passed, 0 failed, 19 ignored). The fuzz job of the same run also passed its step Install cargo-fuzz, which uses the pin. (2) cargo metadata --locked exit 0; cargo fmt -- --check exit 0; cargo clippy --workspace --all-targets --keep-going -- -D warnings exit 0 in 145 s (269 s on 6b11594e, in the same minutes as a release build). Python tests: 259 run, 253 pass, 6 skipped. docs-tests.py 6 of 6; roadmap inventory current (737 documents); roadmap check 733 of 733 linked; coverage audit OK; rust_toolchain.py check and freshness PASS. The counts below are 683 Rust tests, 253 Python tests and 6 docs checks.

passed 942, failed 0, skipped 25; duration 433.0 s.

## Failures and analysis

None. Still open in the CI run when this was written: the Rust build and unit tests job, the E2E suite validation and the container build were waiting for a runner. Not run here: release build of the workspace, real-model tests and workspace tests of the CI rust job (the pin is the release those jobs already used that day).

## Verdict: pass

The pin works on a GitHub runner without a workflow change, and every check that was run on the merged tree passed.

## How to reproduce

At c0a1c1c9 with ../nexus-database at its main: cargo metadata --locked --format-version 1 > /dev/null; cargo fmt -- --check; cargo clippy --workspace --all-targets --keep-going -- -D warnings; python3 -m unittest discover -s tests -p 'test_*.py'; python3 -I scripts/docs-tests.py; python3 -I scripts/rust_toolchain.py check; python3 -I scripts/rust_toolchain.py freshness. The runner's part: push a branch with a pull request into main and read the first lines of the step 'Core crate tests and parity (claude-rust-core)'.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rustpin-logs3/after_merge2.log`: log of the run
- `logs/rustpin-logs3/clippy_after_merge2.log`: log of the run
- `logs/rustpin-logs3/github_desktop_job_excerpt.log`: log of the run
- `logs/rustpin-logs3/lock_fmt_clippy.log`: log of the run
- `logs/rustpin-logs3/python_docs.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_140326Z_ci-rust-toolchain_c0a1c1c`
