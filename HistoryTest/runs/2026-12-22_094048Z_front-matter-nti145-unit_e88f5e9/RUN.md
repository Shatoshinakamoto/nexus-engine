# 2026-12-22_094048Z_front-matter-nti145-unit_e88f5e9 — NTI-145 front matter unit tests and lint (nexus-runtime lib)

- **Date (UTC) / duration:** 2026-12-22T09:40:48Z / not recorded
- **Requested by / task or thread:** NTI-145 thread
- **Commit / branch / PR:** e88f5e9f11e905c842727b5a96b1a8c51816551f / not recorded
- **Area / components under test:** front-matter-nti145-unit (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of front_matter.rs and the new front_matter_signers.rs, in the real crate.

## How it was run

cargo test and cargo clippy on nexus-runtime lib with the docconv feature; cargo fmt check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

14 passed, 0 failed (1,529 other lib tests filtered out). cargo fmt -- --check exit 0. cargo clippy -D warnings -A unknown_lints exit 0 (the local toolchain 1.97 does not know one lint name another file allows; CI's newer stable does).

passed 14, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test --locked -p nexus-runtime --lib --features docconv front_matter

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti145-unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_094048Z_front-matter-nti145-unit_e88f5e9`
