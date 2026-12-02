# 2026-12-02_065820Z_runtime-nns_1a757ec — nexus-runtime lib + nns_moe tests and clippy for 2-bit copies and the sidecar

- **Date (UTC) / duration:** 2026-12-02T06:58:20Z / 1200.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 part 2)
- **Commit / branch / PR:** 1a757ec50731f1eda2e88c8f34c4f9fc99312809 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Unit and synthetic-model tests for Q2A quantise/matvec, bits=2 setting parsing, copy encodings, 2-bit elastic runs, and the sidecar (matches RAM copies exactly; refuses damaged index, truncation, another model, links, overwrite; verify finds a flipped byte).

## How it was run

At 6895482d: cargo clippy --release -p nexus-runtime --lib --tests --bins (3 type-complexity warnings in new code), cargo test --release -p nexus-runtime --lib (full), cargo test --release -p nexus-runtime --test nns_moe. At this commit (type aliases only): clippy clean for the new files, cargo test --lib neuro_elastic and --test nns_moe rerun.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Full lib: 892 passed, 0 failed, 3 ignored. nns_moe: 9 passed. After the clippy fix: neuro_elastic 6 passed, nns_moe 9 passed, no clippy warnings in neuro_elastic.rs or neuro_q2a_sidecar.rs.

passed 907, failed 0, skipped 3; duration 1200.0 s.

## Failures and analysis

None.

## Verdict: pass

All tests pass; the clippy findings were fixed.

## How to reproduce

cargo test --release -p nexus-runtime --lib && cargo test --release -p nexus-runtime --test nns_moe

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cli_help.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy.txt`: log of the run
- `logs/lib.txt`: log of the run
- `logs/lib2.txt`: log of the run
- `logs/nns_moe.txt`: log of the run
- `logs/nns_moe2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_065820Z_runtime-nns_1a757ec`
