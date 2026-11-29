# 2026-11-29_050711Z_fuse_02de684 — Fuse backend: route tests, native backend regression, runtime and ollama unit tests

- **Date (UTC) / duration:** 2026-11-29T05:07:11Z / 71.4 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 02de6845a5f26deb31cd8c299b8b4a180b715382 / claude/project-thread-yvsmdq
- **Area / components under test:** fuse (integration test)
- **Machine:** cloud container

## What was tested and why

New N-model fuse (fuse_native.rs, NativeWork::Fuse, POST /v1/nexus/jobs/fuse) and regressions of the existing native backends

## How it was run

bash fuse-unit.sh (cargo tests in sequence)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 695, failed 0, skipped 3 (tests); exit code 0; duration 71.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd crates/nexus-runtime && cargo test --test fuse_native && cargo test --test native_backends && cargo test --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_050711Z_fuse_02de684`
