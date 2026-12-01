# 2026-12-01_021840Z_runtime_8ac6673 — nexus-runtime full suite after MPI-1/3/5 on merged main

- **Date (UTC) / duration:** 2026-12-01T02:18:40Z / 281.5 s
- **Requested by / task or thread:** MPI mid-prompt injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite (release) after adding derived user-turn markers, nexus_inject on /api/chat and /api/generate, injection in picture chats; includes tests/mpi_inject_http.rs and the tokenizer MPI-1 tests.

## How it was run

cargo test --release -p nexus-runtime on branch claude/project-thread-i2euww merged with origin/main

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 766, failed 1, skipped 3 (tests); exit code 101; duration 281.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `8ac6673bf55e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_021840Z_runtime_8ac6673`
