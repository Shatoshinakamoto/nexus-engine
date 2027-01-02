# 2026-12-26_150806Z_runtime_12526c4 — Runtime after the merge with the new check in front of every route (#594)

- **Date (UTC) / duration:** 2026-12-26T15:08:06Z / 56.6 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 12526c43939e74d0aff1ae573689293490a9c923 / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The runtime library, the share routes over HTTP, the hub lab, the swarm routes, the request gate and the integration tests.

## How it was run

cargo test, dev profile, pinned compiler.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are read from the test summaries in the log.

passed 1846, failed 0, skipped 13 (tests); exit code 0; duration 56.6 s.

## Failures and analysis

See the log.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-runtime with the --test names of command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150806Z_runtime_12526c4`
