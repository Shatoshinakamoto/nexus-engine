# 2026-12-19_133714Z_runtime_cffe29b — NXDB-52 op route and store-writer jail; nexus-runtime lib tests

- **Date (UTC) / duration:** 2026-12-19T13:37:14Z / 25.9 s
- **Requested by / task or thread:** NXDB-52 catdb parity thread
- **Commit / branch / PR:** cffe29bcb780b5b3812216fffdcbc70cf1010e88 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

NXDB-52: /v1/nexus/nxdb/op route, the Landlock store-writer jail (writes only inside the store) and the real nxdb helper inside it, plus every nexus-runtime lib test.

## How it was run

cargo test -p nexus-runtime --lib with NXDB_BIN set to a release nxdb built from nexus-database e94ac02; kernel Landlock ABI 7.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1474, failed 0, skipped 10 (tests); exit code 0; duration 25.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NXDB_BIN=/abs/path/nxdb cargo test -p nexus-runtime --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_133714Z_runtime_cffe29b`
