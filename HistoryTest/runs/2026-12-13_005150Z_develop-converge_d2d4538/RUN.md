# 2026-12-13_005150Z_develop-converge_d2d4538 — NTI-82 real folder: converge on the nexus-engine checkout (4 built rows, 2 unbuilt)

- **Date (UTC) / duration:** 2026-12-13T00:51:50Z / 6.6 s
- **Requested by / task or thread:** NTI-82
- **Commit / branch / PR:** d2d453862992761da185f490fc2003b3ed5cff7f / not recorded
- **Area / components under test:** develop-converge (e2e test)
- **Machine:** cloud container

## What was tested and why

Real-folder check of converge: six roadmap rows of this repository on a scratch board, four built (NTI-95, NTI-78, NTI-5, NTI-82) and two not built on main (NTI-110 runtime browse route, NTI-103 MCP-NX desktop cards). Pass = exactly the two unbuilt rows are left, nothing added (dry run), folder not truncated. Also records wall time and files read on a large real folder.

## How it was run

scripts/research/nti82_real_repo_smoke.sh with the debug nexus-develop binary built from this commit, against the repository root (read only). The cloud CPU was shared with the NTI-80 model study while this ran, so the wall time is an upper bound.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo build -p claude-rust-core --bin nexus-develop && cd .. && scripts/research/nti82_real_repo_smoke.sh claude-rust/target/debug/nexus-develop .

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_005150Z_develop-converge_d2d4538`
