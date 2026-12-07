# 2026-12-07_074626Z_settings-dict-v2-bench_0a06c74 — Settings dictionary v2: candidate measured against v1, then shipped with both tried

- **Date (UTC) / duration:** 2026-12-07T07:46:26Z / 1.5 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** 0a06c74953d72a3343396d35dda0d503072787e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** settings-dict-v2-bench (bench test)
- **Machine:** cloud container

## What was tested and why

Owner asked for a better dictionary only if a benchmark shows a gain. Candidate v2 (v1 + P2P-AI CLAUDE.md section 9 + generic project-memory words) compared with v1 on 8 bundles, 2 of them held out (IDE instructions, other repos' memory). First ordering (new text after v1) made small bundles 2.5-4% worse; new text first: -0.6% small, -18.8% held-out instructions. Shipped as id 2 with both dictionaries tried, so codes never get longer.

## How it was run

nexus-settings bench --dict FILE (results/bench-v1-control.json, bench-v2cand.json, bench-v2b.json); final = this commit's normal bench (bench-final.json, re-run here). Inputs: real redacted exports of seeded projects (instructions from the repos' CLAUDE.md, memory from docs/project-memory) + S0..S3.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

nexus-settings bench in/*.json [--dict v2.txt]

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/S0.json`: test project as it was given to the test
- `projects/input/S1.json`: test project as it was given to the test
- `projects/input/S2v.json`: test project as it was given to the test
- `projects/input/S3.json`: test project as it was given to the test
- `projects/input/ide-instr-nexus-mem.json`: test project as it was given to the test
- `projects/input/ide-instr-only.json`: test project as it was given to the test
- `projects/input/nexus-instr-p2p-mem.json`: test project as it was given to the test
- `projects/input/p2p-instr-only.json`: test project as it was given to the test
- `results/results/bench-final.json`: result file
- `results/results/bench-v1-control.json`: result file
- `results/results/bench-v2b.json`: result file
- `results/results/bench-v2cand.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_074626Z_settings-dict-v2-bench_0a06c74`
