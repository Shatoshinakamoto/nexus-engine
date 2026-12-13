# 2026-12-13_041453Z_browser-agent-gate_7a213c9 — NTI-87: NTI-10 20-task browser gate re-run after the fixes, Qwen2.5-7B-Instruct on the native runtime

- **Date (UTC) / duration:** 2026-12-13T04:14:53Z / 3413.1 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 7a213c9e1567001c1ed1f992ed095e42df38f05a / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Re-run of the NTI-10 quality gate (at least 18 of 20 tasks on the local test site) after the NTI-87 fixes: relative links resolved against the current page with the same allow-list and scheme checks, a note when an action repeats or the page did not change, and one send-back of an answer read before leaving the page that held it. First run (2026-12-12_215425Z_browser-agent-gate_c4216de) got 14/20. These 20 tasks are in-sample after tuning; the held-out ten are checked in the NTI-77 memory gate run (its pass 1).

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -- --ignored --nocapture --test-threads=1 gate_twenty_local_tasks_with_a_local_model (debug test binary, real headless Chromium through the CAP-306 broker, site on loopback as shop.test). Planner: Qwen/Qwen2.5-7B-Instruct-GGUF Q4_K_M (revision bb5d59e0, 2 shards, SHA-256 checked) on nexus-runtime release (sha256 prefix 3ce33f3b882cbd0d, built 2026-12-12 from the c8b35af5 tree) on loopback port 11531.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 3413.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Start nexus-runtime serve --models-dir DIR_WITH_THE_7B_SHARDS --port 11531, then run gate20.sh OUTDIR (in the artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/out20/gate20.sh`: other evidence
- `artifacts/out20/report20.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_041453Z_browser-agent-gate_7a213c9`
