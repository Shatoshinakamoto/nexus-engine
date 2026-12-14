# 2026-12-13_071854Z_browser-agent-gate_75f6a44 — NTI-132 7B gate: second held-out set (10 new tasks), need 8/10

- **Date (UTC) / duration:** 2026-12-13T07:18:54Z / 2369.4 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-132 gate, part 1: the browser agent with the NTI-132 loop guards (no-op repeat and toggle-undo refusal, third identical step refused, guessed same-site addresses refused with the start page's links, page cycles named and refused, auto-extract on the send-back, missing-page note and send-back, password filled flag) on 10 NEW held-out tasks on test-site pages reachable only through More -> Company. The tasks and pages were written before any model ran the NTI-132 agent on them. Planner: Qwen2.5-7B-Instruct Q4_K_M on the native nexus-runtime (loopback), greedy defaults of the gate. Need >= 8/10.

## How it was run

Ignored test gate_held_out_two_ten_tasks_with_a_local_model in crates/nexus-proxy/tests/nti10_browser_agent.rs, --test-threads=1, 12-step budget per task, real headless Chromium, loopback site shop.test; per-task report JSON in artifacts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 2369.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Start target/release/nexus-runtime serve --models-dir <dir with Qwen2.5-7B-Instruct-GGUF q4_k_m shards> --port 11531, then run artifacts/outho2/gateho2.sh <outdir>.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/outho2/gateho2.sh`: other evidence
- `artifacts/outho2/report-ho2.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_071854Z_browser-agent-gate_75f6a44`
