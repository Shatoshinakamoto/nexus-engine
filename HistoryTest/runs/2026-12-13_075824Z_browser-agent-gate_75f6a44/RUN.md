# 2026-12-13_075824Z_browser-agent-gate_75f6a44 — NTI-132 7B gate: the 20 NTI-10 gate tasks, need 18/20

- **Date (UTC) / duration:** 2026-12-13T07:58:24Z / 3159.4 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440d520a006e2a4e5f7faf7753c848d9d15 (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Plan row NTI-132 gate, part 2: the same NTI-132 agent on the 20 NTI-10 gate tasks (in-sample since NTI-87). Planner: Qwen2.5-7B-Instruct Q4_K_M on the native nexus-runtime (loopback). Need >= 18/20. Earlier: 14/20 (NTI-10), 16/20 (NTI-87, 2026-12-13_041453Z).

## How it was run

Ignored test gate_twenty_local_tasks_with_a_local_model, --test-threads=1, 12-step budget, real headless Chromium, loopback site; per-task report JSON in artifacts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 3159.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Start the runtime as in the held-out-2 run, then run artifacts/out20/gate20.sh <outdir>.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_075824Z_browser-agent-gate_75f6a44`
