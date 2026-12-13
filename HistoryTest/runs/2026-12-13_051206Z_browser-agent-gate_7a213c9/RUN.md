# 2026-12-13_051206Z_browser-agent-gate_7a213c9 — NTI-77 route memory gate with the NTI-87 held-out ten tasks: two passes, one memory, Qwen2.5-7B-Instruct on the native r

- **Date (UTC) / duration:** 2026-12-13T05:12:06Z / 2399.2 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 7a213c9e1567001c1ed1f992ed095e42df38f05a / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

The NTI-77 gate: the ten held-out tasks (new pages, never used to tune the agent) run twice with one route memory in the EMB-1 screen atlas. Pass 1 only learns (no goal is known yet) and acts exactly like the NTI-87 held-out gate, so its score is the NTI-87 held-out result (needs at least 8 of 10). Pass 2 may replay known steps without a model call. NTI-77 gate: at least 30% fewer model calls in pass 2 and no fewer passed tasks.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -- --ignored --nocapture --test-threads=1 gate_route_memory_repeat_ten_tasks_with_a_local_model (debug test binary, real headless Chromium through the CAP-306 broker, site on loopback as shop.test, in-memory route memory). Planner: Qwen/Qwen2.5-7B-Instruct-GGUF Q4_K_M (revision bb5d59e0, 2 shards, SHA-256 checked) on nexus-runtime release (sha256 prefix 3ce33f3b882cbd0d) on loopback port 11531.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 101; duration 2399.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Start nexus-runtime serve --models-dir DIR_WITH_THE_7B_SHARDS --port 11531, then run gatemem.sh OUTDIR (in the artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/outmem/gatemem.sh`: other evidence
- `artifacts/outmem/memory.json.pass1.json`: other evidence
- `artifacts/outmem/memory.json.pass2.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_051206Z_browser-agent-gate_7a213c9`
