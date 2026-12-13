# 2026-12-13_055307Z_browser-agent-gate_444373c — NTI-77 route memory gate, second run (one site for both passes): held-out ten tasks twice, Qwen2.5-7B-Instruct on the na

- **Date (UTC) / duration:** 2026-12-13T05:53:07Z / 3951.4 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 444373cc206edbbad7bbc41e51347ab8ca1baebd (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

The NTI-77 gate again after fixing the gate test (444373cc): both passes now use one local site, so pages and tasks learned in pass 1 can match in pass 2 (the first run, 2026-12-13_051206Z, used a new port per pass and could replay nothing). Pass 1 only learns and acts like the NTI-87 held-out gate (a second sample of it; the first gave 6/10). Pass 2 may replay known steps without a model call. Gate: at least 30% fewer model calls in pass 2 and no fewer passed tasks.

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -- --ignored --nocapture --test-threads=1 gate_route_memory_repeat_ten_tasks_with_a_local_model (debug test binary at 444373cc, real headless Chromium through the CAP-306 broker, site on loopback as shop.test, in-memory route memory). Planner: Qwen/Qwen2.5-7B-Instruct-GGUF Q4_K_M (revision bb5d59e0, SHA-256 checked) on nexus-runtime release (sha256 prefix 3ce33f3b882cbd0d) on loopback port 11531.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 3951.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Start nexus-runtime serve --models-dir DIR_WITH_THE_7B_SHARDS --port 11531, then run gatemem.sh OUTDIR (in the artifact).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/outmem2/gatemem.sh`: other evidence
- `artifacts/outmem2/memory.json`: other evidence
- `artifacts/outmem2/memory.json.pass1.json`: other evidence
- `artifacts/outmem2/memory.json.pass2.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_055307Z_browser-agent-gate_444373c`
