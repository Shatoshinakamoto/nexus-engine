# 2026-12-26_210919Z_browser-agent-gate_fc83fa9 — Browser agent, the 20-task gate with the 7B after NTI-157: 20 of 20

- **Date (UTC) / duration:** 2026-12-26T21:09:19Z / 3641.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** fc83fa96be2c3444a97c77e27be107138e7766e5 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether the NTI-157 changes keep the 20 practice tasks (gate: at least 18). The agent was improved on these tasks, so they show no loss, not reach.

## How it was run

gate_twenty_local_tasks_with_a_local_model, frozen test program (SHA-256 a76a47d6a154ffbd9e2ea7026af195e6db66653966d4c13d8e0247fb2b29d968), Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime over loopback, 4 CPU cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20 of 20 passed, 89 model calls (77 in the run before NTI-157).

passed 20, failed 0, skipped not counted; duration 3641.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:11436 NEXUS_BROWSER_AGENT_MODEL=qwen2.5-7b-instruct-q4_k_m NEXUS_BROWSER_AGENT_REPORT=out.json cargo test -p nexus-proxy --test nti10_browser_agent gate_twenty -- --ignored --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate20.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate20.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210919Z_browser-agent-gate_fc83fa9`
