# 2026-12-26_200842Z_browser-agent-gate_fc83fa9 — Browser agent, fifth unseen set of 10 tasks, run once with the 7B (NTI-157, NTI-134): 8 of 10, goal met

- **Date (UTC) / duration:** 2026-12-26T20:08:42Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** fc83fa96be2c3444a97c77e27be107138e7766e5 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Ten new questions on a pet clinic site part behind a two-level menu, written before the run and never used before. Goal set beforehand: at least 8 of 10.

## How it was run

nti10_browser_agent.rs, gate_held_out_five_ten_tasks_with_a_local_model, one run of the frozen test program (SHA-256 a76a47d6a154ffbd9e2ea7026af195e6db66653966d4c13d8e0247fb2b29d968) with Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime over loopback, headless Chromium, 4 CPU cores. The reading order of the site scout was not looked at on this set before the run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

8 of 10 passed, 44 model calls. The goal of 8 is met. The set is now used up.

passed 8, failed 2, skipped not counted.

## Failures and analysis

bird-vet: the scout ignores words under four letters, so 'vet' did not count, no page was named clearly and the model went round the product pages. latest-notice: the right page was opened, but the model took the last line of an unsorted list instead of the newest date.

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:11436 NEXUS_BROWSER_AGENT_MODEL=qwen2.5-7b-instruct-q4_k_m NEXUS_BROWSER_AGENT_HELDOUT5_REPORT=out.json cargo test -p nexus-proxy --test nti10_browser_agent gate_held_out_five -- --ignored --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate5.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200842Z_browser-agent-gate_fc83fa9`
