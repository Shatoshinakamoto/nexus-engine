# 2026-12-12_170308Z_browser-agent-gate_eb3fdc7 — NTI-10 gate smoke: 3 of the 20 tasks with Qwen2.5-1.5B-Instruct Q4_K_M (not the gate model)

- **Date (UTC) / duration:** 2026-12-12T17:03:08Z / not recorded
- **Requested by / task or thread:** NTI-10 browser agent (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** eb3fdc7416460e83acafc59493b68cc75993876d / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

A smoke run of the 20-task gate harness on 3 tasks (price-page2, faq, sku) with a small 1.5B model, to check the harness end to end with a real model and to see whether a small model is enough. The plan's gate needs a 7B model; this is not the gate.

## How it was run

nexus-runtime serve (release, native, CPU) on 127.0.0.1 with qwen2.5-1.5b-instruct-q4_k_m.gguf (the NTI-3 study's model). NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:11510 NEXUS_BROWSER_AGENT_MODEL=qwen2.5-1.5b-instruct-q4_k_m NEXUS_BROWSER_AGENT_ONLY=price-page2,faq,sku cargo test -p nexus-proxy --test nti10_browser_agent gate -- --ignored --nocapture. Budgets: 12 steps, 900 s per task. Every approval auto-approved (none came up). The CPU was shared with the NTI-3 compression study, so seconds are not a latency measurement.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

0 of 3 tasks passed. price-page2: stopped after 3 failures in a row (kept clicking element 6 on a page with 3 elements). faq: step budget (opened the right FAQ entry, then clicked the same summary 10 more times, toggling it). sku: step budget (clicked the same link repeatedly). 5-12 model calls per task, 58-174 s per task.

passed 0, failed 3, skipped not counted.

## Failures and analysis

Model capability, not the agent: every action the model chose ran as asked, the outcome lines were correct, and the page text the model needed was in its prompt. Follow-up idea (not built): tell the model when it repeats an action that did not change the page.

## Verdict: partial

Smoke of the harness with a model below the gate's size; harness works end to end, the model does not solve the tasks.

## How to reproduce

Start nexus-runtime serve with a 1.5B instruct GGUF, then run the command above.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/smoke15/gate-report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_170308Z_browser-agent-gate_eb3fdc7`
