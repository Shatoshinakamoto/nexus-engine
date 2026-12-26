# 2026-12-26_180234Z_browser-agent-gate_2f94d22 — NTI-134 fourth unseen set (10 tasks behind two menus) with the 7B, run once

- **Date (UTC) / duration:** 2026-12-26T18:02:34Z / 2686.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 2f94d2209a38ddc77527a8440198952914b055ae / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Does the browser agent find pages behind two-level menus on a set of tasks and pages that was never run before? At least 8 of 10 must pass.

## How it was run

Prebuilt test program (sha256 35da6bafdcf1...) run by itself, model Qwen2.5-7B-Instruct Q4_K_M (Qwen/Qwen2.5-7B-Instruct-GGUF bb5d59e0) on nexus-runtime (release build of 2026-12-20) over loopback, 4 CPU cores, headless Chromium, local test site as shop.test, temperature 0, 12 steps and 900 s per task, site scout, guards and page notes on. The set was written before the code was frozen and was run exactly once.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7 of 10, one short of the 8 needed (0 of 10 on the two earlier sets of this kind). The right page was found in 9 of 10 tasks, mostly with the first step. 43 model calls.

passed 7, failed 3, skipped not counted; duration 2686.0 s.

## Failures and analysis

tool-count: both pages of the list were opened, but the model counted only the last one and answered at once. late-cost: the page with the late fee was not opened; no page name matched the task's words clearly, and the model went between two pages. reminders: the right settings were chosen on the form, but the model clicked the list again instead of the Save button. All three are product limits, not test faults. The set is spent; a new gate needs a new set.

## Verdict: fail

No reason recorded.

## How to reproduce

cargo test -p nexus-proxy --test nti10_browser_agent gate_held_out_four_ten_tasks_with_a_local_model -- --ignored --exact --test-threads=1 --nocapture, with NEXUS_BROWSER_AGENT_ENDPOINT, NEXUS_BROWSER_AGENT_MODEL and the report variable set

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180234Z_browser-agent-gate_2f94d22`
