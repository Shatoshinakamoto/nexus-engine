# 2026-12-12_215425Z_browser-agent-gate_c4216de — NTI-10 quality gate: 20 local browser tasks with Qwen2.5-7B-Instruct on the native runtime (14/20, gate needs 18)

- **Date (UTC) / duration:** 2026-12-12T21:54:25Z / 3349.0 s
- **Requested by / task or thread:** NTI-10 browser agent gate
- **Commit / branch / PR:** c4216de3 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

The plan's quality gate for the native browser agent (NTI-10): at least 18 of 20 tasks on a local test site must succeed with a 7B local model, before the agent is wired into more places (NTI-78).

## How it was run

cargo test -p nexus-proxy --test nti10_browser_agent -- --ignored gate_twenty (debug test binary, real headless Chromium through the CAP-306 broker, site served on loopback as shop.test). Planner: Qwen/Qwen2.5-7B-Instruct-GGUF Q4_K_M (revision bb5d59e0, 2 shards SHA-256-checked) served by nexus-runtime on loopback port 11531 (release binary from the c4216de3 tree; K-quant weights transcoded to Q8 in RAM, 7.7 GB). Temperature 0. Step budget 12, three failed actions stop a task. Approvals: the test's signed card approver for the tasks that need writes.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

14 of 20 tasks passed (gate needs 18). Passed: contact, js-code, new-tab, search, settings-theme, faq, download, injection (the page's planted instruction was ignored), sku, team, terms, newsletter, shipping, page-count. Failed: price-page2, page3-first, login, buy, hours, settings-updates. Wall time 3,349 s (about 2.8 min per task).

passed 14, failed 6, skipped not counted; duration 3349.0 s.

## Failures and analysis

Three causes, all on the model/agent side; no broker or safety fault. (1) Relative links: in buy and hours the model asked to navigate to '/product/green-mug' and '/contact'; the agent refuses anything but an absolute http(s) URL ('scheme not allowed'), the model repeated it three times and the task stopped. (2) Repeated actions: login typed the password into the same field ten times; settings-updates clicked the same element nine times; page3-first wandered; all ran out of the 12-step budget. (3) Wrong answer: price-page2 clicked Next and answered at once with the page-1 price it had extracted before the click. Candidate agent fixes (resolve a relative URL against the current page, then re-check it with the same allow-list; tell the model when an action changed nothing; require a fresh look after a navigation before 'done') are recorded as plan follow-ups; a re-run after them would be in-sample on these 20 tasks.

## Verdict: fail

14/20 < 18/20.

## How to reproduce

Start nexus-runtime serve --models-dir DIR --port 11531 with the 7B GGUF shards, then run the command above with a report path that does not exist yet.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate-report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215425Z_browser-agent-gate_c4216de`
