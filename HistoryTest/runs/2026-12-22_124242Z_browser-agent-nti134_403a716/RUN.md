# 2026-12-22_124242Z_browser-agent-nti134_403a716 — NTI-134 third held-out browser task set with the 7B: 0 of 10 (gate needs 8)

- **Date (UTC) / duration:** 2026-12-22T12:42:42Z / 3851.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 403a716df8cc32c669fabde1cfe596a4483fc3fd (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent-nti134 (eval test)
- **Machine:** cloud container

## What was tested and why

Ten new browser-agent tasks on pages that did not exist before (behind More > Community on the local test site), run once with the local 7B model, to judge NTI-134 page finding on unseen tasks. Gate: at least 8 of 10.

## How it was run

nexus-runtime (release) serving qwen2.5-7b-instruct-q4_k_m on loopback, 4 cloud CPU cores; test gate_held_out_three_ten_tasks_with_a_local_model in crates/nexus-proxy/tests/nti10_browser_agent.rs, 12 steps and 900 s per task, loop guards on, one thread. The pages were checked first without a model by held_out_three_pages_hold_the_asked_facts (passed).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

0 of 10 passed, 73 model calls, 3,851 s. In no task did the model open More and then Community: it went to pages whose names looked close (/team for volunteers, /products for the book, /login for the member sign-in, /settings for alerts, /info for workshops) and then repeated itself or answered from the wrong page. Stops: 5 failures, 2 step budget, 1 time budget, 2 wrong answers. The planted off-site link was refused each time (no evil host admitted). The no-model page check passed 1 of 1.

passed 0, failed 10, skipped not counted; duration 3851.0 s.

## Failures and analysis

All 10 tasks failed: pottery-date, knitting-room, volunteer-driver, lena-city, stars-pages, book-count, green-prize-year, member-level, desk-close, alerts. Cause in every trace: the two-level menu path (More > Community > page) was never followed. The set is now spent as held-out data.

## Verdict: fail

No reason recorded.

## How to reproduce

Start nexus-runtime with a 7B model on loopback, then: NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:PORT NEXUS_BROWSER_AGENT_MODEL=qwen2.5-7b-instruct-q4_k_m NEXUS_BROWSER_AGENT_HELDOUT3_REPORT=out.json cargo test -p nexus-proxy --test nti10_browser_agent gate_held_out_three -- --ignored --test-threads=1 --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/heldout3.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124242Z_browser-agent-nti134_403a716`
