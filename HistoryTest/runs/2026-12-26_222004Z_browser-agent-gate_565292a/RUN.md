# 2026-12-26_222004Z_browser-agent-gate_565292a — Route memory gate (NTI-133) with the 7B, stopped after 12 of 20 task runs: memory made repeated tasks longer

- **Date (UTC) / duration:** 2026-12-26T22:20:04Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 565292a726c49b1087efbf8c64b0c16ed04da4d3 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a second run of ten used tasks with one route memory needs at least 30% fewer model calls. The two misses of the fifth unseen set (NTI-158) ran first.

## How it was run

Frozen test program of this commit, Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime over loopback, 4 CPU cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

dev5: bird-vet passes, latest-notice fails (1 of 2). Memory gate, first pass: 8 of 10, 59 model calls. Second pass, stopped by hand after 2 tasks: careers 3 to 6 steps, event-date 2 to 8 steps. Not a finished gate.

passed 11, failed 3, skipped not counted.

## Failures and analysis

Two causes. A remembered answer page switched the site scout off although no known step started on the start page. A page opened by its address was stored in the spelling the model used and could be replayed only when the current page linked to it. Also seen: a click on a drop-down list gave no useful message (gift), and the text of closed page sections was not shown (warranty).

## Verdict: fail

No reason recorded.

## How to reproduce

cargo test -p nexus-proxy --test nti10_browser_agent gate_route_memory_repeat -- --ignored --nocapture with NEXUS_BROWSER_AGENT_ENDPOINT, _MODEL and _MEMORY_REPORT

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev5.log`: log of the run
- `logs/mem-stopped.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222004Z_browser-agent-gate_565292a`
