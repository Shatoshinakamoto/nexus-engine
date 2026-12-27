# 2026-12-26_180233Z_browser-agent-gate_2f94d22 — Browser agent 20-task gate with the 7B after NTI-134, NTI-155 and NTI-156

- **Date (UTC) / duration:** 2026-12-26T18:02:33Z / 3444.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 2f94d2209a38ddc77527a8440198952914b055ae / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

The plan's quality gate for the browser agent: 20 tasks, at least 18 must pass. The code was frozen before the run.

## How it was run

Prebuilt test program (sha256 35da6bafdcf1...) run by itself, model Qwen2.5-7B-Instruct Q4_K_M (Qwen/Qwen2.5-7B-Instruct-GGUF bb5d59e0) on nexus-runtime (release build of 2026-12-20) over loopback, 4 CPU cores, headless Chromium, local test site as shop.test, temperature 0, 12 steps and 900 s per task, site scout, guards and page notes on.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20 of 20 pass (18 needed; 18 of 20 on 2026-12-13). 77 model calls, 172 s per task on average. Two passes came from runs that did not finish by themselves: page3-first was answered by the last question; download had saved the file, but the final text said that the file is not available, which is wrong (fixed after this run: the step now names a finished download).

passed 20, failed 0, skipped not counted; duration 3444.0 s.

## Failures and analysis

None by the gate's rule. See the wrong closing text of the download task above.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-proxy --test nti10_browser_agent gate_twenty_local_tasks_with_a_local_model -- --ignored --exact --test-threads=1 --nocapture, with NEXUS_BROWSER_AGENT_ENDPOINT, NEXUS_BROWSER_AGENT_MODEL and the report variable set

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gate20.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate20.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180233Z_browser-agent-gate_2f94d22`
