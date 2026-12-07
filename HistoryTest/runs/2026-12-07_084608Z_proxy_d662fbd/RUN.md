# 2026-12-07_084608Z_proxy_d662fbd — LC-43 model warm-up: first chat token cold vs after a load-only call (runtime direct and through the proxy)

- **Date (UTC) / duration:** 2026-12-07T08:46:08Z / not recorded
- **Requested by / task or thread:** Find latency improvements (LC-43)
- **Commit / branch / PR:** d662fbd25d97effebc0eef6c97bdeb181db090d2 / not recorded
- **Area / components under test:** proxy (bench test)
- **Machine:** cloud container

## What was tested and why

The runtime loads a model on its first request; a K-quant GGUF is transcoded at load, so the first message waited for it. Measure what loading while the person types saves.

## How it was run

nexus-runtime serve on a scratch models folder (Qwen2.5 0.5B Q8_0 and Q4_K_M copies) + nexus-proxy (--runtime-url, --ollama-url both the runtime). Each try: unload (keep_alive 0), drop the page cache, then either stream a 4-token chat (cold) or POST /api/generate without a prompt first and then stream it. Scripts /tmp/ttft.py (runtime direct) and /tmp/ttft_px.py (through the proxy).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime direct: Q8_0 (mmap, no transcode) 0.76-0.79 s cold vs warm-up 0.18-0.22 s + 0.57-0.63 s; Q4_K_M 7.2-7.4 s cold vs warm-up 6.5-6.7 s + 0.51-0.53 s. Through the proxy, Q4_K_M: 8.5-10.1 s cold vs proxy load-only 5.3-6.2 s + 2.9-3.0 s first token (the rest is the proxy's packed prompt).

passed 4, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Kept: on transcoded models the load moves out of the first message's wait.

## How to reproduce

Check out commit `d662fbd25d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lc43_e2e.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_084608Z_proxy_d662fbd`
