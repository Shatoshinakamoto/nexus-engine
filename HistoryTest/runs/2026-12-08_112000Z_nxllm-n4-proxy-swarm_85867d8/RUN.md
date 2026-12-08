# 2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8 — NXLLM N4 exit gate: 2-node swarm split served through nexus-proxy

- **Date (UTC) / duration:** 2026-12-08T11:20:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 85867d846c15fe706054b41f22c95e3dcb39bb8b / not recorded
- **Area / components under test:** nxllm-n4-proxy-swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

N4 exit gate: a 2-node pipeline split serves one model over the proxy. Two real nexus-runtime serve nodes split Qwen3-0.6B Q8_0 (layers 0-14 here, 14-28 on the peer) through a local nexus-stuns relay; nexus-proxy forwards POST /v1/nexus/swarm/chat/completions to node A.

## How it was run

bash tests/real/runtime/swarm_chat_e2e.sh <models>/Qwen3-0.6B-Q8_0.gguf <work>/out (release binaries nexus-runtime, nexus-proxy, nexus-stuns at the commit; proxy on 127.0.0.1:48810 with --runtime-url to node A and NEXUS_MANAGEMENT_TOKEN). Plus cargo test -p nexus-proxy --lib swarm. Temperature 0.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

10/10 e2e checks pass: split = local answer, streamed = split, [DONE], plan has a peer stage, stop strings, tools refused 422, no token 401 at runtime; N4: proxy split = direct split, proxy stream = split, no token at proxy 401. Split answer 24 tokens in 1.3 s. Unit 1/1.

passed 11, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

bash tests/real/runtime/swarm_chat_e2e.sh <Qwen3-0.6B-Q8_0.gguf> <outdir>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e.log`: log of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/local.json`: result file
- `results/nexus-stuns.log`: result file
- `results/no-token.txt`: result file
- `results/node-a-serve.log`: result file
- `results/node-a-status.json`: result file
- `results/node-a-swarm.json`: result file
- `results/node-b-serve.log`: result file
- `results/node-b-status.json`: result file
- `results/node-b-swarm.json`: result file
- `results/proxy-no-token.txt`: result file
- `results/proxy-split-stream.sse`: result file
- `results/proxy-split.json`: result file
- `results/proxy.log`: result file
- `results/refused-tools.txt`: result file
- `results/split-stop.json`: result file
- `results/split-stream.sse`: result file
- `results/split.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8`
