# 2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2 — NXLLM N4: graph editor router/cluster/peer nodes drive the swarm split

- **Date (UTC) / duration:** 2026-12-08T11:45:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** 38c4ad285bd8f91f30dacbad4c01c8f1acecc071 / not recorded
- **Area / components under test:** nxllm-n4-graph-swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

N4 row 'The graph editor's cluster/router nodes drive it directly'. The desktop graph library (compileSwarmRun + swarmGenerateBody, the same code the Run graph button calls) turns a router -> cluster -> peer graph into a split request; it is sent to the runtime's /v1/nexus/swarm/generate on two real serve nodes (Qwen3-0.6B Q8_0) and must equal the split chat answer. Also re-runs the N4 proxy exit-gate checks.

## How it was run

bash tests/real/runtime/swarm_chat_e2e.sh <models>/Qwen3-0.6B-Q8_0.gguf <work>/out2; claude-ui unit: npx tsx --import ./tests/support/register.mjs --test tests/unx-swarm.test.ts. Temperature 0.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

e2e 12/12 (graph compiles to stages=1 on m.gguf; graph-run text equals split answer, plan layers 0-14 here, 14-28 peer; proxy checks 3/3). claude-ui swarm graph unit tests 10/10 (compile, refusals incl. path names, import drops unknown kinds). The desktop button click itself is a PC-pass click-through item.

passed 22, failed 0, skipped 0.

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
- `logs/ui-unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/graph-body.json`: result file
- `results/graph-run.json`: result file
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

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2`
