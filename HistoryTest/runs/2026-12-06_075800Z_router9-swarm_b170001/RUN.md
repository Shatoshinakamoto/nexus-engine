# 2026-12-06_075800Z_router9-swarm_b170001 — Live warm pool, swarm combo and router-model requests

- **Date (UTC) / duration:** 2026-12-06T07:58:00Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** b170001f901724216928ba900a9269d18e48cc72 / not recorded
- **Area / components under test:** router9-swarm (e2e test)
- **Machine:** cloud container

## What was tested and why

Apply a 3-model warm pool, then send real requests through a swarm combo (lead delegates to warm helpers) and a smart combo with a local router model.

## How it was run

Same box. Pool qwen3:1.7b + llama3.2:3b + qwen3:0.6b at 16384 ctx, keep_alive -1. swarm-q: lead qwen3:1.7b. smart-local: router_model qwen3:0.6b. Client script ask.py in artifacts.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Pool: 3 warm with no expiry. swarm-q answered the three-reports task correctly (45) in 75 s with 1 delegation to qwen3:0.6b and 0 model loads. Earlier swarm-local (llama3.2:3b lead) got 45 only via the helper fallback after the lead's 500. Router model picked qwen3:1.7b (confidence 0.80) for a code prompt and a story prompt.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

llama3.2:3b is a poor swarm lead (see bench run 1); router model choice did not vary between prompts on these small models.

## Verdict: pass

Pool, swarm and router model worked end to end against real models.

## How to reproduce

Run nexus-router9 with the config in input, then python3 ask.py.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ask.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/diff.patch`: unified diff from the test project (input) to the finished project (output)
- `projects/input/cfg2.json`: test project as it was given to the test
- `projects/output/router-model.txt`: finished project after the run
- `projects/output/swarm-q.txt`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_075800Z_router9-swarm_b170001`
