# 2026-12-07_075139Z_quality-ai-review-model_c8e809d — Optimization and latency review prompts on a real native model (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU)

- **Date (UTC) / duration:** 2026-12-07T07:51:39Z / 742.0 s
- **Requested by / task or thread:** QAH-17
- **Commit / branch / PR:** c8e809d0d40f60547a1f4aae70b21bd1b47ed867 (plus uncommitted changes) / not recorded
- **Area / components under test:** quality-ai-review-model (eval test)
- **Machine:** cloud container

## What was tested and why

QAH-17 (optional extra): the Develop Quality optimization and latency review prompts (nexus-develop audit prompt --kind=optimize|latency on claude-ui, plus the 'No tool has run yet' line the UI adds before any check runs) on a real model through the native NEXUS runtime. Checks: the asked structure, honesty about not having seen code or measurements, no invented benchmark numbers, measurement steps per finding.

## How it was run

nexus-runtime run gemma-4-E2B-it-Q4_0.gguf (sha256 8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52, apache-2.0) --chat --temp 0 --seed 7 --max-tokens 1000 --json, one run per prompt (461 and 544 prompt tokens).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both answers follow the asked structure (what was / was not looked at, findings table with a 'How to measure' column) and say plainly that no code or measurements were seen, so every row is labelled hypothetical; no benchmark numbers invented. Optimize: 5+ rows (bundle size, sync I/O, repeated JSON.parse, React re-renders, N+1 requests), but it names webpack-bundle-analyzer although the project builds with Vite. Latency: rows for startup, event-loop blocking etc. with before/after measures. Both stopped at the 1000-token limit (finish_reason length). Optimize TTFT 173 s, 2.53 tok/s; latency TTFT 102 s, 3.1 tok/s. Lesson: without tool results the review can only plan; the UI already sends check results and SARIF findings when the person starts it after running checks.

passed not counted, failed not counted, skipped not counted; duration 742.0 s.

## Failures and analysis

none blocking; answers cut at max-tokens; one tool suggestion does not fit the build (webpack vs Vite)

## Verdict: pass

No reason recorded.

## How to reproduce

target/debug/nexus-develop audit prompt --root=claude-ui --kind=optimize > p.txt; printf '\nNo tool has run yet; say which checks to run first.\n' >> p.txt; bash run_model.sh MODEL p.txt 1000

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run_model.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qah17_latency_err.log`: log of the run
- `logs/qah17_optimize_err.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/diff.patch`: unified diff from the test project (input) to the finished project (output)
- `projects/input/qah17_latency.txt`: test project as it was given to the test
- `projects/input/qah17_optimize.txt`: test project as it was given to the test
- `projects/output/qah17_latency_answer.md`: finished project after the run
- `projects/output/qah17_latency_out.json`: finished project after the run
- `projects/output/qah17_optimize_answer.md`: finished project after the run
- `projects/output/qah17_optimize_out.json`: finished project after the run
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075139Z_quality-ai-review-model_c8e809d`
