# 2026-12-22_122805Z_runtime-media-plan_46ef1b5 — After the lint fix, the mender fix and the merge of main: planner and route tests, lint, script tests, docs checks, end-

- **Date (UTC) / duration:** 2026-12-22T12:28:05Z / 72.9 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E1..E5, LTX-X1)
- **Commit / branch / PR:** 46ef1b55aadffd9024f2e069a9a0a789383ff912 / not recorded
- **Area / components under test:** runtime-media-plan (integration test)
- **Machine:** cloud container

## What was tested and why

The media job planner (media_plan.rs, media_plan_route.rs) after four lint-only edits, the conflict mender after its counting fix, and the whole tree after merging 17 commits from main. The run repeats the planner unit tests and the live route test, clippy with warnings as errors on the planner's targets, the format check, the fit script's and the mender's tests, the marker check, the coverage audit, the roadmap census check, and end-to-end tiers 1 and 2.

## How it was run

The script saved in logs/engine-final.sh from the repository root. Before it: cargo build --release for nexus-proxy, nexus-runtime, nexus-ollama, nexus-ir and nexus-ternary; npm ci --ignore-scripts and npm run build; a .venv with research/weight-compiler/requirements.txt, as the CI jobs do. Workspace-wide clippy and the workspace test suite were not run here.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15 planner unit tests, 1 live route test, 13 fit-script tests and 28 mender tests pass; clippy and the format check are clean on the planner's targets; 0 conflict markers; coverage audit and census check pass; end-to-end tier 1 100 of 100 and tier 2 100 of 100.

passed 257, failed 0, skipped 0; exit code 0; duration 72.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the script saved in logs/engine-final.sh from the repository root after the three build steps named above.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/engine-final.sh`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_122805Z_runtime-media-plan_46ef1b5`
