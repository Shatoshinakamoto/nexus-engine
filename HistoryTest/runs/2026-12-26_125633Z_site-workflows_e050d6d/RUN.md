# 2026-12-26_125633Z_site-workflows_e050d6d — The commands of the site guide 'Workflows and missions' against a real nexus-proxy

- **Date (UTC) / duration:** 2026-12-26T12:56:33Z / 0.1 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** e050d6d075dad44849e91b1690def79e489e71c1 (plus uncommitted changes) / not recorded
- **Area / components under test:** site-workflows (e2e test)
- **Machine:** cloud container

## What was tested and why

The step workflow route /nexus/workflows/execute (finishing, pausing on an unknown tool, pausing a write step in a sandboxed run) and the job records /v1/nexus/workflows (token, foreign origin, same number twice, circle of tasks, other tenant, lease, result, check, events, cancel). The page states what these routes answer, so each answer is compared.

## How it was run

workflows-page-check.py starts the release build of nexus-proxy on 127.0.0.1 with an empty database in a temporary folder and a random management token, sends 17 requests and compares status and named fields. Linux, no model, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release --locked -p nexus-proxy, then python3 -I artifacts/workflows-page-check.py target/release/nexus-proxy (the script is in this folder)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/workflows-page-check.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125633Z_site-workflows_e050d6d`
