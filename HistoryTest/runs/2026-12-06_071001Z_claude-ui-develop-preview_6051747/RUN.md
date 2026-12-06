# 2026-12-06_071001Z_claude-ui-develop-preview_6051747 — Local model servers, GitHub alternatives and more connectors click-through

- **Date (UTC) / duration:** 2026-12-06T07:10:01Z / 14.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6051747cc8a8e3679bfac1ae67ea4404afb12af3 / not recorded
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

Browser preview (mock bridge): local servers in Browse providers, LM Studio saved and tested, public http refused, self-hosted Gitea code server, Neon marked also in Antigravity, Codeberg/GitLab/self-hosted repositories linked, unknown host and traversal refused, local models in the picker, file picker for a non-GitHub repository

## How it was run

vite preview on 127.0.0.1:4173, Playwright script shoot.mjs (archived as artifact)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6051747cc8a8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_071001Z_claude-ui-develop-preview_6051747`
