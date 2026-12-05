# 2026-12-05_200057Z_claude-ui-develop-preview_b2fd33c — Develop chat click-through: context window, environment bar, modes, message actions (DEV-13..DEV-16)

- **Date (UTC) / duration:** 2026-12-05T20:00:57Z / 17.7 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** b2fd33cbe63ba14fdcdc3821b574c47a4465210e / claude/project-thread-lyy4qa
- **Area / components under test:** claude-ui-develop-preview (e2e test)
- **Machine:** cloud container

## What was tested and why

The earlier Claude-layout checks plus: a reply arrives in a prompt-card chat, the environment bar shows, Plan mode can be picked, run settings open, the Context window panel opens and lists its parts, and message actions show on hover; no page errors.

## How it was run

vite build + vite preview on 127.0.0.1:4173 with the mock bridge; Playwright Chromium 1440x1000; script in artifacts/. Screenshots are not committed (images); they were shared with the owner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npx vite build && npx vite preview --host 127.0.0.1 --port 4173 & node <run>/artifacts/shoot.mjs /tmp/devshots2

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/shoot.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200057Z_claude-ui-develop-preview_b2fd33c`
