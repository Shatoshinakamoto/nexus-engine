# 2026-11-24_041524Z_claude-ui_2257ac1-2 — Shared UI smoke test in Chromium with the approvals inbox and left-running offer, light and dark (167 checks, axe-core)

- **Date (UTC) / duration:** 2026-11-24T04:15:24Z / 54.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, confirmations and approvals inbox
- **Commit / branch / PR:** 2257ac13401b8856dd941ed02b75983a3c261d2b / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The built UI against the demo bridge, with its real strict CSP: every view in both themes with axe-core (serious or critical findings fail), chat streaming, the Runtime tabs, the audit-chain check, a help topic, the client connection test, a settings draft and the setup wizard; new: Activity's Waiting for your answer inbox (an item seeded with ?pending-approval is listed with no allow button and goes away on Decline, and the empty state reads Nothing is waiting) and Home's Left running from last session offer (?left-running; Keep and Stop end it). Fails on console errors, page errors and CSP violations.

## How it was run

After the build run above: node tests/ui-smoke.mjs --out <scratch>/smoke-rec-11 --shots in claude-ui, which starts vite preview on 127.0.0.1:4173 and drives headless Chromium. report.json and nine wizard screenshots (artifacts/wizard-screens/, copied by the bash wrapper in command.txt) are kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 54.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm run build && node tests/ui-smoke.mjs --out ./smoke --shots

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/wizard-screens/dark-setup-done.png`: other evidence
- `artifacts/wizard-screens/light-setup-done.png`: other evidence
- `artifacts/wizard-screens/light-setup-find-nexus.png`: other evidence
- `artifacts/wizard-screens/light-setup-import.png`: other evidence
- `artifacts/wizard-screens/light-setup-models.png`: other evidence
- `artifacts/wizard-screens/light-setup-narrow.png`: other evidence
- `artifacts/wizard-screens/light-setup-ollama.png`: other evidence
- `artifacts/wizard-screens/light-setup-privacy.png`: other evidence
- `artifacts/wizard-screens/light-setup-welcome.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_041524Z_claude-ui_2257ac1-2`
