# 2026-11-24_033552Z_claude-ui_14fc234-2 — Shared UI smoke test in Chromium with the setup wizard, light and dark (149 checks, axe-core)

- **Date (UTC) / duration:** 2026-11-24T03:35:52Z / 51.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The built UI against the demo bridge, with its real strict CSP: every view in both themes with axe-core (serious or critical findings fail), chat streaming, the Runtime tabs, the audit-chain check, a help topic, the client connection test and a settings draft, and the setup wizard in both themes (finish path with Check and use on a found program, which now goes through the shared checkProgramPath in the demo bridge; skip path at 560x860; close without saving). Fails on console errors, page errors and CSP violations.

## How it was run

After the build run above: node tests/ui-smoke.mjs --out <scratch>/smoke-rec-9 --shots in claude-ui, which starts vite preview on 127.0.0.1:4173 and drives headless Chromium. report.json and nine wizard screenshots (artifacts/wizard-screens/, copied by the bash wrapper in command.txt) are kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 51.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033552Z_claude-ui_14fc234-2`
