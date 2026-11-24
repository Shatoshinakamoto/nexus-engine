# 2026-11-23_231058Z_claude-ui_7ceaacf — Shared UI smoke test in Chromium with the setup wizard, light and dark (149 checks, axe-core)

- **Date (UTC) / duration:** 2026-11-23T23:10:58Z / 54.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The built UI against the demo bridge, with its real strict CSP: every view in both themes with axe-core (serious or critical findings fail), chat streaming, the Runtime tabs, the audit-chain check, a help topic, the client connection test and a settings draft; and, new, the setup wizard in both themes. Finish path: every step heading is shown and focused (WCAG 2.4.3) and checked with axe; the Studio import preview with the engine state switch; Check and use on a found program; Ollama found on its port; a model download to 'Downloaded.' and the default model radio; both privacy switches off; the Done summary of what asks and the engine state file; Finish opens Chat with the chosen model and the proxy running. Skip path at 560x860: no horizontal scroll, the 'Skip setup?' dialog checked with axe, then Home with nothing else changed and the proxy running. Close path of a wizard opened again from Home: 'Close setup without saving?' checked with axe, nothing saved. Fails on console errors, page errors and CSP violations.

## How it was run

After the build run above: node tests/ui-smoke.mjs --out <scratch>/smoke-rec-8 --shots in claude-ui, which starts vite preview on 127.0.0.1:4173 and drives headless Chromium. report.json and nine wizard screenshots (artifacts/wizard-screens/, copied by the bash wrapper in command.txt) are kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 54.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231058Z_claude-ui_7ceaacf`
