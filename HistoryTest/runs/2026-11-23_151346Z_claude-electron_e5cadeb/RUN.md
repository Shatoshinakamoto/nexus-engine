# 2026-11-23_151346Z_claude-electron_e5cadeb — Headless Electron smoke test of the built app (19 checks)

- **Date (UTC) / duration:** 2026-11-23T15:13:46Z / 3.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** e5cadebc8c1661fcb8b243db2910c449aafb3c2f / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The built NEXUS Desktop (Electron 45.4.1) end to end: the shared UI on app://nexus/, the renderer's isolation and Chromium sandbox (seccomp), DevTools off, the strict CSP, the app starting the real nexus-proxy from target/release on its own port, a bridge call and a streamed chat reply through the proxy's mock upstream, native approvals (Cancel default, decline does nothing, allow runs once) recorded in a verified audit chain, refused method names and oversized or non-JSON payloads, the catalog privacy switch, no network or file access from the page, blocked navigation, windows and frames, denied permissions, no console errors, owner-only data files, a clean quit that stops the proxy, and no request to any outside host or to a canary HTTP proxy set in every proxy variable (with NODE_USE_ENV_PROXY=1).

## How it was run

As the unprivileged user claude (so Chromium's sandbox is on) under xvfb-run: node test/electron-smoke.mjs --out <folder>. Playwright 1.63 starts the app with a fresh temporary data folder and a pre-written claude-desktop.json on free ports (mockUpstream true, catalog search off), --log-net-log for Chromium's network log, NODE_OPTIONS removed. The native dialog is answered by replacing dialog.showMessageBox in the main process through Playwright (no test hook in the product). Note: Playwright adds --remote-debugging-port and --inspect, which the packaged app will refuse through fuses (PR 5).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 3.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm run build && cd ../claude-electron && npm ci && npm run build && cargo build --release -p nexus-proxy (from the repository root) && xvfb-run -a node test/electron-smoke.mjs --out test-output/smoke (as a normal user)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/main-process.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-smoke-out.fXsueB/claude-desktop.json`: result file
- `results/nexus-smoke-out.fXsueB/main-process.log`: result file
- `results/nexus-smoke-out.fXsueB/netlog.json`: result file
- `results/nexus-smoke-out.fXsueB/results.json`: result file
- `results/nexus-smoke-out.fXsueB/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_151346Z_claude-electron_e5cadeb`
