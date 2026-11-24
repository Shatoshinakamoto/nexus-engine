# 2026-11-24_033650Z_claude-electron_14fc234-2 — Electron smoke test with the new port choice (23 checks)

- **Date (UTC) / duration:** 2026-11-24T03:36:50Z / 8.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The headless Electron smoke test of the built app, unchanged in what it checks (the window, bridge, CSP, isolation, the proxy and the MCP gateway in a utility process, streamed chat, native approvals, payload caps, privacy switch, blocked navigation and permissions, owner-only data, the quit, and a second launch on a fresh data folder: nothing starts before the setup is skipped). Changed: the test takes its ports from 20000 to 29999, bound once to see that they are free, outside the kernel's own range, and never the same port twice in a run, instead of asking the kernel for any free port; results.json lists the ports used.

## How it was run

Run as an ordinary user (su claude): env -u NODE_OPTIONS xvfb-run -a node test/electron-smoke.mjs --out <folder> in claude-electron, after the build above. The gateway runs claude-ui/tests/support/mcp-echo-server.mjs with this Node.js.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-smoke-out.Z72gMp/claude-desktop.json`: result file
- `results/nexus-smoke-out.Z72gMp/main-process.log`: result file
- `results/nexus-smoke-out.Z72gMp/netlog-first-run.json`: result file
- `results/nexus-smoke-out.Z72gMp/netlog.json`: result file
- `results/nexus-smoke-out.Z72gMp/results.json`: result file
- `results/nexus-smoke-out.Z72gMp/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033650Z_claude-electron_14fc234-2`
