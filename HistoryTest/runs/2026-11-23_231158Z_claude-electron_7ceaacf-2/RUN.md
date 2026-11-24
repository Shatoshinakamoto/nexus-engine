# 2026-11-23_231158Z_claude-electron_7ceaacf-2 — Electron smoke test with a fresh install and the bundled MCP gateway (23 checks)

- **Date (UTC) / duration:** 2026-11-23T23:11:58Z / 8.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The headless Electron smoke test of the built app: the window, bridge, CSP, isolation, the proxy and the MCP gateway in a utility process, streamed chat, native approvals, payload caps, privacy switch, blocked navigation and permissions, owner-only data and the quit; and, new, a second launch on a fresh data folder whose settings say setupDone false: check 20 'a fresh install opens the setup wizard and starts nothing by itself' (the wizard's heading; after 2 s the proxy and gateway are stopped, their ports closed, and the proxy log says 'Not started automatically: the first-run setup is not finished yet.'), check 21 'skipping the setup saves only that it is done, then starts the proxy and the gateway' (Skip setup and its dialog, then Home, both services running, setupDone true and every other setting unchanged), check 22 'quitting after the setup stops what it started, with no page errors' (PIDs gone, ports closed, pids.json empty, exit 0), and the network check over both launches' net logs.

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

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nexus-smoke-out.VClAiW/claude-desktop.json`: result file
- `results/nexus-smoke-out.VClAiW/main-process.log`: result file
- `results/nexus-smoke-out.VClAiW/netlog-first-run.json`: result file
- `results/nexus-smoke-out.VClAiW/netlog.json`: result file
- `results/nexus-smoke-out.VClAiW/results.json`: result file
- `results/nexus-smoke-out.VClAiW/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231158Z_claude-electron_7ceaacf-2`
