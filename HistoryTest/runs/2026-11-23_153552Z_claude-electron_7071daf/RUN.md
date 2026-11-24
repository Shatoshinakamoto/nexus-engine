# 2026-11-23_153552Z_claude-electron_7071daf — Development checks of the Electron shell that were not archived when they ran

- **Date (UTC) / duration:** 2026-11-23T15:35:52Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** 7071daf / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (manual test)
- **Machine:** cloud container

## What was tested and why

Record of checks made while the Electron shell and its smoke test were being written, so that the findings they produced have a place in the history. (1) A probe of Node.js 24 inside Electron 45: with NODE_USE_ENV_PROXY=1 and HTTP_PROXY set, http.request with the default agent sent a request for 127.0.0.1 through the proxy; with agent:false it went direct. (2) Early attempts of test/electron-smoke.mjs before it was committed in e5cadeb.

## How it was run

Manual runs on uncommitted code on top of f244495 and 7071daf, as a normal user under xvfb-run. No logs were kept.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

(1) Probe: loopback requests went through the environment proxy with the default agent; direct with agent:false. Led to the NO_PROXY rule in spawn.ts (childEnv) and to keeping agent:false in http.ts. (2) Smoke attempts: the owner-only files check failed because services/nexus_state.db, created by nexus-proxy, had mode 0644 (fixed by umask 077 in main.ts, e5cadeb); a console-error check failed on a 404 the test itself caused (test fixed: the probe moved to the hostile-page section); reading the process after close threw (test fixed: the child process is captured before close). The committed fixes are verified by runs 2026-11-23_150638Z_claude-electron_7071daf (unit) and 2026-11-23_151346Z_claude-electron_e5cadeb (smoke, 19 of 19).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Product faults: loopback traffic could reach an environment proxy from a service (CWE-668); the proxy database was world-readable (CWE-276). Test-setup faults: the self-inflicted 404 and the after-close process read.

## Verdict: invalid

Ran on uncommitted code and no logs were kept, so the results cannot be tied to a commit or checked. Kept as the record of the findings; see the runs named above for the verified state.

## How to reproduce

Probe: in Electron 45's Node, set NODE_USE_ENV_PROXY=1 and HTTP_PROXY to a local listener, then http.get('http://127.0.0.1:<port>/') with and without agent:false. Smoke: remove process.umask(0o077) from main.ts, rebuild, run npm run smoke and read check 18.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_153552Z_claude-electron_7071daf`
