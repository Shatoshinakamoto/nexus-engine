# 2026-12-22_160350Z_browser-agent_e504d1d — Browser write gate covers WebSockets, workers, nested frames, pop-ups and WebRTC; the run report masks typed secrets

- **Date (UTC) / duration:** 2026-12-22T16:03:50Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** e504d1d25155c2de660b8e53abef96333cb2cdd0 (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

A local page tries every way a page script can send data (WebSocket from page, worker, shared worker and service worker; POST from workers, a frame inside a cross-site frame and a pop-up; WebRTC STUN over UDP). With the write gate off the data arrives at the local server, with the gate on nothing arrives and each refusal is listed. A WebSocket waits for the person's yes and is cut when the allowed action ends. The run report has no task text and masks a password the agent typed.

## How it was run

Real Chromium against local test servers in the cloud container, no model; the other checks are the repository's CI steps run locally on the change rebased on main.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nti10_browser_agent: 21 passed, 0 failed, 5 ignored in each of the two browsers. nti11_render_javascript: 4 passed. nexus-proxy unit tests: 174 passed. The whole nexus-proxy suite before main was merged in: 592 passed, 0 failed, 15 ignored. E2E tier 1: 100 of 100, tier 2: 100 of 100. Python tests: 307 run, 6 skipped.

passed 220, failed 0, skipped 10.

## Failures and analysis

none

## Verdict: pass

Faults 2 and 3 of the 2026-12-22 list of false safety claims

## How to reproduce

NEXUS_TEST_CHROMIUM=<path to chrome> cargo test -p nexus-proxy --test nti10_browser_agent

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev/coverage.log`: log of the run
- `logs/ev/local-http.log`: log of the run
- `logs/ev/nexus-proxy-lib.log`: log of the run
- `logs/ev/nexus-proxy-suite-before-merge-of-main.txt`: log of the run
- `logs/ev/nti10-chrome-159.log`: log of the run
- `logs/ev/nti10-headless-shell.log`: log of the run
- `logs/ev/nti11.log`: log of the run
- `logs/ev/py-unit.log`: log of the run
- `logs/ev/tier1.log`: log of the run
- `logs/ev/tier2.log`: log of the run
- `logs/ev/validate.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_160350Z_browser-agent_e504d1d`
