# Notes for 2026-11-24_101709Z_claude-rust_b181ead

## 2026-11-24 10:19 UTC

Analysis: 28 of 30 passed. Checks 24 and 26 count the supervisor's 'Stopped (ended by signal SIGTERM)' lines in proxy.log. This is the first installed-app run with nexus-proxy built after PR 6, which handles SIGTERM itself and exits with code 0, so the supervisor now logs 'Stopped (exited with code 0)' (results/e2e/data/proxy.log lines 9 and 18). The services did stop: the pid, port and pids.json parts of both checks passed before the count. The check was out of date, not the app; tauri-smoke.mjs now counts both forms and still excludes SIGKILL. Rerun recorded separately. The 'Stopped unexpectedly (exited with code 1)' lines are the known start-up race with the gateway (also in the d5ef7d4 and 11841ec runs); the supervisor restarts the proxy after 1 s.
