# Notes for 2026-11-23_231524Z_claude-rust_7ceaacf

## 2026-11-23 23:22 UTC

Analysis of the three failed checks (27, 28, 29): a fault of the test harness, not of the app. The test picks service ports by binding port 0 and releasing it at once (freePort), and then picks the second WebKitWebDriver's port the same way; the kernel handed the released port 39627 out again, so the driver listened on the fresh-install proxy's port (results/.../sockets.json: WebKitWebDriver LISTEN 127.0.0.1:39627). Check 27 therefore saw an open proxy port although the app had started nothing (the fresh-install proxy log, kept in the run's temporary folder: 'Not started automatically: the first-run setup is not finished yet.'). After the skip the app refused, correctly, to start the proxy on a port held by another program ('Port 39627 is taken by a program that does not answer as NEXUS Proxy; nothing was started.'), so check 28 timed out (its message showed [null,null] because it was built before waiting, a second test fault) and check 29 found the port still open (the driver's). The gateway started and stopped as expected; setupDone was saved; no page errors. Fix: the tests take service ports outside the kernel's ephemeral port range, unique within a run, and build the wait messages when they time out; the reruns at the fix commit are named in a later note.

## 2026-11-24 03:50 UTC

2026-11-24: the failure of checks 27 to 29 was a fault of the test (it reused a port the kernel then gave to its own WebDriver), not of the app. Fixed in commit 14fc234 (ports from 20000-29999, never twice); reruns there: 2026-11-24_033935Z_claude-rust_14fc234 and 2026-11-24_033958Z_claude-rust_14fc234, 30 of 30 each.
