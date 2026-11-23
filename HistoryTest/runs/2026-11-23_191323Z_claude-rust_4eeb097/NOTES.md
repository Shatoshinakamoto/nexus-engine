# Notes for 2026-11-23_191323Z_claude-rust_4eeb097

## 2026-11-23 19:33 UTC

2026-11-23: test-setup failure, not a fault of the app. The run used su claude (an ordinary account, uid 999) without a login shell, so the test and the app inherited the caller's environment, including an XDG_DATA_DIRS entry under the caller's home that this account cannot read. WebKitGTK's page sandbox (bubblewrap) binds the font folders listed there and stopped with 'bwrap: Can't find source path .../share/fonts: Permission denied', so the page process never started and the app ended (it failed closed: the page never ran without its sandbox). The '[catalog] builder error' line came from the same inherited environment: it is gone in the re-run. Fixed in commit 6845144: tests/e2e/tauri-smoke.mjs now gives the app an allow-listed environment. Re-runs at 6845144 as the same account pass 26 of 26: 2026-11-23_192923Z_claude-rust_6845144 (debug) and 2026-11-23_193243Z_claude-rust_6845144 (release).
