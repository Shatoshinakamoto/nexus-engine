# Notes for 2026-12-22_142259Z_share_0ad5296

## 2026-12-22 14:31 UTC

The exit code 101 comes from the test script, not from the change: every test passed (982 passed, 0 failed), then 'cargo check' of the Tauri app stopped because claude-ui/dist, the web page the app embeds, had not been built in this fresh checkout. The desktop checks build that page. The steps that did not finish (compile check, format check, clippy) are recorded in a separate run after them.
