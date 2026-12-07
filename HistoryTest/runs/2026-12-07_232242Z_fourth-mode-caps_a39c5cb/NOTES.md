# Notes for 2026-12-07_232242Z_fourth-mode-caps_a39c5cb

## 2026-12-07 23:27 UTC

CAP-300's doc comment sat below #[cfg(unix)], so the evidence script did not read its ids on the first pass. The attribute was moved above the doc comment (no code change; same test name, ok in this run's log) and the script re-run against this run, adding CAP-300.
