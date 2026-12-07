# Notes for 2026-12-07_225929Z_fourth-mode-caps_9f8b4e7

## 2026-12-07 23:05 UTC

Added no ids: the evidence script only accepts #[test] or plain #[tokio::test] before a test fn, and cap424 used #[tokio::test(flavor = ...)]. The test was changed to #[test] with its own runtime and re-run in the next run.
