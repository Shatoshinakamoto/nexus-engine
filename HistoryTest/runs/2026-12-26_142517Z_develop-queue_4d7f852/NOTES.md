# Notes for 2026-12-26_142517Z_develop-queue_4d7f852

## 2026-12-26 14:29 UTC

Second run after 2026-12-26_142143Z_develop-queue_1d5e9c3, which failed: a listing took the runner's lock held for a moment by a program another test was starting for a running test. Fixed in the product (the listing looks for 200 ms) and the test waits for up to 5 s.

## 2026-12-26 14:36 UTC

The 737/0/3 above are the claude-ui tests only (the last command). claude-rust-core in the same log: 769 tests passed, 0 failed, 20 ignored (gates that need real services); 8 event_log tests ran a second time to print the measurement. Clippy: exit code 0, no warning in the new files. Not covered: Windows, macOS.
