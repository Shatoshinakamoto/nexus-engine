# Notes for 2026-12-02_071134Z_claude-ui-mpx-click_4304ee0

## 2026-12-02 07:16 UTC

2026-12-02: the one failed check ('the follow-up shows as its own turn') is a test-harness fault, not a product fault. The bridge reused the data folder of an earlier unarchived try, so Chat reopened that conversation, which already held one BANANA follow-up turn; the check expected exactly 1 and found 2. The follow-up event, single stream and BANANA answer all passed. The check now counts against what the chat showed before; re-run with a fresh data folder in the next run.
