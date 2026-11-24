# Notes for 2026-11-24_090853Z_security-scan_6711dc3

## 2026-11-24 09:10 UTC

2026-11-24: the one new finding is a made-up 32-character test token in packages/mcp-gateway/tests/version.test.ts line 22 of commit 1164bd8 (a gateway that is never started with it). Reviewed: not a secret. The test now builds the value at run time, and a commit-specific entry was added to .gitleaksignore and explained in docs/files/gitleaks-ignore.md; the scans were run again on the next commit.
