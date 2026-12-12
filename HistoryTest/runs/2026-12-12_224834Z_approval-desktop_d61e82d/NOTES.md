# Notes for 2026-12-12_224834Z_approval-desktop_d61e82d

## 2026-12-12 22:49 UTC

The 1 failure (views-bridge.test.ts, 'the typed bridge only sends allow-listed method names') was the test's own list of calls missing the two new gatewayApprovals methods, not a product fault. Fixed in ed2174a; that file re-run passes 19/19 (run *_approval-desktop_ed2174a).
