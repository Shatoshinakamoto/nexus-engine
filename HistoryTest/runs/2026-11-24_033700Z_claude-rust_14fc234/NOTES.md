# Notes for 2026-11-24_033700Z_claude-rust_14fc234

## 2026-11-24 03:50 UTC

2026-11-24: the failure was a race between tests (a freshly written script run while another test forked: Text file busy), not a product fault. Fixed in commit 582c3d0 (test code only); reruns there: 2026-11-24_034620Z_claude-rust_582c3d0-2, 2026-11-24_034624Z_claude-rust_582c3d0 and 2026-11-24_034627Z_claude-rust_582c3d0 (130 of 130 each) and 2026-11-24_034654Z_claude-rust_582c3d0 (40 runs, none failed).
