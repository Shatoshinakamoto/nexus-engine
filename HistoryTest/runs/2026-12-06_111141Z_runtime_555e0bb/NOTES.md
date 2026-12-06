# Notes for 2026-12-06_111141Z_runtime_555e0bb

## 2026-12-06 11:17 UTC

Analysis: the 3 failures are server convert-job tests refused by the DRV-15 drive write floor (16 GiB) on this cloud box with 3-6 GiB free: 'disk-floor: 3.1 GiB free ... plus a 16.0 GiB floor'. Environment, not the Gemma 4 change. cargo stopped after the failing lib binary, so a --no-fail-fast run follows.
