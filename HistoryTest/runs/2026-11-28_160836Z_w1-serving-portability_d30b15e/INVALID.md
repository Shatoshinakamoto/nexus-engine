# This run is marked INVALID: 2026-11-28_160836Z_w1-serving-portability_d30b15e

## 2026-11-28 16:14 UTC

Reason: Run used a release binary built before the serving code (paged KV and speculative) was merged; the failing assertions came from the stale binary, not the test change. Re-run on a rebuilt binary follows.

The files of the run are kept as they were recorded.
