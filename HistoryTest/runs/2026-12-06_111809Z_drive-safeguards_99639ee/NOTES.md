# Notes for 2026-12-06_111809Z_drive-safeguards_99639ee

## 2026-12-06 11:22 UTC

This container had 33 GiB free, so the run shows the tests still pass with the floor off; it does not reproduce the low-disk failure. The fix removes the floor from these three tests only (toggle in the test setup); production defaults are unchanged.
