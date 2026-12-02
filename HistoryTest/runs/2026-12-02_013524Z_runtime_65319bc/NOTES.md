# Notes for 2026-12-02_013524Z_runtime_65319bc

## 2026-12-02 01:36 UTC

Review 2026-12-02: 1115 passed, 4 failed. All 4 are native_backends training jobs refused by the free-space check (needs 4 GiB plus the 2 GiB floor; the cloud disk had 5.75 GiB free), not code faults. native_backends is rerun with NEXUS_GROWTH_MIN_FREE_GIB=1 in the next run.
