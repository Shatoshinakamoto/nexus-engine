# Notes for 2026-12-02_012731Z_runtime_47ba8a6

## 2026-12-02 01:30 UTC

Review 2026-12-02: 1032 passed, 2 failed. Both failures are desktop_routes jobs refused by the growth free-space floor (10 GiB kept free; the cloud box had 6.72 GiB free after the Voxtral download), not by the NRT-5 changes. desktop_routes is rerun with NEXUS_GROWTH_MIN_FREE_GIB=2 in the next runtime run.
