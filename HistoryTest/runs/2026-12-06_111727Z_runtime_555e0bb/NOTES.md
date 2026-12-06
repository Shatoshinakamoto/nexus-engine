# Notes for 2026-12-06_111727Z_runtime_555e0bb

## 2026-12-06 11:19 UTC

Analysis of the 14 failures (1425 passed): 12 come from the box's free space (2.99 GiB): training refused by its 4 GiB + 1 GiB check (4 tests), convert/fuse/grow/quantise jobs and the /nexus/models/convert endpoint refused by the DRV-15 16 GiB write floor (8 tests, incl. runtime_integration 422s which are convert calls). The other 2 are known pre-existing: desktop_tasks_server hard-link test and direct_load symlink test as root. No failure touches the Gemma 4 paths; gemma4_moe_synthetic and gemma4_e2b_native (skipped without the model) passed. Drive-safeguards thread told about the floor in tests.
