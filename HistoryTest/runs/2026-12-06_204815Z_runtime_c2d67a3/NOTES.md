# Notes for 2026-12-06_204815Z_runtime_c2d67a3

## 2026-12-06 20:55 UTC

Analysis: 1328 passed, 2 failed, 9 ignored. Both failures (desktop_tasks_cover_slices_gpu_updates_and_media, links_leading_outside_the_models_folder_are_not_listed) are pre-existing and also failed with NEXUS_CPU_KERNELS=classic in run 2026-12-05_204149Z_runtime_03f4022; neither touches a matvec kernel. The new transposed_hsum_is_bit_identical test and every kernel and batched-equals-single test passed. No regression from this change.
