# Notes for 2026-12-05_203546Z_runtime_03f4022

## 2026-12-05 20:42 UTC

Analysis: 1248 passed, 3 failed, 9 ignored with the new default exact kernels. The 3 failures (test_fourth_mode_developer_api_endpoints_end_to_end 17 vs 13, desktop_tasks_cover_slices_gpu_updates_and_media 200 vs 422, links_leading_outside_the_models_folder_are_not_listed) also fail with NEXUS_CPU_KERNELS=classic in run 2026-12-05_204149Z_runtime_03f4022, and the first two were already recorded as failing on main by other threads. None touches a matvec kernel (route counts, desktop task server, symlink listing; the VM runs as root). Every kernel, batched-equals-single and golden-output test passed. Verdict for this change: no regression.
