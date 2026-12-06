# Notes for 2026-12-06_092421Z_runtime-latency_2198145

## 2026-12-06 09:34 UTC

Analysis: 1,313 passed, 2 failed; both failures (desktop_tasks_cover_slices_gpu_updates_and_media, links_leading_outside_the_models_folder_are_not_listed) fail the same way before the latency work (run 2026-12-06_074617Z). mpx_rewind_branch (6 tests incl. the new late-branch test) passes; the hang from run 2026-12-06_085236Z is gone.
