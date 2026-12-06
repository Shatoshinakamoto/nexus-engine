# Notes for 2026-12-06_094030Z_runtime-latency_2d67212

## 2026-12-06 10:04 UTC

Analysis: 1,428 passed, 3 failed. Two fail the same way before the latency work (desktop_tasks_cover_slices_gpu_updates_and_media, links_leading_outside_the_models_folder_are_not_listed). New: cube_undo batched_undo_continues_as_if_never_injected (undo returned Dequeued, or the injection landed at token 4 instead of 3): the batching scheduler ran ahead of the caller's callbacks, a race made visible by the faster decode (3 of 10 runs failed, 0 of 10 with the old thresholds). Fixed in 0f031782 (LAT-23 pacing); re-run follows.
