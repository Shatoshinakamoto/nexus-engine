# Notes for 2026-12-06_085236Z_runtime-latency_66397c0

## 2026-12-06 09:21 UTC

Analysis (2026-12-06): 1,307 passed, 2 failed (desktop_tasks_cover_slices_gpu_updates_and_media and links_leading_outside_the_models_folder_are_not_listed, both failing before the latency work, see run 2026-12-06_074617Z). tests/mpx_rewind_branch.rs hung in branch_leaves_the_answer_and_equals_a_separate_run (batched case) and was killed after 16 minutes, so it has no result line. Cause: the batching scheduler only queues token callbacks, so it can finish a request before the caller's callback asks for a branch; that late branch waiter was never answered or closed (pre-existing MPX-11 race, exposed by the faster small-model decode: 2 of 3 runs hung with the new thresholds, 0 of 3 with the old ones). Fixed as LAT-23 in the next commit (bounded end-of-request catch-up for a caller inside wait, and leftover branch channels closed); re-run follows.

## 2026-12-06 09:39 UTC

Chain note (2026-12-06): the PC run 2026-12-06_080904Z_runtime-latency_fc5528c was archived twice in parallel under the same id (a short summary from this thread, which this run's chain link names, and the PC session's full raw JSON). The merge kept the PC session's fuller copy, so verify reports this run's chain link as changed. Nothing in this run changed; the summary copy is in Git history at commit d9de4cd0.
