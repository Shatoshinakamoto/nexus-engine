# Notes for 2026-12-06_100407Z_runtime-latency_0f03178

## 2026-12-06 10:29 UTC

Analysis: 1,428 passed, 3 failed. Two fail the same way before the latency work. New: mpi_inject_http inject_route_refuses_pictures_it_cannot_use (404 instead of 400). The tiny test model stops after 49 greedy tokens and now finishes in about 1.5 ms, before the inject request arrives; it passed 10/10 only with the old thresholds. Product behaviour is correct (an ended stream answers 404). The test was made timing-safe in the next commit (body checks against an unknown id; the vision check accepts 404 only after a verified end of stream; engine-level refusal covered by mpi_inject_image.rs). cube_undo and mpx_rewind_branch passed in this run.
