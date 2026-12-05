# Notes for 2026-12-05_200506Z_runtime-mpx-tool_578b325

## 2026-12-05 20:08 UTC

2026-12-05: both failures are not from MPX-8. On the parent commit (main before MPX-8, run in a separate worktree) test_fourth_mode_developer_api_endpoints_end_to_end fails the same way (17 vs 13), and network_training a_poisoning_minority_cannot_drag_the_round is flaky there too (failed 1 of 6 runs on the parent, 1 of 3 on this commit; passes on rerun). Neither touches the tokenizer or the inject route. All MPX/MPI tests passed (mpi_inject_http 5, mpx_follow_up 10, mpx_think 2, mpi_inject_families) and 902 of 904 library tests.

## 2026-12-05 20:08 UTC

Correction 2026-12-05: cargo stopped after the library failures, so the integration tests named above did NOT run in this run; they are recorded separately in the next runtime-mpx-tool run.
