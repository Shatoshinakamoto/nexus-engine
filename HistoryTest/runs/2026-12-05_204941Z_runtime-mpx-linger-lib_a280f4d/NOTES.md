# Notes for 2026-12-05_204941Z_runtime-mpx-linger-lib_a280f4d

## 2026-12-05 20:51 UTC

The one failure (network_training::tests::a_poisoning_minority_cannot_drag_the_round) is a known flaky test on main, unrelated to MPX-10: it failed 1 of 6 runs on the parent of the MPX-8 commit (see the note on run 2026-12-05_200506Z_runtime-mpx-tool_578b325). Every other library test passed (917), including the new linger store tests.
