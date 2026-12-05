# Notes for 2026-12-05_153549Z_runtime-ogec_b4050fc

## 2026-12-05 15:42 UTC

Verdict fail, not caused by OGEC-9: cube_undo::batched_undo_continues_as_if_never_injected (Rubik's Cube runtime, serving.rs, untouched here) saw Dequeued instead of Scheduled, a timing race under load; it passed 3 of 3 times when re-run alone. cargo stopped at that test binary, so later binaries did not run; the suite is re-run with --no-fail-fast.
