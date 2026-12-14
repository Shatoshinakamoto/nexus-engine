# Notes for 2026-12-14_043302Z_batching-cancel-nti131-unit_30f5ce9

## 2026-12-14 04:45 UTC

Failure analysis: 3 of 5 cube_inject repeats failed on withdrawn==1 because the scheduler told the caller before incrementing the stat (a race in the counter only, not in cancelling). Fixed by counting first; the lib step hit the 580 s limit rebuilding after the baseline swap. Re-run: next batching-cancel-nti131-unit run.
