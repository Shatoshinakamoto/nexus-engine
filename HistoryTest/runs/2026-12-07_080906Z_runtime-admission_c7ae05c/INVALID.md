# This run is marked INVALID: 2026-12-07_080906Z_runtime-admission_c7ae05c

## 2026-12-07 08:12 UTC

Reason: Superseded: found a real bug (preempted requests were not re-admitted first under shortest-first, so tight_kv_budget_preempts_and_still_matches_serial hit MAX_PREEMPTIONS); fixed in the next commit and re-run.

The files of the run are kept as they were recorded.
