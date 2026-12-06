# Notes for 2026-12-06_085754Z_drive-safeguards_1faf6b4

## 2026-12-06 09:00 UTC

Correction: the recorded exit code 0 came from the grep in the wrapper. The runtime lib passed (929 passed, 4 ignored), desktop_routes passed (3), but desktop_tasks_server failed (hard-link refusal test, line 137: 200 vs 422) and cargo stopped there, so grow_native and runtime_integration did not run in this record. The same desktop_tasks_server failure happens on clean main 1faf6b47 without these changes (checked with git stash), so it is pre-existing in this cloud container. See the next run for the remaining tests with --no-fail-fast.
