# Notes for 2026-11-30_090036Z_runtime-training_dc7b708

## 2026-11-30 09:03 UTC

Tests 1-4 passed (fact learned, held-out answers, France kept). Test 5 failed because of the test itself: the 'other base' was the model with a byte appended, which the loader rejects as a malformed file before the adapter is checked. Fixed by using another valid model (NEXUS_TRAIN_OTHER_MODEL) in the next run.
