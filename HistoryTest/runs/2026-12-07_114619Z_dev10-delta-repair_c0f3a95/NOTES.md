# Notes for 2026-12-07_114619Z_dev10-delta-repair_c0f3a95

## 2026-12-07 11:46 UTC

Correction: the recorder set verdict pass from the exit code of the archiving command (cat). The measured verdict is PARTIAL: the long-file rewrite guard works (file kept, 2 rewrites refused), AR-15 replayed once, but Qwen2.5-Coder 1.5B wrote no EDIT block in any trial and never passed. Delta repair is not shown to help this model; the 7B+ check goes to the PC pass.
