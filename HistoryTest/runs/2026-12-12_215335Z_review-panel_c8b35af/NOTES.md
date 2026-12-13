# Notes for 2026-12-12_215335Z_review-panel_c8b35af

## 2026-12-13 01:58 UTC

Correction 2026-12-13 01:59Z: read this verdict as PARTIAL, not pass. The recorder's 'pass' only means the script exited 0. At 01:57:55Z the kernel OOM-killed the model server (nexus-runtime, 8.5 GB RSS) because a parallel cargo build of nexus-runtime for NTI-106 was started in the same 15 GiB container (operator error; the runtime should have been left alone). 176 of 960 calls then failed (175 URLError, 1 RemoteDisconnected), starting at item M39 merge_same for the 7B: the 4 last 7B same-model merges (M39, C39, M40, C40) and ALL 160 arm (c) cross-model merges. Arms (a) one read and the per-pass answers are complete for both sizes; arm (b) is complete for the 1.5B and 76/80 for the 7B. score.md therefore shows arm (c) as 80/80 unparsed: arm (c) was NOT measured here. Arm (b) fails the gate on both sizes regardless of the 4 missing calls (1.5B: -2.5 points found, CI -12.5..+5.0; 7B: -10.0; even if all 4 missing 7B merges were right, 7B panel <= 6/40 vs 8/40 one read). Arm (c) is re-run from the same items in a follow-up run that reuses the 784 good answers.

## 2026-12-13 02:10 UTC

Correction to the note above (2026-12-13 02:15Z): the 176 lost calls are 16 in the 7B panel phase (the M39 merge plus one read, three passes and merge for C39, M40 and C40) and the 160 arm (c) cross-model merges. So the 7B one-read arm also misses 3 answers (C39, M40, C40), not only arm (b). The gate conclusion for arm (b) stands: the 7B panel can reach at most 6/40 found (4 + M39 + M40) against at least 8/40 for one read.

## 2026-12-13 04:05 UTC

Completed by run 2026-12-13_020422Z_review-panel_c8b35af (the 176 lost calls made again, all 960 answers present). Final scores and the verdict (gate not met on both sizes) are in that run and in docs/research/nti80-review-panel-study.md.
