# Notes for 2026-12-07_065857Z_runtime-spec_d6352ea

## 2026-12-07 07:09 UTC

Analysis: tokens identical in all cases. The first adaptive version is too conservative: it proposed 13 drafts on SmolLM2 code_copy (k8: 48) and 2 on doc_summary (k4: 46), giving 1.10-1.11x vs 1.22-1.35x fixed. Cause: once choose() returns 0, no drafts are proposed, so acceptance is never updated again and the tuner stays at 0 (no exploration). On Qwen2.5 0.5B adaptive is in the same 1.02-1.05x band as fixed k. Fix: when the lookup finds a match, propose at least 1 draft (cheap probe that keeps the estimate live); rerun follows.
