# NTI-76 pickers declared before any held-out score (2026-12-12 ~21:50Z)

Only the baseline (Rust search k=5: 123/184) was scored on the held-out set before this list was written.
Development of variants used only the 50-task set (nti12_role_tasks.jsonl). Each variant below is scored ONCE on
the held-out set; no variant is re-tuned after seeing held-out results. Gate: >= 80% top-1 division on the
held-out set and no drop vs 64% (32/50) on the 50-task set.

L1  BM25 (k1 1.2, b 0.75) over name+description+vibe+persona with a stop-word list, top-5 1/rank vote  (dev 36/50)
L2  L1 + division-description pass: division doc = label + member names/descriptions; score = norm(L1 vote)
    + 0.5 * norm(division BM25)                                                                           (dev 34/50)
L3  L1 with role score = norm(full) + norm(name+description+vibe), top-5 vote ("prior" on the short fields) (dev 35/50)
M1  Small local LLM, zero-shot: prompt lists the 18 division ids with label + member agent names; model answers one id.
M2  Hybrid: lexical L1 shortlist of the top-3 divisions; LLM picks among them (same prompt shape, 3 options).
