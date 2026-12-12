# LRN studies: fix ranking (LRN-5) and near-duplicate errors (LRN-10)

Measured 2026-12-09 before building, per the owner rule (build a [study] item only when a measurement shows a
gain). Script: `scripts/research/lrn_studies.py` (stdlib only, fixed seeds, synthetic data, no input files, no
network). Evidence run: [`2026-12-09_044404Z_catdb_e7bf6fc`](../../HistoryTest/runs/2026-12-09_044404Z_catdb_e7bf6fc/RUN.md).

## LRN-5: which fix to show

2,000 simulated lessons, each with several candidate fixes of unknown success rate, 30 attempts each. Success
rate of the fix shown:

| Policy | Success rate |
|---|---|
| Latest fix (what lessons.rs did before) | 0.4962 |
| Most verified | 0.5435 |
| Thompson sampling | 0.5838 |
| **Posterior mean (s+1)/(s+f+2)** | **0.6156** |
| Oracle (always the best fix) | 0.7346 |

Decision: **built** the posterior mean (deterministic, explainable, best measured).

## LRN-10: near-duplicate error shapes

300 errors from 8 templates where a *name* changes (package, column, host) plus 4 hard-negative templates with
similar words. Pairwise precision/recall against the template labels:

| Method | Precision | Recall |
|---|---|---|
| Exact normalized shape (before) | 1.0 | 0.1886 |
| 3-shingle Jaccard ≥ 0.3 | 1.0 | 0.7869 |
| 3-shingle Jaccard ≥ 0.5 | 1.0 | 0.4872 |
| 3-shingle Jaccard ≥ 0.7 | 1.0 | 0.1886 |
| **Same words but one (`one_slot`)** | **1.0** | **0.9406** |

Decision: **built** as *hints only* (`lessons_similar`, MCP `lesson_lookup.similar`): `one_slot`, else Jaccard ≥ 0.5
(the conservative threshold, because real logs will have harder negatives than this set). Lessons are not merged
automatically; families (LRN-6) merge only on a shared verified fix.

### Real errors (LRN-PC-2, 2026-12-12) overturned this

On 300 real errors from the owner's PC (run `2026-12-12_131431Z_catdb_6ef782c`, labels by pre-written rules, 63%
Rust panics from this repo): hints had precision **0.064** (373 hints), one-slot 0.20, Jaccard 0.015; 56% of
queries with a same-problem lesson found one. Worse, exact shapes merged different problems: 73/300 errors sat in
mixed shapes, the largest 38 errors from 13 problems, because the quoted test name and the path were normalised
away. Changes: shapes keep test/symbol names and file names; Jaccard removed; one-slot only for an ordinary word;
hints off by default (`mcp --similar-hints` to turn on). Re-measure on the same data is LRN-PC-2's re-run. The
synthetic study above did not have these hard cases; it is kept as a record, not as evidence.

## LRN-8: answer feedback (build row, measured anyway)

Test `measured_feedback_raises_held_out_routing_accuracy` (crates/nexus-catdb/tests/feedback_bundles.rs): three
categories seeded with 4 words each, 60 voted questions, 60 held-out questions from the same vocabularies with one
noise word each. Held-out routing accuracy **0.2333 before, 1.0000 after**. This is an easy synthetic case (the
votes teach exactly the vocabulary the held-out questions use); the real gain on a person's questions is a PC
check (LRN-PC-3).

## LRN-7: local-model summaries (live, 2026-12-12)

Native NEXUS runtime on CPU, Q8 GGUFs, 12 real lessons from this repo's HistoryTest per model
([`2026-12-12_124558Z_catdb_5c7a5f0`](../../HistoryTest/runs/2026-12-12_124558Z_catdb_5c7a5f0/RUN.md)):

| Model | Stored | Refused | Time per lesson |
|---|---|---|---|
| Qwen2.5-Coder-1.5B-Instruct Q8 | 8 | 4 `ungrounded` | ~13 s |
| Qwen2.5-0.5B-Instruct Q8 | 11 | 1 `copy` | ~6 s |

What the live runs showed: the 1.5B rewrites in plain words but sometimes adds a detail not in the lesson (refused by
the grounding check when the detail is a technical token); the 0.5B often keeps the source's wording and once copied
it whole, cut short by the token limit, which led to the `copy` check (first 100 characters verbatim in the source).
Plain-word misstatements without technical tokens are not caught (documented limit). Readability with a person's
verdict on 50 lessons is LRN-PC-6.

## Limits

All three are synthetic. Real error logs and real questions are the PC pass checks LRN-PC-1..3.
