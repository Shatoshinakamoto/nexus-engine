# Accuracy retest of dropped, parked and unbuilt items (ACC rows)

Date: 2026-12-13. Thread "Retest dropped features for accuracy gains".

**Owner rule (2026-12-13, standing):** a feature that raises accuracy (correctness, factuality, benchmark score) is a
real improvement even when it is slower. Keep it, as a switchable option when it costs speed. Every item is judged on
the **triangle of Speed, Accuracy and Usage** (tokens, model calls, RAM, disk). This replaces the speed-only reading of
the 2026-12-06 rule "implement only items whose benchmarks show a real improvement". If the owner later asks to drop
features for speed alone, threads ask once whether they really mean to override this rule.

## 1. How the inventory was made

Sources read: project memory notes (arena suggestions, latency audit, runtime methods, neuro-synaptic, sweep modes,
experience memory, native tools, agent roster, NXDB), [arena-ideas-catalog.md](arena-ideas-catalog.md),
[arena-suggestions-audit.md](arena-suggestions-audit.md), [latency-candidates.md](latency-candidates.md),
[LATENCY-PLAN.md](../roadmap/LATENCY-PLAN.md), [RUNTIME-METHODS-PLAN.md](../roadmap/RUNTIME-METHODS-PLAN.md),
[NEURO-SYNAPTIC-PLAN.md](../roadmap/NEURO-SYNAPTIC-PLAN.md),
[NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md),
[OMNIMODAL-GENERATIVE-CORTEX-PLAN.md](../roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md),
[BASALT-OPTIMIZATIONS-PLAN.md](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md), the nexus-database NXDB plan, and a search
of every roadmap and research page for "not built", "dropped", "reverted", "no gain", "gate not met", "parked".

Every item falls into one of four groups. Only group C can gain accuracy that was never measured.

## 2. Group A: exact speed changes (same tokens). Nothing to recover for accuracy

These changes were built to give bit-identical or same-token output, so accuracy is unchanged by construction (each
was checked for same tokens when it was measured). They were dropped only because they were not faster. Usage is
noted where it differs.

| Item | Why dropped | Speed | Accuracy | Usage | Verdict |
|---|---|---|---|---|---|
| LAT-9 MoE grouped expert dispatch (LC-12) | 3.61 vs 3.55 tok/s, noise | none | same tokens | same | stays dropped |
| LAT-10 GQA group sharing (LC-18) | no gain on the PC | none | bit-identical | same | dropped then; the portable paths have it since 2026-12-25 (#580) |
| LC-57 proxy hop rework (LAT-14) | ~3.7 us per token | none | same | same | stays dropped |
| LC-71 x86-64-v3 build, LC-72 PGO, LC-73 mimalloc | inside noise | none | same tokens | mimalloc = new dependency | stays dropped |
| Sampler parallel softmax (LAT-C) | ~1 % | none | exact | same | stays dropped |
| AR-03 scratch reuse, AR-12 alloc-light dispatch | ~4 us/token, 0.1 % | none | exact | same | stays dropped |
| AR-16 COW-aware admission | no copies happen | none | exact | none | stays dropped |
| AR-06 unique byte ledger | 15 % only when the KV budget binds | none | exact | **less KV over-charge (6.5x) when RAM is tight** | parked; revisit for low-RAM machines (usage corner) |
| AR-C4 runtime tile leases from NXWP | cloud disk too fast | slower on fast disks | exact | **disk 0.66x** | already opt-in archival (`nexus-weightpack`); PC slow-disk gate stays |
| RTM-10 lab, RTM-12 tensor dedup, shared tiles on SWA | under the bar | small | exact | small | stays dropped |
| LAT-8 grouped projections | no gain on 4 vCPU | +5-9 % Smol on PC | exact | same | already opt-in |
| NNS-10 fused hot-layer kernels | <3 % fusable | none | exact | same | stays dropped |
| RCR-8 reuse draft layers in verify | drafts accept only at deep exits | none | lossless | same | stays dropped |
| AR-10 drafting auto-off, RTM-16 drafting only at eta >= 0.65 | drafts slowed decode | auto | lossless verify | fewer wasted forwards | kept as built |
| NXDB-38k (edits head, sketch reads) | not built yet | ~7.5 ms left | same contexts | same | speed row, open |
| Basalt BSL-0..20 | plan only | to measure | each row has an exactness gate | to measure | build later; each row must now also report accuracy and usage |

## 3. Group B: approximate changes already measured WORSE on accuracy. Stay dropped or opt-in

These were tested on a quality measure and lost, so the new rule keeps them out (or opt-in, as they are).

| Item | Accuracy measured | Speed | Usage | Verdict |
|---|---|---|---|---|
| Hadamard rotation before 4-bit, `Q4_0H` (arena L6) | perplexity **+1.6 % / +1.9 %** vs GGML Q4_0 | same | same | stays reverted |
| int4 KV (L5d) | top-1 69-84 % | - | KV 25 % | stays rejected |
| int8c KV (AR-21) | short prompts drift | 0.88-0.92x | KV ~28 % | stays opt-in (`NEXUS_KV_DTYPE=int8c`), f32 default |
| NTI-3/NTI-4 prompt compression (LLMLingua-2 style) | **-30 F1** at 2x, -43 at 4x | faster prefill | fewer tokens | stays unbuilt |
| NNS-1/1b/1c/1d/5 sparse FFN gating and predictors | lower quality | slower than dense | less compute only in theory | stays negative |
| NNS-11 vision token reuse, NNS-7 DeepCache | negative | - | - | stays negative |
| NNS-9 elastic cold start | worse quality | 2.4x slower decode | -42 s first token | stays opt-in |
| OGEC painted context / background memory | worse / no gain | - | - | stay off (opt-in) |
| Semantic KV reuse across prompts, low-rank full-FT deltas, sparse V reads, landmark attention | quality risk or measured loss | - | - | stay rejected / POSSIBLE with a quality bar |
| NTI-80 review panel | false alarms 40/40 (1.5B), 7B -10 | slower | 3x calls | stays unbuilt |
| NTI-76 LLM role picker | 46 % vs 67 % shipped | slower | adds a model | stays unbuilt |
| Sweep extras (HyDE, dense+RRF, votes, map-merge) | no gain on 1.5B | slower | more tokens | already opt-in; PC check P-SWP-1 decides defaults |
| NXDB composer dedupe | no topic-hit gain | - | - | stays unbuilt |
| LAT-17 stream gate 32 bytes | weaker safety look-ahead | smoother | - | stays at 160 (safety rule) |

## 4. Group C: ideas that change answers but were dropped or never built for cost. Retested now

| Row | Idea and source | Why it was not built |
|---|---|---|
| ACC-1 | **Best-of-N with public-test selection** (arena EXP-A5 adaptive committee sizing; "speculative jury") | "no measured case where a larger committee helped a small model"; jury rejected by default for cost |
| ACC-2 | **Repair rounds from the failing example test** (arena T1-T3 / EXP-S2 fix-after-prompt loop, CWF-15) | "no gain shown yet" (1.5B wrote no EDIT block in DEV-10) |
| ACC-3 | **Escalate small -> bigger model when the small answer fails its example tests** (arena L9 top-1-prob escalation, R1/NX-22 uncertainty-aware Auto) | confidence was built (L9), escalation never built |
| ACC-4 | **Answer-only line** (NTI-7 / NTI-111) | closed unbuilt: the token gate failed and the held-out pass gain was inside noise |
| ACC-5 | **Entropy-targeted temperature "Focus"** (arena EXP-M5) | tested 2026-12-13: worse (-7.5 pts per sample), stays dropped |
| ACC-6 | **Lexical role picker L3** (NTI-76) | paired rescore 2026-12-13: +2.2 pts, CI -4.9..9.2, stays unbuilt |
| ACC-7 | **Tool pruning** (NTI-9), **Aider auto-lint** (NTI-62) | pass side unmeasurable at the 1.5B floor |

Results: section 5.

## 5. Results (cloud, 2026-12-13)

**Method.** LiveCodeBench-style (owner rule 2026-12-12), tool [`scripts/lcb/accuracy_modes.py`](../../scripts/lcb/accuracy_modes.py)
([command page](../commands/nexus-lcb.md#accuracy-modes-scriptslcbaccuracy_modespy-acc-rows)). 80 easy problems: LCB v6
easy 40 seed 1 plus v5 easy 40 seed 2 (the NTI-7 and NTI-111 sets). Native `nexus-runtime serve` on 4 vCPU,
Qwen2.5-Coder-1.5B-Instruct Q4_K_M (and 0.5B), both Apache-2.0. Greedy answers at temperature 0, at most 1,000 tokens.
**Modes see only the public tests** (the examples printed in the statement); the final grade uses all tests (37 per
problem on average, 2.8 public) in the same sandbox as every LCB run. Speed = model seconds, Usage = model calls and
completion tokens, both summed over the 80 problems.

| Row | Arm | Accuracy: pass@1 (solved / 80) | Delta vs greedy (95% CI) | Speed: model time | Usage: calls / tokens | Verdict |
|---|---|---|---|---|---|---|
| | Greedy 1.5B (baseline) | **13.75 %** (11) | | 1,344 s (1x) | 80 / 7,485 | |
| ACC-1 | **Best-of-4, adaptive**: greedy first; 3 more samples at temperature 0.8 only where greedy fails its public tests; keep the first that passes them | **42.5 %** (34) | **+28.75 (+18.75 .. +38.75)** | 3,690 s (2.75x) | 272 / 28,432 (3.8x) | **BRING BACK (built, opt-in)** |
| ACC-1 control | One sample at temperature 0.8, no selection | 21.25 % | +7.5 (+0.8 .. +14.2) | ~1x | 80 / ~8.6k | selection adds **+21.25 (+14.6 .. +27.9)** on top of sampling |
| ACC-2 | Repair: up to 2 rounds showing the failing public test (input, expected, got) | 15.0 % (12) | +1.25 (0 .. +3.75) | 4,241 s (3.2x) | 206 / 26,666 | already on in the work loop (`--rounds`, default 3); too costly per point at 1.5B; 7B re-check on PC |
| ACC-3 | Escalate 0.5B -> 1.5B when the 0.5B answer fails its public tests | 13.75 % (11) | 0 | 1,716 s vs 1,344 s for 1.5B alone | 156 / 12,511 | no gain at this pair (0.5B solves 1/80, so 76 escalate); 1.5B -> 7B on PC |
| ACC-5 | **"Focus" entropy cap** 1.0 nats on sampled steps (`NEXUS_SAMPLER_ENTROPY_CAP`), T 0.8, same seeds as the control | 13.75 % per sample (240 paired) vs 21.25 % plain sampling | **-7.5 (-12.1 .. -3.3)** vs plain; best-of-4 31.25 % vs 42.5 %, **-11.25 (-18.75 .. -5.0)** | 2,769 s vs 3,029 s for 240 samples (-9 %) | 25,344 vs 25,824 tokens (-2 %) | **stays dropped** (measured worse; switch kept off by default for the 7B check) |
| ACC-6 | **L3 lexical role picker** vs the shipped picker, NTI-76 held-out set (184 tasks, not code) | 69.0 % vs 66.8 % top-1 | +2.17 (-4.9 .. +9.2); 25 gained, 21 lost, McNemar p 0.66 | same (lexical, no model) | same | **stays unbuilt** (no gain shown) |
| ACC-4 | Answer-only line (pooled from the archived NTI-7 + NTI-111 runs, same 80 problems) | 17.5 % (14) | +3.75 (-2.5 .. +10); 5 gained, 2 lost | slightly faster | fewer tokens (-4 % / -15 %) | no corner gets worse; kept as the harness option `gen --extra-instruction`; NEXUS's own prompts have no placeholder template to echo |

Findings:

- **ACC-1 is the big one.** The 1.5B model solves 3x as many problems when it may try up to 4 answers and the
  examples from the statement pick one. The gain is not just "sampling is better than greedy": against the same
  temperature without selection, selection adds 21 points. Its cost is known and bounded: 2.75x model time and 3.8x
  tokens, and it only spends extra where the first answer already fails (54 of 80 problems kept the first answer
  or found none better). Under the owner's rule this is exactly a switchable accuracy option.
- **Greedy decoding hurts this small model**: one answer at temperature 0.8 beat temperature 0 by 7.5 points, mostly
  because greedy copies the `# YOUR CODE HERE` template back more often (the NTI-7 finding again).
- **Repair (ACC-2) barely helps a 1.5B model** (1 more problem for 3.2x time). It is already the default in the
  Develop work loop, which is where it matters for bigger models; the 7B check goes to the PC.
- **Escalation (ACC-3)** needs a small model that solves something; with 0.5B it only adds cost. The real test is
  1.5B -> 7B, which takes ~230 s per problem on the cloud's 4 vCPU and moves to the PC list.

- **Focus (ACC-5) hurts.** Capping each sampled step's entropy at 1 nat makes the samples nearly greedy where the
  model is unsure, which is exactly where the useful diversity was: per-sample pass drops 7.5 points and best-of-4
  drops 11.25 points (still +17.5 over greedy). It is a little faster and uses about the same tokens, so the triangle
  is a small speed gain for a clear accuracy loss. The arena idea itself (EXP-M5) was per-layer *attention*
  temperature, framed as calibration that must not lose more than 2 sigma; the output-sampling form was the only one
  that could raise a score, and it does not. Declared before scoring: one setting (cap 1.0), no tuning on this set.
  With the cap unset the runtime reproduces the earlier samples token for token.
- **L3 role picker (ACC-6)** re-scored paired against the shipped picker on the same 184 held-out tasks: the 4-task
  edge is 25 wins against 21 losses (interval -4.9 .. +9.2). No accuracy gain is shown, and speed and usage are the
  same, so nothing to bring back. On the 50-task development set L3 is +6 (-6 .. +18), but that set was used to build
  the pickers.

### 5.1 What was brought back

- **ACC-1 in the product:** `nexus-develop work --candidates N [--candidate-temperature T]`
  ([feature page](../features/accuracy-modes.md), [command page](../commands/nexus-develop.md)), default 1 = off.
  When the person's approved check fails, each item's worker is asked for up to N-1 sampled answers (distinct seeds)
  and the first under which the check passes is kept; failing candidates are rolled back.
- **ACC-1..3 in the harness:** `accuracy_modes.py bestof | repair | escalate`, so any later model or format can be
  measured on all three corners.

### 5.2 Not finished in the cloud (PC list for the coordinator)

| Id | Check | Why PC |
|---|---|---|
| ACC-PC-1 | ACC-3 escalation Qwen2.5-Coder-1.5B -> 7B on the same 80 problems (`accuracy_modes.py escalate`), plus 7B greedy on all 80 for the always-big column | 7B needs ~230 s per problem on 4 vCPU (~5 h); GPU or 12-core PC much faster |
| ACC-PC-2 | ACC-2 repair and ACC-1 best-of-4 with the 7B (does the gain hold on a stronger model?) | same |
| ACC-PC-3 | `nexus-develop work --candidates 4 --real` (scripts/work_loop_e2e.py --real) with a local 7B on a task the greedy worker fails | same |
| ACC-PC-4 | NTI-9 tool pruning and NTI-62 Aider auto-lint pass side with a 7B (cloud model is at the floor) | same (already NTI-PC-9 / NTI-PC-62) |

### 5.3 Closed in the cloud on 2026-12-13

- ACC-5 and ACC-6 were run after the first write-up (results in the table above). Nothing in group C is left open in
  the cloud; the 7B checks are on the PC list (ACC-PC-1..4). ACC-PC-2 may add Focus at cap 1.0 with the 7B if the PC
  slot allows, since a stronger model may be hurt less by lower diversity.

## 6. Evidence

- [`2026-12-13_085028Z_lcb-accuracy_ce82c54`](../../HistoryTest/runs/2026-12-13_085028Z_lcb-accuracy_ce82c54/RUN.md):
  every sample, grade, score, comparison and stats file of section 5.
- [`2026-12-13_085036Z_work-loop_ce82c54`](../../HistoryTest/runs/2026-12-13_085036Z_work-loop_ce82c54/RUN.md):
  work-loop unit tests 7/7 and scripted e2e 16/16 for `--candidates`.
- ACC-5 Focus: `HistoryTest/runs/2026-12-13_095821Z_lcb-focus_2226c75`
- ACC-6 paired rescore: `HistoryTest/runs/2026-12-13_095822Z_roles-acc6_2226c75`
