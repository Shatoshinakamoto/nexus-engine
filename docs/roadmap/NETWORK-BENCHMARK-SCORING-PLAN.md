# Network benchmark scoring and the NEXUS Universal Score (NBS plan)

Status: **In progress** (2026-12-21). Built: NBS-1, NBS-3, NBS-20; NBS-21/24 in part (`crates/nexus-bench`,
[feature page](../features/network-benchmark-scoring.md)); everything else planned. Row ids `NBS-*`; owner decisions `NBS-D*`.
Research behind it: [benchmark catalog and Hugging Face card survey](../research/benchmark-catalog-2026-12.md).
Builds on the [community sharing hub](COMMUNITY-SHARING-HUB-PLAN.md) (CSH) catalog and on the
[LiveCodeBench method](../qa/livecodebench-method.md) (the owner's main test method since 2026-12-12).

Owner ask (2026-12-21, thread "Plan network benchmark scoring and universal score"), in short:

- Hugging Face lets anyone upload models and LoRA adapters, but unless the uploader runs benchmarks themselves,
  **nobody knows the scores**. Our decentralized catalog should fix that: providers on nexus-p2p-network who
  **opt in** run benchmarks automatically for every model posted, with many kinds of benchmark software (grammar,
  skills, toolkits, creativity, context, coding and every other kind), for text, image, video, audio and
  any-to-any models.
- From all those scores build a **universal score**: one per model type (text-to-text, text-to-image, any-to-any,
  ...) and one general formula that lets a text model be compared with an image model, while still keeping the
  per-type scores. Then let people **search models by score**.
- Survey what benchmarks published Hugging Face models actually report, research benchmark software on GitHub and
  elsewhere, and list the popular, the effective and some extremely hard, rarely used ones.
- Follow-ups the same morning: **reuse already-published scores** (Anthropic, Google, OpenAI and other paid
  models, plus third-party leaderboards) instead of re-running everything, **always saying it is imported data and
  citing the source**; **auto-generate a benchmark results section** with comparisons in each model's Markdown
  description, updated automatically; and a **durable queue** that keeps every job until it finishes and runs jobs
  in the order users submitted them.

---

## 1. What exists today (checked on main 2026-12-21)

| Piece | Where | Reused for |
|---|---|---|
| LiveCodeBench harness: fetch, select, generate against any OpenAI-compatible endpoint, sandboxed grading, compare | `scripts/lcb/nexus_lcb.py`, `lcb_child.py` | First benchmark adapter and the pattern for all others (pinned data digest, sandbox, archived run) |
| Accuracy modes (best-of-N, repair) measured with LCB | `scripts/lcb/accuracy_modes.py` | Shows the scoring loop works end to end |
| Catalog packages, CIDs, signed index snapshots, README previews, LoRA fit grades, lineage | `crates/nexus-share` (CSH-1..9) | Model identity (exact artefact CID), where scores are attached and shown |
| Peer fetch/seed of blocks, leases | `nexus-share` + `nexus-swarm` (CSH-12/13 partial) | Providers fetch the model and the benchmark pack by CID |
| Node reputation, canary prompts, duplicate checks, quarantine | P2P-AI `internal/gateway/reputation.go`, `output_checks.go` | Trust in benchmark providers |
| Signed compute receipts with spot-check hashes | P2P-AI `internal/gateway/compute_receipts.go` | Signed result receipts |
| Contributor accounts with MFA bound to node keys, credits ledger | P2P-AI `contributor_accounts.go` | Who may run jobs, how they earn credits |
| Benchmark archive and `HistoryTest/` | `scripts/bench_archive.py`, `scripts/history_test.py` | Archive of every scoring run |

Nothing scores catalog items yet, nothing imports published scores, and there is no job queue for benchmark work.

## 2. What the survey found (why this matters)

Full tables: [benchmark catalog, section 1](../research/benchmark-catalog-2026-12.md#1-hugging-face-model-card-survey-2026-12-21).

- Hugging Face now has **more than 3 million public models** (State of Open Source report, 2026-11-30), but only
  **2,981 models** carry the `eval-results` tag of Hugging Face's structured, verifiable results feature
  (counted through the Hub API on 2026-12-21). That is about **0.1 %**.
- Across **3,715 model cards in 35 model types** (most downloaded, most liked and most recently updated per type),
  only **37 %** name any benchmark and **10 %** carry structured results. For **generators** (text-to-image,
  editing, text-to-video, image-to-video, speech, audio, 3D; 905 cards) it is **11 %** and **2 %**. LLMs and
  understanding models do better (50 % name one) but the recently updated long tail drops to 46 %; fine-tunes and
  quantised copies usually report nothing, even when the base model did.
- What cards do report is fragmented: the same "MATH" or "LiveCodeBench" number comes from different versions,
  shot counts, thinking budgets and harnesses, so numbers from two cards are often not comparable.
- Hugging Face's own feature (`.eval_results/*.yaml` in the model repo, benchmarks registered as datasets with an
  `eval.yaml`, a `verified` badge only when run in HF Jobs with inspect-ai) is a good format, but nothing runs the
  benchmarks for you. That gap is what NEXUS fills.

## 3. Design principles

1. **Score the exact artefact.** A score belongs to one CID (one quantisation, one merge, one LoRA on one base).
   Hugging Face can't tell you what Q4_K_M costs against BF16; we can, because every variant in the catalog is
   scored on its own and linked by lineage (CSH-6).
2. **Every number has provenance.** Each score says who produced it (network run, third-party leaderboard,
   vendor claim), with which harness version, config and data digest, and links to its source. Imported numbers
   are never shown as if NEXUS measured them.
3. **Reproducible by anyone.** Inputs (benchmark pack CIDs, harness version, seeds, per-item results) are signed and
   published, so any node can recompute a score with `nexus-bench score --recompute`.
4. **Opt-in compute only.** Only providers who switch `bench.run` on take jobs, with caps on hours, disk, power
   state and GPU use (owner GPU display-safety rule 2026-12-01 applies).
5. **Fresh and hard to game.** Rolling fresh item sets (the LiveCodeBench idea, dated windows after a model's
   release), sealed held-out items, redundancy and canaries, so publishers can't train on the test or pick a
   friendly provider.
6. **Transparent formulas, versioned.** Every formula and weight profile is published with a version id. Scores
   from an old version are kept and labelled, never silently rewritten.
8. **Decentralized first (owner rule 2026-12-22 07:20Z).** Benchmarking follows the same design principle as the
   community sharing hub: the network is the scheduler and the index, gateways and the master are optional helpers.
   Every queue fact (job, claim, result, verdict) is a signed, content-addressed record that any peer can check,
   relay and keep alive; no step needs one server to be up or honest (section 8.7).
7. **Keep every side of the triangle visible.** Owner rule (2026-12-13): judge on Speed, Accuracy and Usage.
   Capability scores, speed and resource use are shown side by side; speed never lowers a capability score.

## 4. Model types (modality signatures)

A model's type is its **signature**: what it takes in and what it gives out. One model can support several
signatures (an any-to-any model supports many). Scores are kept per signature.

| Signature | Examples | Families (for the universal score) |
|---|---|---|
| T→T | chat, code, reasoning LLMs | Language |
| T+I→T, T+V→T | vision-language, video understanding, OCR | Vision understanding |
| A(+T)→T | ASR, audio understanding, speech chat | Audio understanding |
| T→I, T+I→I | image generation, image editing | Image generation |
| T→V, I→V, V→V | video generation, image-to-video, video editing | Video generation |
| T→A | text-to-speech, music and sound generation | Audio generation |
| T→3D, I→3D | 3D asset generation | 3D generation |
| X→vector, (q, d)→score | embeddings, rerankers, visual document retrieval | Retrieval |
| classic predictors | classification, detection, segmentation, depth, time series, robotics, RL | Perception and control (phase 3) |
| any→any | omni models | Scored on every signature they support plus the cross-modal tasks in section 6.8 |

A LoRA adapter is scored as "base + adapter" on the base's signatures, and its card shows the change against the
base (Δ per axis), which is what people actually want to know about an adapter.

## 5. Capability axes

Benchmarks are grouped into **axes** so that one formula covers many benchmark programs. The same axis names are
used for every type where they make sense; each type uses only the axes that apply.

| Axis | Covers (owner's words in brackets) |
|---|---|
| Knowledge | facts, expert knowledge |
| Reasoning | logic, puzzles, abstraction |
| Math | grade school to olympiad and research |
| Coding | code generation, editing, repo work (coding) |
| Agents and tools | function calling, tool use, browsing, computer use (skills, toolkits) |
| Instruction following | following format and constraint instructions |
| Long context | retrieval and reasoning over long inputs (context) |
| Language quality | grammar, acceptability, error correction, multilingual, translation (grammar) |
| Creativity | creative and long-form writing, diversity of generated media (creativity) |
| Perception | understanding images, documents, charts, video, audio |
| Prompt alignment | does generated media match the prompt (objects, counts, text in image, relations) |
| Fidelity and quality | realism, aesthetics, audio naturalness, artefacts |
| Consistency and physics | temporal consistency, identity, physical plausibility (video, 3D, editing) |
| Retrieval | ranking and embedding quality |
| Truthfulness and safety | hallucination, calibration, over-refusal, harmful compliance (shown separately, see NBS-D4) |

The [benchmark catalog](../research/benchmark-catalog-2026-12.md#3-suites-per-type-nbs-suite-v1) maps each benchmark
to its axis and type and marks it **Core** (popular, cheap, automatic), **Hard** (frontier, still discriminating),
**Extreme** (rare and very hard; often import-only) or **Preference** (human or judge votes).

## 6. The formulas

Each level is a pure function of signed inputs, so anyone can recompute it.

### 6.1 Level 0: raw results

A raw result is `r(m, b, c)`: the metric value of artefact `m` on benchmark `b` (pinned version and data digest)
under config `c` (shots, chain of thought, tools, thinking budget, sampling), with item count `n`, a confidence
interval from bootstrap over items, and its provenance tier (section 7). Network runs also keep **per-item**
results, which lets level 2b use item-level statistics.

### 6.2 Level 1: normalise every benchmark to "gap closed" (0..1)

Every metric is mapped to `g` = how much of the gap between a **floor** `F_b` (what a trivial system gets) and a
**ceiling** `H_b` (the best achievable) the model closes. This is the common currency that makes a WER, an FID and
an accuracy comparable. `clamp` keeps `g` in `[0, 1]`.

| Metric kind | Formula | Floor `F_b` | Ceiling `H_b` |
|---|---|---|---|
| Accuracy, pass@1, F1, nDCG (higher better) | `g = clamp((r - F) / (H - F))` | chance rate (1/choices) or trivial-baseline score | 1.0, or the label-noise ceiling where one is published |
| Error rates and distances (WER, CER, FID, FVD, FAD, LPIPS, MASE; lower better) | `g = clamp((ln F - ln r) / (ln F - ln H))` | score of a fixed weak reference system | reference value (for example FID between two halves of the real set, human transcriber WER) |
| Ratings on a scale (judge rubric 1..10, MOS 1..5) | `g = clamp((r - lo) / (hi - lo))` after judge calibration | scale minimum | scale maximum |
| Elo / Bradley-Terry (arenas) | `g = mean over anchors a of 1 / (1 + 10^((R_a - R_m) / 400))` | fixed anchor set per scoring version (weak, middle and strong models) | - |
| Pairwise win rate against a reference (for example generated vs real images) | `g = min(1, 2 * winrate)` | 0 | 0.5 win rate against real media = indistinguishable |

The log form for error metrics is used because improvements there are multiplicative (halving WER from 4 % to 2 %
is as hard as from 8 % to 4 %). The original OpenLLM-Leaderboard v2 used the same chance floor for multiple
choice. Human-expert levels are stored as markers on each benchmark and shown on charts, but they are not the
ceiling, so a model can score above human level without hitting a cap.

### 6.3 Level 2: axis scores

**Version 1 (transparent average).** For artefact `m` and axis `a`:

```
A(m, a) = sum_b  q_b * w_b * g(m, b)  /  sum_b  q_b * w_b        over benchmarks b in axis a that m has
```

- `w_b` is the benchmark's weight in the published suite profile (usually 1, so each benchmark counts once,
  not each subtask; this avoids the "split a benchmark in two and it counts double" problem Epoch AI describes).
- `q_b` is a **quality factor** in `[0.25, 1]`: lowered when a benchmark is saturated (the top 10 % of scored
  models are all above `g = 0.95`), when its items predate the model's release (contamination risk, measured with
  the dated windows in 6.7), or when its results don't separate models (low item discrimination).

**Version 2 (item response theory, once enough data exists).** Per axis, fit a two-parameter IRT model on the
network's item-level results:

```
P(model m answers item i correctly) = sigmoid( alpha_i * (theta(m, a) - beta_i) )
```

`theta` is the model's ability on that axis, `beta_i` the item difficulty, `alpha_i` its discrimination. This is
the item-level version of Epoch AI's benchmark stitching (score = sigmoid(alpha_b (C_m - D_b)), fitted across
benchmarks), and it handles missing benchmarks naturally: a model scored on different benchmarks of the same axis
still lands on the same scale. `theta` is mapped to `0..1` with fixed anchor models per scoring version.
Benchmark-level results imported from outside (no items) enter as benchmark-level observations, like Epoch's ECI.
IRT also powers the **Quick** tier: tinyBenchmarks showed about 100 well-chosen items per benchmark estimate the
full score within about 2 % on average, which cuts network cost by more than 100 times for large benchmarks.

### 6.4 Level 3: type score (one per signature)

For a signature `s` with weight profile `W(s, a)` over its axes (published per type, see the catalog page):

```
T(m, s) = ( sum_a W(s,a) * A(m,a)^p  /  sum_a W(s,a) ) ^ (1/p)          p = 0.5
coverage C(m, s) = sum of W(s,a) over axes that m has  /  sum of all W(s,a)
```

- The power mean with `p = 0.5` sits between the plain average (`p = 1`) and the geometric mean (`p -> 0`): a
  model that is great at one axis and zero at another scores lower than a balanced model, but one weak axis does
  not wipe out the score.
- Missing axes are left out of the mean and lower the **coverage** instead of counting as zero. A type score with
  coverage under 0.6 is shown as **provisional**.
- Every type score is shown on a 0..1000 scale with its confidence band, for example `T→T 712 ± 18 (coverage 94 %)`,
  next to its axis bars.

Example weight profile for T→T (full table per type in the catalog): Knowledge 1, Reasoning 1.25, Math 1,
Coding 1.25, Agents and tools 1, Instruction following 0.75, Long context 0.75, Language quality 0.75,
Creativity 0.5, Truthfulness 0.5.

### 6.5 Level 4: the NEXUS Universal Score (compare any two models)

A text model and an image model have no shared benchmark, so a single list of benchmarks can't compare them. What
they do share is the gap-closed scale: a type score of 700 means "closes 70 % of the gap between trivial and best
achievable on that type's standard suite". The universal score combines **how good** a model is where it works with
**how much** it covers.

```
Q(m) = ( sum over supported s of d_s * T(m,s)^p  /  sum over supported s of d_s ) ^ (1/p)      quality, p = 0.5
B(m) = sum over all families f of d_f * min(1, best T(m, s in f) / tau)  /  sum over all f of d_f   breadth, tau = 0.5
U(m) = 1000 * Q(m)^(1 - beta) * B(m)^beta                                                        beta = 0.25
```

- `d_f` is the importance of each **family** (Language, Vision understanding, Audio understanding, Image, Video,
  Audio generation, 3D, Retrieval). Default: equal weights. A switch can use network demand (share of catalog
  requests per family) instead.
- `tau = 0.5`: a model counts as fully covering a family once its best type score there reaches 500; below that it
  covers it in part.
- `beta` sets how much breadth matters. `beta = 0` gives "peak quality only", which is what most people want when
  comparing two specialists; that view is always one click away.

Worked examples (equal family weights, 8 families; totals computed exactly, the factors shown are rounded):

| Model | Type scores | Q | B | U |
|---|---|---|---|---|
| Top text-only LLM | T→T 0.90 | 0.90 | 1/8 = 0.125 | 1000 * 0.924 * 0.595 = **549** |
| Top text-to-image model | T→I 0.85 | 0.85 | 0.125 | 1000 * 0.885 * 0.595 = **526** |
| Strong omni model | T→T 0.80, vision 0.75, ASR 0.70, TTS 0.60, T→I 0.55 | 0.677 | 5/8 = 0.625 | 1000 * 0.746 * 0.889 = **663** |
| Weak omni model | five families at 0.30 | 0.30 | 5 * 0.6 / 8 = 0.375 | 1000 * 0.405 * 0.783 = **317** |

So a top specialist beats a weak generalist, a strong generalist beats a specialist, and two specialists of
different types compare by how much of their own type's gap they close. Every listing shows **U**, the
**type score for the type you filtered by**, and **peak** (`beta = 0`), so nobody is misled by one number.

### 6.6 Confidence, ties and minimum evidence

- Each score carries a 95 % interval from a bootstrap over items (and over benchmarks for axis and type scores).
- Ranks are shown as bands: two models whose intervals overlap share a rank band.
- A type score needs at least 3 benchmarks and 300 items across its axes; a universal score needs at least one
  non-provisional type score.

### 6.7 Freshness and contamination

- Rolling dated sets: like LiveCodeBench, each fresh-item benchmark records item dates; the scorer prefers items
  dated after the model's release (or after its stated training cut-off) and reports the window used.
- Sealed items: a held-out share of each NEXUS-curated benchmark is never published; providers get it encrypted
  for one job only (section 8.4), and a large gap between public and sealed scores flags contamination.
- Saturation: benchmarks whose top results all pass `g = 0.95` lose weight (`q_b`) and move to "legacy" in the
  next scoring version.

### 6.8 Any-to-any and cross-modal tasks

An omni model gets every per-signature score it supports, plus a **Cross-modal** axis for tasks that need several
modalities at once (OmniBench, WorldSense, Daily-Omni, MME-Unify's "unify" tasks, UniEval, UmniBench, interleaved
image-and-text generation). The cross-modal axis counts once in the omni model's quality `Q` as its own entry.

### 6.9 Speed and usage (not part of U)

Shown beside every score, never folded into it (owner triangle rule): tokens or images or seconds of audio per
second on a stated hardware class, time to first token, peak memory, disk size, and **tokens used per solved task**
(reasoning models can spend ten times more). A "value" view divides type score by memory or by cost.

## 7. Imported scores: reuse published results, always cited

Owner follow-up (2026-12-21 08:29Z and 08:31Z): reuse existing scores of paid models (Anthropic, Google, OpenAI and
others) and of any published model instead of re-running every benchmark, say clearly that it is imported data,
and cite the source.

### 7.1 Provenance tiers

| Tier | Source | Badge | Counted in |
|---|---|---|---|
| N2 | Network run, reproduced by a second independent provider within tolerance | **Verified (network)** | All views |
| N1 | Network run, single provider | **Network** | All views |
| I1 | Independent third party that ran the evaluation itself (for example Epoch AI internal runs, Artificial Analysis, LMArena votes, MTEB / Open ASR / VBench leaderboards, Hugging Face `verified` eval results) | **Imported, independent** + source link | Default view |
| I2 | The model's own vendor or author (model card, system card, technical report, blog) | **Imported, self-reported** + source link | Default view, lower trust weight |
| I3 | Community claim (an unmerged Hugging Face eval-results pull request, a forum post) | **Unverified claim** | Shown only, never scored |

- **Trust weight in formulas:** N2 1.0, N1 0.9, I1 0.85, I2 0.6. It multiplies `q_b` for that observation.
- **Two published views:** "All evidence" (default, uses N and I tiers) and "Network-verified only". The share of
  evidence that is imported is shown on every score ("62 % imported").
- **Discrepancy flag:** when a network run and an imported number for the same benchmark and config disagree beyond
  both intervals, both are shown with a "differs from vendor claim" note. The network number wins in the scores.

### 7.2 What an imported record holds (and how it is cited)

Each import is a signed record:

```
nexus-bench-import-v1 {
  model:      catalog id + vendor model id + exact version/date string as the source names it
  benchmark:  canonical id + version as the source names it (mapped to our id, mapping shown)
  value, unit, interval (if given), n (if given)
  config:     shots, tools, thinking/effort setting, pass@k, judge model (as stated; "not stated" is allowed)
  source:     url, publisher, title, published date, retrieved_at, sha256 of the fetched page or file,
              exact quote or table cell location, licence of the data
  tier:       I1 | I2 | I3
  importer:   node key + signature
}
```

The model's benchmark section shows a numbered footnote per imported number with publisher, title, date and link,
for example: "AIME 2025 87.0 [3] ... [3] Vendor X, 'Model Y system card', 2026-10-02, retrieved 2026-12-21".

### 7.3 Sources and their terms (checked 2026-12-21)

| Source | What it has | Terms | Use |
|---|---|---|---|
| Epoch AI Benchmarking Hub | Internal and external runs of many frontier models; CSV download, Python client | Data under **CC BY 4.0** with credit; benchmark items keep their own licences | Import (I1 for internal runs, I2/I1 for external runs by source) |
| LMArena leaderboard dataset (Hugging Face `lmarena-ai/leaderboard-dataset`) | Bradley-Terry ratings with intervals for text, vision, search, document, code (webdev), text-to-image, image edit, text-to-video, image-to-video, video edit, agent arenas | **CC BY 4.0** | Import (I1), preference axes |
| Artificial Analysis free Data API | Intelligence index, per-benchmark results, speed, price; also image/video/speech arenas | Attribution required for all use; Terms of Use and Data Platform Terms must be checked for redistribution before we republish numbers (NBS-21 gate) | Import only after the terms check passes |
| Hugging Face eval results (`.eval_results/*.yaml`, `model-index` in card metadata) | Per-model results with `verified` / `community` badges | Model repo licence | Import: `verified` as I1, merged author results as I2, open PRs as I3 |
| Vendor pages (model cards, system cards, technical reports, blogs) | Self-reported scores of closed and open models | Quote facts with citation; store the number, the link and a hash, not page copies | I2 |
| Task leaderboards (MTEB, Open ASR Leaderboard, VBench, BFCL, SWE-bench, LiveCodeBench, Terminal-Bench, ARC Prize) | Results run by the benchmark owners or submitted with logs | Per site | I1 where the owner ran it, I2 for submitted results |

Importing is automated (NBS-20..24): fetchers per source, a mapping table from source names to canonical
benchmark ids and versions, and a review queue for records that can't be mapped automatically (an unknown name
or an unclear config). Closed API models are scored from imports; the network re-runs a benchmark on a paid API only
when a provider volunteers their own key and budget (opt-in, NBS-D5).

## 8. How the network runs benchmarks

### 8.1 Roles

| Role | Who | Does |
|---|---|---|
| Submitter | anyone with a signed key (publishing to the catalog submits automatically) | Asks for a model to be scored, picks suites and tier |
| Scheduler | every peer, by the shared rules in 8.7 (decentralized, owner rule 2026-12-22); gateway hubs and the master are optional relays and witnesses | Keeps the queue (8.2), splits suites into shards, assigns jobs |
| Bench provider | node with `bench.run` switched on and an MFA contributor account | Runs shards on its hardware, returns signed results |
| Judge provider | node with `bench.judge` on | Scores outputs that need an LLM or vision judge (open-weight judges only, NBS-D6) |
| Verifier | another bench provider chosen at random | Re-runs a random share of items |
| Aggregator | scheduler | Computes scores (section 6), signs score snapshots for the catalog index |

### 8.2 The queue: durable, first come first served, finishes every job

Owner follow-up (2026-12-21 08:32Z): jobs persist until they finish and run in the order users submitted them.

- **Order:** strict FIFO by the **gateway's signed receipt time** of the submission (not the client's clock, which
  can be faked), with a sequence number as tie-break. Within a submission, shards keep their own order. The only
  exceptions are explicit and visible: a submitter's own job can be cancelled, and verification re-runs of an
  already-started job go ahead of new jobs so started work finishes.
- **Durable:** the queue is an append-only, signed log (SQLite WAL on a single gateway, the shared Redis stream
  already used for replica scaling when there are several replicas, replicated to the Private master). A restart,
  crash or failover resumes from the log; nothing is lost.
- **Job states:** `queued -> leased -> running -> submitted -> verifying -> done`, or `failed -> queued` again.
  A lease has a heartbeat; if a provider goes silent past the lease time the shard goes back to the **same place**
  in the queue (its original position), not to the back. A shard that fails on three different providers is marked
  `needs-attention` with the reasons, still kept, and the submitter is told.
- **Idempotent:** job id = hash of (artefact CID, suite id and version, shard, config). Submitting the same thing
  twice joins the existing job; results already in the index are reused.
- **Fairness without reordering:** per-user caps on queued jobs and on running shards (owner rule 2026-12-07,
  per-user caps on concurrent orchestrations) stop one user filling the network, but never move anyone ahead of
  earlier submissions.
- **Visible:** every submitter sees their position, estimated start and finish, which shards are done, and a
  history log; the catalog shows "scoring in progress (4 of 12 suites)".
- **Automatic jobs, ordered by posting time:** when someone posts a model to the catalog, the gateway's signed
  publish receipt time **is** its place in the benchmark queue (owner follow-up 2026-12-21 08:33Z). The Quick tier
  (8.6) is enqueued automatically at that moment, so models are benchmarked in the order they were posted, across
  all users; a user's own models keep their posting order too. Later requests for Standard or Full join the queue at
  the time they are made.

### 8.3 A job, end to end

1. Provider claims the next shard it can run (hardware class, disk, licence acceptance, modality).
2. Fetches the model by CID (CSH fetch, verified block by block) and the **benchmark pack** by CID (signed pack:
   items, scorer, harness version pin, expected digests).
3. Runs the pinned harness in a sandbox (no network for model-written code; the LiveCodeBench sandbox pattern:
   `unshare -rn`, rlimits, empty environment). Greedy decoding and fixed seeds unless the benchmark needs sampling.
4. Returns a **result bundle**: per-item outputs (hashes, plus the outputs themselves where the licence allows),
   per-item scores, logs, runtime facts (hardware class, speed, memory), signed with the node key as a
   compute receipt.
5. Verification (8.4), then the aggregator updates scores and signs a new index snapshot; the model's card section
   regenerates (section 9).

### 8.4 Trust: making results hard to fake

| Threat | Control |
|---|---|
| Provider returns made-up scores | Random 10-20 % of items re-run by a second provider; per-item agreement must pass a tolerance (greedy text: same answer on at least 95 % of items); mismatch is a reputation strike and the shard is re-run |
| Provider tests a different (better) model | Results carry the model CID; verifiers re-run on the CID; canary items whose answers differ between known models catch swaps |
| Lazy or broken provider | Calibration jobs: reference models with known scores are re-run regularly; a provider whose reference scores drift is quarantined (reuses `output_checks.go` canaries and `reputation.go`) |
| Publisher trains on the test | Sealed items and fresh dated windows (6.7); public-vs-sealed gap flags contamination |
| Publisher picks a friendly provider | Scheduler assigns providers at random (crypto RNG); publisher can't choose |
| Judge bias or collusion | Open-weight judges from a different family than the candidate; judge commits a hash of its score before learning which model wrote the output (commit-reveal); two judges on a sample |
| Sybil providers | MFA contributor accounts bound to node keys; slow start in reputation; caps per account |
| Leaking sealed items | Sealed shards go only to trusted-level nodes, encrypted to the job key, rotated after use |
| Harmful benchmark content (safety suites) | Safety suites run only on providers who opt in to them; child-safety core screen stays locked (owner D10) |

### 8.5 Providers keep nothing after a job, and only capable peers get a job

Owner follow-up (2026-12-21 08:34Z): providers should not have to retain data; files live only for the time of the
benchmark, and only peers with enough storage (and other resources) for the benchmark and the model size take it.

- **Eligibility before claiming.** Each shard states its needs: model size on disk, benchmark pack size, scratch
  space for outputs (for example generated video), RAM and VRAM for the model at the stated quantisation, modality
  support, expected run time. The provider client checks free disk (with the existing free-space floor from the
  drive safeguards), memory and its own caps before it may claim; the scheduler only offers shards the provider's
  signed capability advert says it can run. Large models can be split by layer slices across a slice swarm only
  when the benchmark allows it.
- **Ephemeral workspace.** Each job gets its own temporary folder; the model, the pack, outputs and logs live there
  only while the job runs. After the result bundle is submitted and acknowledged, the folder is deleted (also after
  a crash, on the next start). Sealed items are held encrypted and in memory where possible.
- **Streaming where possible.** Models load straight from fetched blocks (sliced and direct loading), and benchmark
  items stream shard by shard, so peak disk use stays close to the model size.
- **Keeping a copy is opt-in.** A provider may choose to keep a model to seed it for the catalog (CSH seeding caps
  apply) or to cache popular benchmark packs; the default is to keep nothing.
- **Nothing private leaves.** Result bundles carry outputs and scores only, never the provider's own files or paths
  (CWE-200).

### 8.6 Tiers and cost

| Tier | Items | Use |
|---|---|---|
| Quick | about 100 IRT-chosen items per benchmark on the Core suite | Automatic for every new catalog item |
| Standard | Core + Hard suites, about 500 items per benchmark or the full set if smaller | On request, or when a model gets popular |
| Full | everything in the suite, plus agentic and preference suites | On request, for flagship models |

Credits from the existing ledger pay providers per verified shard; submitters spend credits only for Standard and
Full on demand (Quick is free and automatic), defaults set by the network operator.

### 8.7 Decentralized operation (owner rule 2026-12-22)

Owner (2026-12-22 07:20Z): "This should be decentralized design principle just like the other decentralized thread
concepts." Sections 8.1-8.6 were first built around a gateway hub (NBS-15..19: a queue file, a gateway lock,
gateway-chosen providers, gateway verdicts). They stay, but only as **one optional relay and witness** among peers,
the way a CSH gateway hub is one optional index (CSH plan section 2, principle 3). The decentralized design:

| Piece | Hub version (built) | Decentralized version (rows NBS-32..38) |
|---|---|---|
| Job | gateway receipt in its queue file | `nexus-bench-job-v1` record signed by the submitter (hybrid Ed25519 + ML-DSA like every record); job id = its CID; order time = the signed CSH publish time for automatic jobs, else posted time with **k peer witness signatures** (a faked clock needs k colluding witnesses); tie-break by CID |
| Queue | one file (or one Redis list per gateway) | the set of job records gossiped on the bench swarm topic (rendezvous key SHA-256("NEXUS-BENCH-QUEUE-V1"), same transport as CSH community seeding); every peer can rebuild the same ordered queue from the records; records are kept alive by seeding leases until done (CSH 7.4), so nothing is dropped when any one node leaves |
| Lease | gateway lock + lease token | `nexus-bench-claim-v1` signed by the provider (job CID, shard, advert, expiry; a heartbeat is a newer claim). Conflicts are settled by a rule anyone can compute: among valid live claims for a shard the lowest rendezvous rank SHA-256(job, shard, provider key) wins; a provider checks before it starts and backs off |
| Random assignment and verification | gateway crypto RNG | signed draws: for each published result a verifier signs the result CID with its node key; it may re-run the shard when SHA-256(signature) falls under the job's permille, and the ticket travels in its claim so anyone can check it. The producer can't predict an honest peer's draw, so re-signing a result until it escapes the check does not work. The producer's node and the submitter are excluded. Ranks are only fair among keys a peer already admits (Sybil control), and a submitter can still vary its own job to favour a known key; the draws are the control for that |
| Results | gateway results folder | `nexus-bench-result-v1` records published as CIDs and fetched over the CSH block exchange (types 48/49) |
| Verdicts and strikes | gateway log | computed locally by every peer from the public records (same agreement rule as NBS-18); reputation is each peer's own tally, like CSH votes, so no node decides alone |
| Scores and search | already local (`nexus-bench score`, `nexus-share index-scores`) | unchanged |
| Import reviews (NBS-23) | one hub authority key | any reviewer key can sign a review list; each client chooses which reviewer keys it trusts (the hub authority is only a default entry, like CSH revocations) |
| Sealed items (NBS-19 vault) | one master custodian | k-of-n custodians (threshold release) so no single holder can leak or withhold; needs an owner decision (NBS-38) |
| Credits | each gateway's own ledger | unchanged: a gateway rewards its own contributors, but from public verdicts any peer can check |

The hub pieces become adapters: a gateway imports and exports these records (NBS-35), its signed log and Redis
sharing are just a durable witness for its own users, and a provider can claim from the swarm or from any relay.

### 8.8 Developer benchmark API for Hugging Face models (owner rule 2026-12-22 07:24Z)

Owner (2026-12-22 07:24Z): benchmarking should also be a **developer API service** for models outside the NEXUS
network: a developer asks for the benchmark results of a Hugging Face model and gets a structured JSON answer.
Hugging Face only for now. Providers need nexus-engine installed and running, or the nexus-p2p-network desktop app can
bundle nexus-engine as an **optional** component with all benchmark software pre-bundled.

- **Request** (any relay that offers the API, a gateway by default; the job itself is a decentralized job record,
  8.7): `POST /v1/bench/hf` with an API key and `{repo, revision?, benchmarks[] | suite, tier}`. The relay resolves
  `revision` to a full commit SHA on huggingface.co (fixed host, no user-given URLs: no SSRF), lists the files and
  their LFS SHA-256 digests, and refuses gated repos, pickle-only weights and licences the licence registry
  (CSH-22) marks pointer-only. The model's CID is computed from the pinned file digests, so the same commit always
  gives the same job id and existing results are returned at once instead of re-running.
- **Answer** (`GET /v1/bench/hf/{job}` and the same body when finished): versioned JSON `nexus-bench-api-v1`:
  `{repo, revision, model_cid, status, queue {position, eta_s}, results[] {benchmark, version, value, ci, n_items,
  provenance (N2 / N1 network, I1-I3 imported, always labelled), result_cid, signer_key, verified}, scores
  {type scores, universal, coverage, provisional}, imported[] {value, source, citation}, records_url}`. Every number
  links to its signed record, so a developer can verify it offline with `nexus-bench verify`.
- **Controls**: API key, per-key caps and rate limits (gateway limits), Quick tier free and others on credits
  (NBS-D10), strict body allow-list, repo id allow-list `owner/name` (letters, digits, `-_.`), answers never echo
  tokens, no pickle ever loaded by providers.
- **Providers**: the existing `p2pbench` client plus nexus-engine (runtime + `nexus-bench` + the pinned adapters and
  harnesses). The desktop app gains an optional "Benchmark provider" component that installs the same bundle, off by
  default, with the GPU display-safety rule and the drive free-space floor applied; it fetches the model straight from
  huggingface.co by pinned commit and checks every file's SHA-256 before loading, and keeps nothing after the job (8.5).

### 8.9 Scores per model and hardware, and choosing peers by score (owner ask 2026-12-22 07:44Z)

Owner (2026-12-22 07:44Z): providers should be able to opt in to benchmark scoring of **their own models on their own
hardware**, tier or model selection should be able to choose a peer by a **minimum score on a named benchmark**, and
the use of these scores should be planned across all repositories.

**What changes with hardware.** Speed and memory use always do. Accuracy on the same file with the same settings
usually changes little; it moves when the machine forces another quantisation, a shorter context, another runtime or
kernel, or when something is broken. So the two are handled differently:

| Fact | Who can prove it | How a peer is chosen by it |
|---|---|---|
| Accuracy on fixed items | any other peer, on any hardware, by running the same items | minimum score on a benchmark, with an optional number of admitted peers that must confirm it |
| Speed, time to first token | only the one who sends requests | the gateway's own measurements and signed fit cards (already built); never the provider's benchmark claim |

**Records (built, NBS-43).** The result record keeps its coarse `hardware` class and does not change. A provider that
opts in signs a `nexus-bench-host-v1` **host card**: node key, model CID, hardware class, the CIDs of its own results,
and an expiry of at most 30 days. No host name, serial number or address is in it.

**Filter (built, NBS-44).** `nexus_bench::host::check_host` is the one rule for every caller. The node's newest known
result for (model, hardware, benchmark) decides, so a card can't hide a worse later run. Options: minimum items,
maximum age, `confident` (the lower end of a 95 % interval must pass) and `confirm` (N admitted peers agree item by
item on the same data and settings). Every doubt refuses the peer with a fixed reason.

**Shown per hardware (built, NBS-55).** `nexus-bench host export` writes `nexus-bench-hardware-v1`: per model and
hardware class the number of hosts and, per benchmark, the middle host's value (of two the worse), the range, and
the hosts' own speed and memory figures. One key is one host and its newest result decides, as in the filter, with
the same default limits (30 days, 100 items). The caller can count only admitted keys and only results on a live
card. It is its own file beside the scores export,
because readers of that file refuse unknown fields. Speed and memory stay display only, as the table above says.

**Evidence for records kept elsewhere (built, first half of NBS-48).** `nexus-bench evidence` verifies signed
results and prints one `nexus-bench-evidence-v1` line each: the record's SHA-256 and id, the signer, the model's
content id, the benchmark, the value in whole millionths, the direction, the item count, the hardware text, the
time, the benchmark version and a hash over the run settings. With `--model-file` it also prints the model file's
plain SHA-256, but only when that file is the model the signed record names; any other file stops the call. A store
that keeps its own records about models (the lineage of a merged or grown model in nexus-database) keeps these
lines beside its record and never copies the signature check. A line is derived and unsigned: the proof stays the
signed record it names by hash. `nexus-bench evidence-check` is the reference reader, and
`crates/nexus-bench/tests/data/evidence-vectors.json` holds good and refused lines for readers written elsewhere.

**Escalation by floor (built, second half of NBS-48).** `nexus-runtime decide --escalate-below T` answers with a small
model and asks one larger model once about the items the small one is unsure of. The larger model is named, or it is the
smallest installed model that is larger than the first and whose own signed result here meets a floor on a named
benchmark (the NBS-47 rule). "Unsure" is the `nxdb` rule of nexus-database (threshold, confidence through a fitted
temperature, one escalation at most). Each line of the output names the model that answered and, when a score chose it,
the hashes of the model and of the result. A floor nobody meets is not lowered: the answers stay marked `uncertain`.

**Selection rules for all callers.**
1. A score floor only **removes** peers. It never adds one and never lowers a trust, licence or approval rule.
2. No peer left means a clear refusal with reasons, or the caller's stated fallback. The floor is never dropped silently.
3. VRAM tiers keep their meaning (which model fits). A floor is a second condition a tier, request or role may carry.
4. A peer's unconfirmed claim is enough for private or already trusted nodes. Public nodes need confirmation.
5. Scoring your own models is off by default, runs only when the machine is idle, and follows the GPU display rule.

**Where scores help, repository by repository** (proposals until their row is done):

| Repository | Use | Row |
|---|---|---|
| nexus-engine | `nexus-runtime` picks the smallest installed model that meets a floor for the task, instead of a fixed name; the desktop shows "your score on this computer" beside the network's, and warns when a local run is clearly lower (wrong template, broken quant or kernel) | NBS-47 |
| nexus-p2p-network | per-request and per-tier floors in the gateway router, shown in the "why this node" view; `climb-best` starts from measured scores, not only priors; federation placement and mission helpers use the same filter; distillation picks teachers from paired results | NBS-45 |
| nexus-p2p-network (provider) | `p2pbench` scores the owner's own models when idle and publishes the host card | NBS-46 |
| nexus-database | NXDB stores and merged or grown models carry benchmark evidence beside their lineage (lines from `nexus-bench evidence`, each naming its signed record by hash), so a merge that lowers a score is visible; the escalation step picks the next model by floor (built in `nexus-runtime decide --escalate-below`) | NBS-48 (nexus-database rows NXDB-73 and NXDB-74) |
| 9router-nexus | combos order or skip models by a floor per task; imported scores keep their "imported" label and source | NBS-49 |
| tandemforge | the model registry shows coding and tool-call scores per model and computer; mission roles state a floor, which fits its "smallest capable model" principle (built 2026-12-22) | NBS-50 |
| nexus-p2p-ide | a floor per kind of work (chat, agent work, missions) in settings, and scores in the model picker (built 2026-12-22) | NBS-51 |
| nexus-p2p-private | the master stores and witnesses host cards for its federations as one optional source; admins set the default admitted keys | NBS-52 |
| arena-nexus-engine | its auto-mode and compression experiments report paired scores as well as speed, so a faster method that loses accuracy is seen at once | NBS-53 |
| artex | the operator can require a tool-call and instruction-following floor before a model may drive an autonomous run; it reads the public JSON only, so its AGPL code stays separate, and no offensive benchmark is added | NBS-54 |
| nexus-engine (catalog) | a model's page shows what hosts measured on each hardware class (score, speed, memory, number of hosts), so a reader sees the model "on hardware like mine"; the community hub builds the view (its row CSH-31) from the `nexus-bench-hardware-v1` export | NBS-55 |

**Further ideas from the brainstorm, not yet rows:** route by task class with a different benchmark for each; canary
items mixed into normal traffic to notice a peer that swapped its model; automatic re-scoring after a driver or runtime
update; a warning when a quantisation loses more than its family usually does; score per credit as a sort order.

**Limits.** A provider can run the benchmark on a good model and serve a worse one; confirmation proves the claim, not
later behaviour, so canaries and output checks stay necessary. Published item scores can be copied by a dishonest
confirming peer, so confirmation is only as good as the admitted key list. Small runs are noisy: 80 of 100 correct has a
95 % lower bound of 71 %.

## 9. Benchmark section in every model's description (automatic)

Owner follow-up (2026-12-21 08:31Z): show results and comparisons in the model's Markdown description,
automatically.

- The catalog preview (CSH-9 card, CSH-10 Community tab) gets a generated **Benchmark results** block under the
  publisher's README: universal score, type scores with coverage, axis bars, a table of benchmark results with
  provenance badges and footnoted citations, and a comparison against the closest models (same signature, similar
  size, same licence class), a "versus base" table for fine-tunes, LoRA adapters and quantisations, and a history
  line across scoring versions.
- It is **regenerated automatically** whenever a new signed score snapshot arrives; nobody has to edit anything.
- It never edits the publisher's own README text. A publisher who wants the block inside their README adds a marker
  (`<!-- nexus-bench:start -->` / `<!-- nexus-bench:end -->`) and the publish tool fills it.
- Export: the same results can be written as Hugging Face `.eval_results/*.yaml` (with `source.url` pointing at the
  signed NEXUS run) so a publisher can open a pull request on their Hugging Face repo (opt-in, NBS-D8).

## 10. Search by score

Catalog search (CSH-8 index) gets score fields: `type:T→I score.alignment>=0.7 size<=12B licence:apache
quant:Q4_K_M sort:U`, filters for "verified only", "has sealed-set results", minimum coverage, and sort by universal,
type or any axis score, or by value (score per GB, score per second).

## 11. What goes in which repo

| Repo | Builds |
|---|---|
| **nexus-engine** | `nexus-bench` crate and CLI: benchmark pack format, harness adapters (Python runners called in a sandbox), scorer (levels 1-4), IRT fitter, import record format and verifiers, recompute, catalog index fields, desktop benchmark block and comparisons, search filters |
| **nexus-p2p-network** | Durable FIFO queue and scheduler on the gateway hub, provider client (Go node: claim, lease, heartbeat, submit), verification and calibration jobs, judge routing with commit-reveal, credits, federation of queues and score snapshots |
| **nexus-p2p-private** | Sealed item vault, master queue replica, score snapshot witness, import review queue |
| **nexus-p2p-ide** | Benchmark block and comparisons in the IDE's community panel |

## 12. Rows

Order: scoring math and import first (useful even before the network runs anything), then the queue and
providers, then media types.

| Id | Repo | Task | Depends |
|---|---|---|---|
| NBS-0 | engine | **Done 2026-12-21.** This plan, the benchmark catalog and Hugging Face card survey (`scripts/research/nbs_hf_card_survey.py`), pointer pages, memory note | - |
| NBS-1 | engine | **Done 2026-12-21** (`crates/nexus-bench`, gate `scripts/real/nbs_score_check.sh`). `nexus-bench` crate: canonical benchmark registry (ids, versions, axis, metric kind, floor, ceiling, human marker, licence), result record `nexus-bench-result-v1` (signed) | 0 |
| NBS-2 | engine | **Done 2026-12-21** (`pack.rs`, `data/pack-licences-v1.json`, `nexus-bench pack build/verify`, real gate `scripts/real/nbs_pack_real.sh` with IFEval). Benchmark pack format (CID, items, scorer, harness pin, sealed share); licence check of every harness and dataset before packing | 1 |
| NBS-3 | engine | **Done 2026-12-21** (`crates/nexus-bench`, gate `scripts/real/nbs_score_check.sh`). Scorer levels 1-4 (normalise, axis, type, universal) with weight profiles per type, bootstrap intervals, coverage, provisional rules, `score --recompute` | 1 |
| NBS-4 | engine | **Partial 2026-12-21**: `scripts/bench/nbs_adapters.py` + `ifeval_checks.py` run GSM8K, MATH-500, BBH, MMLU-Pro and IFEval end to end on the native runtime (gate `scripts/real/nbs_adapters_real.sh`); LiveCodeBench via `scripts/lcb`; GPQA (gated), BLiMP (needs a log-prob route) and RULER open. Text adapters wave 1: LiveCodeBench (existing), lm-evaluation-harness tasks (MMLU-Pro, GPQA, BBH, IFEval, GSM8K, MATH-500), BLiMP, RULER | 2 |
| NBS-5 | engine | Text adapters wave 2: BFCL, tau-bench, EvalPlus, BigCodeBench, LongBench v2, creative writing (judge), Global-MMLU, FLORES | 4, 13 |
| NBS-6 | engine | Vision understanding adapters (VLMEvalKit / lmms-eval tasks: MMMU, MMBench, MathVista, ChartQA, DocVQA, OCRBench, HallusionBench, Video-MME) | 2 |
| NBS-7 | engine | Image generation adapters (GenEval, DPG-Bench, OneIG-Bench, HPS/ImageReward/PickScore, CMMD/FID on a fixed set), image editing (GEdit, ImgEdit) | 2, 13 |
| NBS-8 | engine | Video generation adapters (VBench, VBench-2.0 subset, VBench-I2V, FVD) with GPU safety caps | 2 |
| NBS-9 | engine | Audio adapters (Open ASR sets + FLEURS WER, TTS: Seed-TTS-eval WER + speaker similarity + UTMOS, MMAU, AudioCaps FAD/CLAP) | 2 |
| NBS-10 | engine | Retrieval adapters (MTEB v2 tasks, BEIR, BRIGHT, ViDoRe) | 2 |
| NBS-11 | engine | Any-to-any cross-modal axis (OmniBench, WorldSense, MME-Unify) | 6, 7, 9 |
| NBS-12 | engine | **Done 2026-12-22** (value view `Report.value`: score per GiB of measured peak memory, median speed, tokens per solved item, hardware classes; Markdown value line; gate `scripts/real/nbs_value_real.sh` on the real Qwen2.5-0.5B run; value per credit waits for prices, NBS-D10). Earlier, **partial 2026-12-21**: signed `usage` in `nexus-bench-result-v1` (`record.rs` `UsageFacts`), derived tokens per second / per item / per solved item (`score.rs` `UsageView`), "Speed and usage" table in the Markdown block, adapters write it. Speed and usage facts in every result bundle; value views | 3 |
| NBS-13 | engine | **Done 2026-12-22**: `judge.rs` + `nexus-bench judge` (rubrics-v1, blinded fenced prompts, signed commit-reveal records, same-family refusal, calibration, two-judge agreement), driver `scripts/bench/nbs_judge_run.py`, gate `scripts/real/nbs_judge_real.sh` (Qwen2.5-0.5B judge fails calibration as expected). Gateway judge routing stays with the P2P rows. Judge runner: open-weight judges, rubric packs, calibration set, commit-reveal records | 2 |
| NBS-14 | engine | **Done 2026-12-22** (`crates/nexus-bench/src/irt.rs`, `nexus-bench irt fit/select/estimate`, adapters `--selection`; real-data gate `scripts/real/nbs_irt_real.sh`: 32 of 128 LiveBench coding items estimate 54 held-out models' full scores with 0.031 mean error vs 0.049 for random items). Use of IRT abilities inside the Universal Score is a scoring-version step under NBS-28/30. IRT fitter (2PL per axis), Quick-tier item selection, anchor mapping | 3, and enough results |
| NBS-15 | P2P-AI | **Done 2026-12-21** (2026-12-22 follow-ups on nexus-p2p-network main: `bench_compact.go` signed checkpoint compaction `POST /v1/bench/compact` (ee0d000e); `bench_shared.go` one queue across replicas over Redis, lines re-verified by every replica (b68e495d); nexus-p2p-network `P2P-AI-Gateways/Go/internal/gateway/bench_queue.go`, `GATEWAY_BENCH`, docs/features/benchmark-queue.md; one gateway, a signed hash-chained JSONL log instead of SQLite; the shared Redis stream across replicas and log compaction are follow-ups). Durable FIFO queue: signed submission receipts, append-only log (SQLite WAL / shared Redis stream), lease + heartbeat + return-to-same-position, idempotent job ids, per-user caps, position/ETA API | 1 |
| NBS-16 | P2P-AI | **Done 2026-12-22**: auto-sharding in nexus-p2p-network (`benchAutoShards`, `items` + `GATEWAY_BENCH_SHARD_ITEMS`). Earlier, **partial 2026-12-21** (nexus-p2p-network `bench_sched.go`: crypto-random offers in queue order `GATEWAY_BENCH_ASSIGN`, signed capability adverts bound to lease and result key `GATEWAY_BENCH_ADVERTS`, `POST /v1/bench/auto` Quick jobs ordered by posting time with derived needs, `p2pbench --advert-key`; the community hub queues Quick jobs on every model listing since 2026-12-22 (nexus-p2p-network main 90902ab0, `community_hub.go`)). Scheduler: shard suites, assign at random to capable providers, automatic Quick jobs for new catalog items | 15, CSH-14 |
| NBS-17 | P2P-AI | **Done 2026-12-21** (nexus-p2p-network `P2P-AI-Nodes/Go/cmd/p2pbench`, `internal/benchprov`; real e2e `scripts/real/nbs_provider_e2e.sh`). Go provider client: `bench.run` switch, caps, eligibility check (disk, RAM, VRAM, modality) before claiming, ephemeral per-job workspace deleted after submit or crash, claim/lease/heartbeat/submit, signed result receipts | 15 |
| NBS-18 | P2P-AI | **Done 2026-12-22** (credits into the contributor ledger: `bench_credits.go`, `GATEWAY_BENCH_CREDIT_TOKENS`, 14d11ca4; nexus-p2p-network `bench_verify.go`: `GATEWAY_BENCH_VERIFY_PERMILLE` crypto-random re-runs by a key that has not run the slice, item-by-item tolerance, tie-break, admin calibration jobs, strikes/quarantine/reinstate, credits per verified shard in the signed log; real two-provider e2e. Follow-ups: shared contributor-credits ledger, looser checks for sampled generators with NBS-5..11). Verification: redundancy sampling, tolerance checks, calibration jobs, reputation strikes, credits per verified shard | 16, 17 |
| NBS-19 | Private | **Done 2026-12-22** (nexus-p2p-private fcb3c30 `bench_replica.ts`: verified master replica of a gateway's signed queue log, head witnessed in the receipt log, `POST /v1/bench/snapshots/witness`; 0bf30b4 `bench_vault.ts`: sealed share encrypted at rest, released once to one job encrypted to the provider's X25519 key, then retired; nexus-p2p-network 8aa0c37f `GET /v1/bench/log`, 83670985 `p2pbench vault-key/vault-open`). Follow-ups: envelope handed out with the gateway lease; P-256 variant for FIPS-only deployments. Sealed item vault, master queue replica, score snapshot witness | 15 |
| NBS-20 | engine | **Done 2026-12-21** (`crates/nexus-bench`, gate `scripts/real/nbs_score_check.sh`). Import record `nexus-bench-import-v1`, verifier, citation rendering, discrepancy flags | 1 |
| NBS-21 | engine | **Partial 2026-12-21**: Epoch AI, LMArena and Hugging Face eval-results importers built (`importers.rs`, `nexus-bench import`, fetcher `scripts/research/nbs_fetch_sources.py`, gate `scripts/real/nbs_import_real.sh`); card `model-index` metadata imported since 2026-12-22 (`mi:` names, LibriSpeech WER first; gate `scripts/real/nbs_model_index_real.sh`); Artificial Analysis still blocked on terms (the only open part). Importers: Epoch AI CSV (CC BY 4.0), LMArena dataset (CC BY 4.0), Hugging Face eval results + `model-index`; Artificial Analysis only after its terms check | 20 |
| NBS-22 | engine | **Done 2026-12-22** (`crates/nexus-bench/src/vendor.rs`, `nexus-bench import vendor` / `vendor tables`, fetcher `scripts/research/nbs_fetch_vendor.py`, mappings in `crates/nexus-bench/data/vendor-maps/`; gate `scripts/real/nbs_vendor_real.sh` on the real DeepSeek-R1 card: 45 cited cells, 10 rows queued). More vendor mappings are data changes. Vendor-page importer: fetch, hash, extract table cells with a reviewable mapping; review queue for unmapped names/configs | 20 |
| NBS-23 | Private | **Done 2026-12-22** (nexus-p2p-private b08b582 `master/registry/src/bench_reviews.ts`: `MASTER_BENCH_REVIEWS`, admin submit/list/decide with scope `apply` + fresh TOTP, signed list `GET /v1/bench/import-reviews`; reader here `src/review.rs`, `--reviews --reviews-key [--reviewed-only]`, gate `scripts/real/nbs_reviews_real.sh`). Import review queue (approve mappings, reject bad records) | 22 |
| NBS-24 | engine | **Done 2026-12-22** (alias table `data/model-aliases-v1.json` + `aliases.rs`: 12 publisher orgs, 3 reviewed aliases; gate `scripts/real/nbs_alias_real.sh`: 47 joins on real data). Earlier, **partial 2026-12-21**: benchmark name map `data/source-map-v1.json` (Epoch 11, LMArena 5, Hugging Face 10 names) and model name key joining sources (`score::name_key`); reviewed alias table for names that differ by more than spelling open. Name and version mapping table (source names to canonical benchmark ids), with tests from real cards | 20 |
| NBS-25 | engine | **Partial 2026-12-22**: `nexus-bench block` + `markdown.rs` (escaped block, badges, citations, nearest models, README markers, `--base` versus-base table); `nexus-share preview --results` (network-owned marker section, publisher fakes replaced); Community tab score badges; `nexus-bench hf-eval-results` HF `.eval_results` export (gate `scripts/real/nbs_hf_eval_export_real.sh`). Open: publish wizard auto-fill, history line across scoring versions. Benchmark results block in the catalog preview and Community tab; comparison to nearest models; versus-base tables; README marker fill; HF `.eval_results` export | 3, 20, CSH-10 |
| NBS-26 | engine | **Done 2026-12-22**: `nexus-bench export` -> `nexus-bench-scores-v1` (gate `scripts/real/nbs_export_real.sh`, 835 real models); `nexus-share index-scores` + search `--min-score/--type/--min-type-score/--bench-verified/--sort score|type|value` (gate `scripts/real/nbs_index_scores_real.sh`, real model listing; a model posted with its licence text shows its score since the fix of 2026-12-22). Hub HTTP search (P2P) can pass the same filters later. Score fields and filters in the catalog index and search | 3, CSH-8 |
| NBS-27 | P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): queued jobs are shared too, one queue across a federation; checked with a real hub and two gateways on one machine, not across two computers or on Windows. **Partial 2026-12-22** (nexus-p2p-network d2a0f901, `bench_federation.go`): trusted federation members share their signed result records through the hub (`POST /v1/member/bench`, hello feature `bench_v1`, `fed_bench_records`), receivers verify again and serve `GET /v1/bench/federated`; Go verifier `sharepkg.VerifyBenchResult` with vectors signed by this crate. Open: one queue across a federation (sharing queued jobs). Federation of queues and score snapshots between gateways | 16, CSH-15 |
| NBS-28 | engine | **Done 2026-12-22** (`crates/nexus-bench/src/quality.rs`, `nexus-bench quality`: saturation, spread and IRT discrimination, sealed and dated contamination gaps per model, proposed `q_b` with reasons, `legacy_next_version`; gate `scripts/real/nbs_quality_real.sh` on real Epoch AI data: none saturated yet, closest GPQA Diamond 0.908). Applying proposals = a reviewed registry change per scoring version. Freshness: dated item windows per model, contamination flags, saturation and `q_b` updates per scoring version | 3 |
| NBS-29 | IDE | **Done 2026-12-26** by the community hub thread as its row CSH-33 (IDE pull request 75: `community_scores.rs`, `CommunityScores.tsx`). Benchmark block in the IDE community panel | 25 |
| NBS-30 | engine | Phase 3 types: 3D (GPTEval3D, Hi3DEval), classic vision, time series (GIFT-Eval), robotics (LIBERO, SimplerEnv) | 2 |
| NBS-31 | all | Docs: feature pages, file formats, commands, security log, HistoryTest runs | each row |
| NBS-32 | engine | **Done 2026-12-22** (`decentral.rs`, `nexus-bench queue`; plus `nexus-bench-witness-v1`; the Go reader and vectors are built with NBS-35). Decentralized records (8.7): `nexus-bench-job-v1` (submitter-signed, CID = job id, peer order witnesses) and `nexus-bench-claim-v1` (provider-signed lease), signing, checking, Go reader vectors | 15, 20 |
| NBS-33 | engine | **Done 2026-12-22** (order, winner with admission list, signed verification draws, agreement; `tally.rs` + `nexus-bench queue tally`: each peer's own verdict per result and standing per key, the NBS-18 rule for any number of re-runs, gate `scripts/real/nbs_tally_check.sh`). Since 2026-12-26 also for jobs with more than one shard (`nexus-bench-part-v1`, `parts.rs`). Limits: the Go node and the runtime don't call the tally yet, nothing acts on strikes. Rules anyone can compute (8.7): queue order from job records, claim conflicts by rendezvous rank, verifiable verification selection, local verdict and reputation tally from records | 32, 18 |
| NBS-34 | engine | **Done 2026-12-22** (`nexus-bench` `swarm.rs`, runtime `bench_swarm.rs`, request types 50/51, switch `share_bench`; [page](../features/benchmark-record-swarm.md); lab test with real swarm managers). Open: desktop click-through on a PC. Bench swarm transport: gossip job/claim/result records and seed results as CIDs over the CSH community swarm (message the CSH thread first: touches nexus-share/runtime share paths) | 32, CSH-12 |
| NBS-35 | P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): jobs, claims, shards, checks and offers also work without a server in the middle. Open: Windows. **Partial 2026-12-22** (result records both ways through a nexus-runtime on the gateway's machine, `GATEWAY_BENCH_SWARM`; nexus-p2p-network `docs/features/benchmark-swarm-relay.md`, real check against the runtime passed; `GATEWAY_BENCH_SWARM_JOBS`: the gateway witnesses jobs from the peers and queues those of allowed keys, checked against the real `nexus-bench`; open: claim records, handing the gateway's own jobs to the peers). Gateway as an optional relay: import/export of job, claim and result records between the gateway queue and the swarm | 32, 34 |
| NBS-36 | P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): `p2pbench swarm-work` runs shards and checks of jobs found in the peer network. Open: Windows. **Partial 2026-12-22** (`p2pbench swarm-publish` hands a provider's result records to the peer network; `p2pbench swarm-work` (first on P2P main as 4de818ee2; a squash of another pull request removed it by mistake, PR 763 restored it as 9797caee6, and the unit tests and the real end-to-end check passed again on that commit, P2P main a10508bdc) takes one-shard jobs straight from the peer network: witness, claim, run only as the winner among admitted keys, publish; the Go claim rule matches `decentral.rs` in 14 shared cases and was checked against a real runtime and model; open: jobs with more shards, the verify role, fetching the model from the community share, Windows and macOS). `p2pbench` decentralized mode: claim from the swarm or any relay, not one gateway URL | 33, 35 |
| NBS-37 | engine, Private | **Partial 2026-12-22** (client side done: `review_trust.rs`, `--reviews-trust` with the client's own keys, approve and reject quorums, gate `scripts/real/nbs_review_trust_check.sh`; open: a signing tool for reviewers other than the master, and fetching their lists). Reviewer trust lists: several reviewer keys, client-chosen trust set (NBS-23 hub key only a default) | 23 |
| NBS-39 | P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): one run answers every equal request and published scores are reused. **Partial 2026-12-22** (nexus-p2p-network 948f2aeb `bench_hf.go`; scores in the answer, restart-safe and licence check done; open: reuse of existing results). Developer benchmark API for Hugging Face models (8.8): `POST /v1/bench/hf`, `GET /v1/bench/hf/{job}`, pinned revision resolve, gated/pickle/licence refusals, reuse of existing results | 32, 35 |
| NBS-40 | engine, P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): the Rust side reads and checks an answer (`nexus-bench api-check`) and pins the model id to the Go gateway's bytes; nothing in the engine writes the answer. **Partial 2026-12-22** (Go encoder and docs page; Rust encoder and shared vectors open). `nexus-bench-api-v1` JSON answer: schema, docs page, examples, Go and Rust encoders kept identical by vectors | 26, 39 |
| NBS-41 | engine, P2P-AI | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): 14 more download hosts, waiting for the owner's approval; one GGUF file of a repo can be asked for. Open: Windows. **Partial 2026-12-22** (provider download in nexus-p2p-network `benchprov/hf.go`; the gateway puts `hf` on the lease; runner `p2pbench-nexus-hf-runner.sh` checked end to end with two real models; open: CDN hosts outside the United States, Windows). Hugging Face fetch for providers: pinned commit, LFS SHA-256 per file, no pickle, licence check, ephemeral folder | 17, CSH-22 |
| NBS-42 | P2P-AI, engine | **Update 2026-12-26** (nexus-p2p-network pull request 841, not yet merged): the desktop app has the benchmark provider and its kit, checked on Linux through the app's own code. Open: the packaged app on Windows. Optional "Benchmark provider" bundle in the nexus-p2p-network desktop app: nexus-engine runtime, `nexus-bench`, pinned adapters and harnesses, packs; off by default; Windows check on the owner's PC | 36, 41 |
| NBS-43 | engine | **Done 2026-12-22** (`host.rs`, `nexus-bench host sign` / `verify`, gate `scripts/real/nbs_host_check.sh`). Host card `nexus-bench-host-v1`: a node's own results for one model on one hardware class (8.9) | 1, 32 |
| NBS-44 | engine | **Done 2026-12-22** (`host::check_host`, `nexus-bench host check`). Minimum-score peer filter with item, age, interval and confirmation rules | 43 |
| NBS-45 | P2P-AI | **Done 2026-12-22** (nexus-p2p-network `docs/features/minimum-score-routing.md`; shared vectors `crates/nexus-bench/tests/data/host-vectors.json`). Gateway: read host cards from nodes, Go filter kept identical by vectors, minimum score per request and per tier, reasons in the routing explanation | 44 |
| NBS-46 | P2P-AI | **Done 2026-12-22** (`p2pbench own`; Windows run open). `p2pbench` opt-in: score the owner's own models when idle, sign and publish the host card, re-score after changes | 43, 17 |
| NBS-47 | engine | **Partial 2026-12-22** (`host::local_score`, `host::pick_smallest`, `nexus-bench host pick`, gate `scripts/real/nbs_local_pick_check.sh`; runtime route `GET /v1/nexus/bench/pick`, `bench_pick.rs`, gate `scripts/real/nbs_runtime_pick_routes.sh`; desktop card "Score on this computer" on the Swarm page, `claude-ui` `BenchPick.tsx`, bridge action `benchPick`; NXDB model folders via verified catalog root `host::nxdb_root_cid`, `bench_pick::installed`, and `nexus-bench` `installed_models`, NXDB-75 2026-12-24). Open: comparing with the network's score in the card, a model name that picks inside a chat request, click-through in the packaged app on Windows (PC). Runtime and desktop: smallest installed model that meets a floor; "your score on this computer" against the network's | 44 |
| NBS-48 | engine, nexus-database | **Partial 2026-12-22, engine side done** (first half: `evidence.rs`, `nexus-bench evidence` and `evidence-check`, shared vectors `crates/nexus-bench/tests/data/evidence-vectors.json`, gate `scripts/real/nbs_evidence_check.sh`; second half: `crates/nexus-runtime/src/decide_escalate.rs`, `nexus-runtime decide --escalate-below` with a named second model or one chosen by floor, gate `scripts/real/nbs_decide_escalate_check.sh`, measured with two real models). Split agreed with the nexus-database thread: it stores the evidence lines beside a lineage record and shows them (its row NXDB-73, in nexus-database); the escalation step calls the `nxdb` escalation policy unchanged (its row NXDB-74). Open: NXDB-73 in nexus-database. Later ideas, not planned: escalation inside the runtime's HTTP routes, a peer instead of a local second model. Result evidence in model lineage; escalation picks the next model by floor | 44 |
| NBS-49 | 9router-nexus | **Partial 2026-12-22** (9router-nexus pull request 6, merged: `open-sse/services/benchFloor.js`, combo setting `scoreFloor`, `NEXUS_BENCH_SCORES_FILE`, 18 tests; reads the `nexus-bench-scores-v1` export). Open: dashboard form; image, speech, search and fetch combos. Combos ordered or filtered by a floor per task, imported scores labelled | 44, 26 |
| NBS-50 | tandemforge | **Done 2026-12-22** (TandemForge main `42ad9f5`: `packages/python/src/tandemforge/bench_scores.py`, page `docs/benchmark-scores.md` there). Reads the two `nexus-bench` export files; the model lists show type scores and what was measured on this computer's class, with a label for published results; a mission policy states a minimum per role (planner, coder), which holds for the chosen model, every fallback and gateway runs, and fails closed; checked with two real models. Not covered: the reviewer's model, Auto Improve, chat, Cluster Rooms. Open: the packaged Windows app (PC). Scores in the model registry, floor per mission role | 44 |
| NBS-51 | nexus-p2p-ide | **Done 2026-12-22** (nexus-p2p-ide `core/src/bench_scores.rs`, page `docs/features/benchmark-scores.md` there). Reads the two `nexus-bench` export files; the model lists show type scores and what was measured on this computer's class, with a label for published results; a minimum per kind of work the IDE does (chat, agent work, Autopilot, Auto Improve) is checked before anything is sent and fails closed; behind a P2P-AI gateway the gateway checks a benchmark minimum per node (NBS-45). Checked against a real gateway, node and model. Open: tasks sent to another agent, the VS Code extension, the packaged Windows app (PC). Floor per agent role, scores in the model picker | 45, 55 |
| NBS-52 | Private | **Built 2026-12-22** (private repository; the network program sends and reads these records in pull request 841). Master stores and witnesses host cards as an optional source; default admitted keys | 43 |
| NBS-53 | arena-nexus-engine | Experiments report paired scores beside speed | 44 |
| NBS-54 | artex | Tool-call and instruction-following floor before an autonomous run; public JSON only, no offensive benchmark | 45 |
| NBS-55 | engine | **Done 2026-12-22** (`hardware.rs`, `nexus-bench host export` and `host export-check`, example file `crates/nexus-bench/tests/data/hardware-export-v1.json`, gate `scripts/real/nbs_hardware_export_check.sh`). Scores per model and hardware class as their own export `nexus-bench-hardware-v1` for catalog pages, asked by the community hub thread (its row CSH-31 builds the view). Open, outside this row: nothing writes the file on a schedule or passes it between peers, and the desktop does not show it | 43, 26 |
| NBS-56 | engine | **Done 2026-12-22** (`crates/nexus-bench/src/cli.rs`: one table with the options and the number of arguments of every command, checked before any file is read; tests in `cli.rs` and `crates/nexus-bench/tests/cli_options.rs`, which also keeps the synopsis on the docs page equal to the help text). Every `nexus-bench` command refuses an option it does not take, an option without its value or given twice, and a wrong number of arguments. Before, an unknown option was skipped together with the argument after it, so a mistyped `--require-pq` dropped the post-quantum requirement without a word (CWE-636). Every gate that calls the tool in nexus-engine and nexus-p2p-network was run on the new program | 1 |
| NBS-57 | engine | **Done 2026-12-22** (`handle_api_chat` in `crates/nexus-runtime/src/server.rs`, test `crates/nexus-runtime/tests/ollama_tools_stream_http.rs`). `POST /api/chat` answers a streamed request with tools when the turn is complete, instead of refusing it. Found by the real check of NBS-51: P2P-AI nodes always stream, so no agent step worked on a node with a NEXUS runtime | - |
| NBS-38 | Private, engine | Sealed items with k-of-n custodians (threshold release); owner decision on custodians | 19 |

## 13. Owner decisions (auto-decided with the recommended option; each is a switch or a default)

| Id | Question | Decision |
|---|---|---|
| NBS-D1 | How much breadth counts in the universal score | `beta = 0.25`; the "peak" view (`beta = 0`) is always shown too |
| NBS-D2 | How axes and types are averaged | Power mean `p = 0.5` |
| NBS-D3 | Do imported scores count | Yes in the default "All evidence" view, with badges, trust weights and citations; a "Network-verified only" view is one click away |
| NBS-D4 | Is safety in the universal score | Truthfulness counts in type scores (weight 0.5 in T→T); refusal and harm suites are shown as their own panel, not in U (owner rule: only the child-safety core is locked; other safety is a switchable default) |
| NBS-D5 | Re-run closed API models | No by default; import their published results. A provider may volunteer an API key and budget for missing benchmarks |
| NBS-D6 | Which judges | Open-weight judges only, pinned by CID, from a different family than the candidate, so anyone can reproduce |
| NBS-D7 | How often scoring versions change | A new scoring version each quarter (new fresh items, saturation updates); old versions kept and labelled |
| NBS-D8 | Export to Hugging Face | Off by default; the publisher opts in per model |
| NBS-D9 | Queue order | Strict FIFO by gateway receipt time; only cancel and finishing started jobs are exceptions |
| NBS-D11 | Who runs the queue (owner rule 2026-12-22 07:20Z) | Decentralized like CSH: signed job/claim/result records on the peer network, rules anyone can recompute; gateways and the master are optional relays and witnesses (8.7) |
| NBS-D12 | Developer API scope (owner rule 2026-12-22 07:24Z) | Hugging Face models only for now, JSON `nexus-bench-api-v1`; providers run nexus-engine or the optional desktop bundle (8.8) |
| NBS-D13 | Scores per hardware and choosing peers by score (owner ask 2026-12-22 07:44Z; details auto-decided) | Opt-in, off by default; signed host cards of at most 30 days; a floor only removes peers; public nodes need confirmation by admitted keys; speed is never taken from a provider's claim (8.9) |
| NBS-D10 | Who pays | Quick tier free and automatic; Standard and Full cost credits; providers earn credits per verified shard |

## 14. Tests and checks (planned)

- Scorer unit tests with hand-worked examples from section 6 (including the four universal-score rows above).
- Recompute test: a signed result set recomputes to the same scores byte for byte.
- Queue tests: crash and restart mid-job keeps order; expired lease returns shard to its original position;
  duplicate submissions join; per-user caps don't reorder earlier jobs.
- Import tests: real records from Epoch AI and LMArena files map to canonical ids; citations render; a deliberately
  wrong vendor number raises a discrepancy flag.
- Real gate: score two small Apache-2.0 models (Qwen2.5-Coder 0.5B and 1.5B, already used for LCB) on the Quick
  text suite in the cloud; check the 1.5B scores higher on coding and the result reproduces on a second run.
- PC check for NBS-34: two computers on different networks, both with `share_bench` on, pass a signed record on (the cloud
  can't test this: the real runtime refuses loopback peers); and the desktop switch "Share benchmark results".
- PC checks: none needed for the plan itself; GPU-heavy suites (video, large image models) will list PC checks in their rows under the GPU display-safety rule.

## 15. Limitations and known risks

- One number can't capture everything; that's why type scores, axes and peak views are always shown with U.
- Floors and ceilings are judgement calls; they are published per benchmark and versioned, and a change creates a
  new scoring version.
- Cross-type comparison rests on "gap closed on each type's suite". Suites of different difficulty can make one
  type look easier; the calibration step (anchor models per type) and the published suite lists keep this visible.
- Imported self-reported numbers can be cherry-picked (best of several runs, special prompts). Lower trust weight,
  config labels and discrepancy flags reduce, but can't remove, this.
- Judge-scored benchmarks inherit judge bias; open judges, commit-reveal and two-judge samples limit it.
- Video and large-model suites are expensive; Quick-tier IRT sampling and caps keep cost bounded, but full runs of
  frontier-size models will be rare.
- Benchmark licences vary; some benchmarks can be imported only (FrontierMath and other private sets), never run.
