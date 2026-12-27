# Network benchmark scoring (`nexus-bench`)

> Plan: [NETWORK-BENCHMARK-SCORING-PLAN.md](../roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md) (rows NBS-1, NBS-3, NBS-20
> built 2026-12-21). Command: [nexus-bench](../commands/nexus-bench.md). Formats:
> [bench-record-formats](../files/bench-record-formats.md). Security references: CWE-345, CWE-347, CWE-20, CWE-400,
> CWE-732, NIST SP 800-53 SI-7, SI-10, AU-10, SC-12; OWASP ASVS V5 (input validation) and V6 (cryptography).

## 1. Overview

`crates/nexus-bench` is the core of network benchmark scoring. It holds:

- the **benchmark registry**: 101 benchmarks across text, code, agents, vision, audio, image, video, 3D, retrieval
  and cross-modal tasks, each with a version, axis, model types, metric kind, floor, ceiling, human marker, tier,
  harness, link and quality factor (`data/benchmarks-v1.json`, scoring version `NBS-2026.4`);
- the **weight profiles** per model type (T→T, image+text→text, audio→text, T→I, image editing, T→V, I→V, T→A,
  T→3D, I→3D, embeddings, cross-modal) and the formula constants (`data/profiles-v1.json`);
- the signed **result record** `nexus-bench-result-v1` that a network provider writes after a run;
- the signed **import record** `nexus-bench-import-v1` that carries a published score (vendor card, Epoch AI,
  LMArena, ...) with its full citation and provenance tier;
- the **importers** (NBS-21/24, in part) for Epoch AI, LMArena and Hugging Face eval-results data, with a reviewed benchmark name map
  (`data/source-map-v1.json`); downloading is a separate stdlib script, so the crate stays offline;
- the **scorer**: gap-closed normalisation, axis scores, type scores with coverage and provisional flags, the NEXUS
  Universal Score `U`, the peak view, imported share, discrepancy flags and a deterministic bootstrap interval.

It solves the problem that a text model and an image model share no benchmark: every number is mapped to "how much
of the gap between a trivial system and the best achievable did this model close", and those values are combined
per type and across types with published, versioned weights.

## 2. How it works

```mermaid
flowchart LR
  P[Provider run] -->|sign-result| R[result record]
  V[Published score] -->|sign-import| I[import record]
  R --> C[collect: verify, group by model, N1/N2]
  I --> C
  C --> S[score_model]
  S --> G[g per benchmark]
  G --> A[axis scores]
  A --> T[type scores + coverage]
  T --> U[Q, B, U, peak]
```

1. **Verify.** `verify_result` / `verify_import` accept only canonical JSON (integer-only RFC 8785 subset shared
   with `nexus-share`), check every field, and check the hybrid Ed25519 (+ optional ML-DSA-65) signature.
2. **Collect** (`score::collect`). Records are grouped by model (artefact CID, or `name:<name key>` for models
   without one). Results for unknown benchmarks or another benchmark version are set aside with a note. One producer
   key counts once per model, benchmark and data digest (its latest run). A run becomes **N2** when a different
   producer key ran the same thing and the two agree (overlapping gap-closed intervals, or within 0.02 without
   intervals); otherwise **N1**. Imports keep their tier (I1 independent, I2 self-reported, I3 claim).
3. **Choose** one observation per benchmark: highest trust (N2 > N1 > I1 > I2), then most items, then source text.
   I3 is never chosen. The network view drops imports. Every other scorable observation that disagrees with the
   chosen one is listed in `differs_from` (the "differs from vendor claim" flag).
4. **Normalise** (`normalize::gap_closed`): accuracy and ratings linear between floor and ceiling; error metrics on
   a log scale; Elo as mean win probability against floor, middle and ceiling anchors; win rate as `min(1, 2w)`.
5. **Axis score** per type: `A = Σ q_b·t·g / Σ q_b·t` over that type's benchmarks on the axis, where `q_b` is the
   quality factor and `t` the trust weight (1.0 / 0.9 / 0.85 / 0.6).
6. **Type score**: power mean with `p = 0.5` over present axes weighted by the profile; coverage = present weight /
   total weight. Provisional when coverage < 0.6, fewer than 3 benchmarks, or fewer than 300 items (when every item
   count is known).
7. **Universal Score**: `Q` = power mean of type scores, `B` = mean over the 8 families of `min(1, best type score
   in the family / 0.5)`, `U = 1000 · Q^0.75 · B^0.25`; peak = `1000 · Q`. `U` is given only when at least one type
   score is not provisional. Cross-modal counts in `Q` but not in `B`.
8. **Interval**: 200 bootstrap rounds by default (cap 2,000) resample benchmarks and, inside a benchmark, its items
   (accuracy runs) or a normal draw inside its stated interval. The random stream is SplitMix64 seeded from SHA-256
   of the scoring version, model key and chosen values, so the same inputs always give the same report.

9. **Imports** (`importers.rs`): `scripts/research/nbs_fetch_sources.py` downloads Epoch AI's
   `benchmark_data.zip` (unpacked with member and size checks) and LMArena's `latest` / `overall` rows (datasets-server
   `filter` pages). `nexus-bench import epoch|lmarena DIR` reads only mapped benchmarks, scales each value with
   Epoch's own `scale`, refuses values outside 0..1 (fractions) or 0..5000 (ratings), keeps Epoch's latest own run per
   model (I1) and the first row Epoch collected elsewhere (I1 if the stated source is a listed independent
   leaderboard, else I2 self-reported), and LMArena's `overall` rating with its interval and vote count (I1). Each
   record carries the source file's SHA-256, a row locator and the CC BY 4.0 licence, and is signed; the file name is
   a hash of the content, so re-runs add nothing. `nexus-bench import huggingface DIR` reads per-repo
   `expand[]=evalResults` files: entries from an open pull request are I3 (shown, never scored), `verified` entries
   I1, other card claims I2; percent values of fraction benchmarks are divided by 100 (above 1 they can only be
   percent); per repo and benchmark the most trusted, then newest, entry is kept. The same files carry the card's
   metadata (`expand[]=cardData`); its `model-index` results are looked up as `mi:<dataset type|config|split|metric>`
   (LibriSpeech clean / other WER mapped so far), metrics the Hub marks `verified` are I1, the rest I2, and values of
   fraction units at or below 1 are skipped as `ambiguous_scale` because cards write WER both as 3.4 and 0.034.

10. **Vendor pages** (`vendor.rs`, NBS-22): `scripts/research/nbs_fetch_vendor.py` downloads the page a reviewed
   mapping names; `nexus-bench vendor tables` lists its tables; `nexus-bench import vendor PAGE --map FILE` reads
   Markdown pipe tables and HTML tables (bounded, regex-free), finds each mapped table by its label column and
   column names, and turns each mapped cell into a signed record (I2 for the publisher's own models, I3 for numbers
   it gives for others) citing the URL, the page SHA-256 and the table cell. Rows, columns and cells the mapping does
   not cover go to a review queue; a page that changed since review is refused.

The plan's worked examples are unit tests: top text LLM 549, top text-to-image model 526, strong omni model 663,
weak omni model 317.

### Benchmark packs and the licence gate (NBS-2)

A provider runs a benchmark from a **pack** it fetches by CID (plan 8.3). `nexus-bench pack build` (module
`pack.rs`) turns an items JSONL file and a short spec into a pack folder: a signed `pack.json` naming the benchmark
and its registry version, the dataset (source, revision, SHA-256, SPDX licence), the pinned harness (name, version,
commit, licence) and the scorer, plus `items.jsonl` with its UnixFS CID and SHA-256. The licence gate
(`data/pack-licences-v1.json`) runs before anything is copied: permissive and attribution licences may be packed;
non-commercial, no-derivatives and copyleft data become **pointer** packs that carry only digests, so providers
fetch the items from the source and rebuild them; unknown licences are refused. With `--sealed-permille` a random
share of the items is held out into an owner-only `sealed.jsonl` for the sealed vault (NBS-19); the manifest keeps
only its count and digest. `nexus-bench pack verify` re-checks the signature, the rules and every digest and CID.
First real pack: IFEval (google/IFEval, Apache-2.0, 541 items, harness lm-evaluation-harness v0.4.13).

### Benchmark adapters (NBS-4, wave 1 part)

`scripts/bench/nbs_adapters.py` ([command](../commands/nbs-adapters.md)) is the provider-side harness: it downloads a
benchmark's source files pinned by SHA-256, turns them into pack items and a pack spec, and runs a verified pack
against an OpenAI-compatible endpoint (native `nexus-runtime serve` first), writing per-item samples and an unsigned
result record for `nexus-bench sign-result`. Built so far: GSM8K, MATH-500, BBH (27 tasks), MMLU-Pro and IFEval (25 instruction checkers in
`scripts/bench/ifeval_checks.py`, standard library only) run end to end. GPQA (gated on Hugging Face: needs a token and its terms, so a pointer pack), BLiMP (needs log-probabilities from the
endpoint) and RULER (synthetic long-context generator) are the rest of the row.

### Item response theory and the Quick tier (NBS-14)

`nexus-bench irt` (module `irt.rs`) fits the plan's version-2 model per capability axis from the network's
item-level results: P(model answers item) = sigmoid(alpha × (theta − beta)). Records that ran the same items (same
benchmark, pack digest, item count and seed) are lined up position by position; the fit is joint MAP with priors
(theta ~ N(0,1), beta ~ N(0,9), log alpha ~ N(0,0.25)) by diagonal Newton steps, deterministic, so a published fit
can be recomputed byte for byte. `theta` is mapped to 0..1 by two anchor models per axis (or sigmoid(theta) without
anchors). The **Quick tier** picks the k items that together carry the most information across the axis's range of
abilities (greedy, D-optimal over an ability grid); a Quick run (`nbs_adapters.py run --selection`) carries the
selection's seed, and `irt estimate` turns its item scores into an estimate of the full-set score (the chosen items
are known, the rest are predicted from theta, as in tinyBenchmarks).

Measured: synthetic 2PL data (60 models, 200 items) recovers abilities with r = 0.978 and difficulties with
r = 0.953; with 30 of 300 items the full-score error on unseen models is 0.037 vs 0.052 for 30 random items. Real
data (LiveBench public per-question judgments, coding, 128 questions, 100 models fitted, 54 held out): with 32 Quick
items the full-score error is **0.031** (worst 0.092) vs **0.049** for 32 random items and 0.166 for the plain mean
of the 32 chosen items. IRT axis scores are not yet used inside the Universal Score (that switch is a scoring-version
change, NBS-28 / NBS-30).

### Benchmark quality review (NBS-28)

`nexus-bench quality` (module `quality.rs`) is the review behind each new scoring version (decision NBS-D7:
quarterly). Per benchmark it reports saturation (the lowest g among the top 10 % of scored models; saturated at
≥ 0.95 with at least 10 models, which halves `q_b` and marks the benchmark `legacy_next_version`), how well results
separate models (spread of g, and the IRT mean item discrimination when a fit is given; low → `q_b` × 0.75), and two
contamination signals per model: **sealed gap** (better on a pack's public items than on its sealed share: records
of the sealed share carry the sealed digest as `data_sha256`) and **dated gap** (better on items dated on or before
the model's release or cut-off date than on later items; the item positions a run used are rebuilt exactly as the
adapters pick them). A gap is flagged when it is ≥ 0.05 and ≥ 2.576 standard errors; flags on at least a fifth of
three or more checks lower `q_b` × 0.75. Proposals only ever lower `q_b` (never below 0.25) and change nothing by
themselves.

Real Epoch AI data (2026-12-22, 1,537 records): no benchmark is saturated yet by the 0.95 rule; the closest are
GPQA Diamond (top-decile lowest g 0.908, 362 models), ARC-AGI-2 (0.904, 300) and FrontierMath (0.888, 145).

### Speed and usage beside every score (NBS-12)

A result record may carry a signed `usage` object: wall time, prompt and completion tokens, and when measured the
median time to first token and peak memory. The scorer turns it into tokens per second, tokens per item and tokens
per solved item (from the per-item 0/1 scores) on the stated hardware class, and the Markdown block shows them in a
"Speed and usage" table. These numbers never enter an axis, type or Universal Score (owner triangle rule: Speed,
Accuracy and Usage are each shown, none hides another); a unit test checks that a report with and without usage has
the same scores. The adapters write `usage` in every result.

Every report also carries a **value view** (`Report.value`, built 2026-12-22): the model's best firm type score
(else its best type score) set against the runs' largest peak memory (points per GiB, only when memory was
measured; nothing is estimated), the median tokens per second and the median tokens per solved item, with the
hardware classes they were measured on (speed is only comparable within one class). The Markdown block adds a
"Value:" line under the speed table. Real check: the 2026-12-21 Qwen2.5-0.5B Q4_K_M run gives T→T 92 at 30.0 tokens
per second and 1,115 tokens per solved item on `cpu-cloud` (no memory figure: that run did not measure it). Value
per credit waits for credit prices (NBS-D10). Evidence: [`HistoryTest/runs/2026-12-22_051917Z_bench_cd06a1e`](../../HistoryTest/runs/2026-12-22_051917Z_bench_cd06a1e/RUN.md) (gate
`scripts/real/nbs_value_real.sh`, pass), [`HistoryTest/runs/2026-12-22_051918Z_bench_cd06a1e`](../../HistoryTest/runs/2026-12-22_051918Z_bench_cd06a1e/RUN.md) (unit tests).

### Scores export and catalog search (NBS-26)

`nexus-bench export` (module `export.rs`) writes `nexus-bench-scores-v1`: per model the all-evidence and
network-only Universal Scores, peak, Q, B, imported share, every type score with coverage and provisional flag, and
the value figures. `nexus-share index-scores FILE` loads it into the listing index (tables `item_scores`,
`item_type_scores`; a full snapshot each time) and `nexus-share search` gains the filters of plan section 10:
`--min-score`, `--type SIG [--min-type-score N]`, `--bench-verified` (network-only Universal Score present; named so
it is not confused with the publisher MFA badge) and `--sort score|type|value`; each listing in the results carries
a `scores` object. A listing matches its scores by listing CID (what the hub queues jobs under), else by the CID of
its one content file (a model benchmarked as a bare GGUF), else by its content root CID. Documents (`.md`, `.txt`,
`LICENSE`, `NOTICE`) don't count as content, because a full copy of an Apache-2.0 or MIT model must carry its licence
text (CSH-22). A config, a tokenizer or a second weights file does: the score of one file would not be about all of the
package (CWE-345). Until 2026-12-22 only a listing with exactly one file matched, so a model posted with its licence
text showed no score; an existing index is corrected when it is next opened. Signed manifests are unchanged.
Real check of the index side: the real Qwen2.5-0.5B Q4_K_M GGUF packed as a signed model listing picks up its
network scores (T→T 92) next to 834 import-only models, filters and sorts behave, hostile filter values and a
malformed scores file are refused ([`HistoryTest/runs/2026-12-22_053637Z_bench_9529b52`](../../HistoryTest/runs/2026-12-22_053637Z_bench_9529b52/RUN.md), gate
`scripts/real/nbs_index_scores_real.sh`, pass; unit tests [`HistoryTest/runs/2026-12-22_053734Z_bench_9529b52`](../../HistoryTest/runs/2026-12-22_053734Z_bench_9529b52/RUN.md)). Export check 2026-12-22: 835 models from live Epoch AI data, the DeepSeek-R1 card and the
real Qwen2.5-0.5B run, every figure equal to `nexus-bench score`
([`HistoryTest/runs/2026-12-22_052219Z_bench_a929eff`](../../HistoryTest/runs/2026-12-22_052219Z_bench_a929eff/RUN.md), pass; unit tests [`HistoryTest/runs/2026-12-22_052223Z_bench_a929eff`](../../HistoryTest/runs/2026-12-22_052223Z_bench_a929eff/RUN.md)).

### Markdown results block (NBS-25, engine part)

`nexus-bench block` (module `markdown.rs`) turns one model's report into a "Benchmark results (NEXUS network)"
section for its Markdown description: the Universal Score with its interval (or "not enough evidence yet"), a type
table (score, interval, coverage, status), a benchmark table with an evidence badge per row (`Verified (network)`,
`Network`, `Imported, independent`, `Imported, self-reported`), a comparison table with the nearest models on the
model's strongest type, and a numbered source list for every imported number. With `--readme` it replaces only the
text between `<!-- nexus-bench:start -->` and `<!-- nexus-bench:end -->`, so re-running after new results updates
the section in place. Built 2026-12-22 (rest of NBS-25):

- **Versus base**: `block --base KEY` adds a table of type scores and shared benchmarks against the base model,
  with the difference; only benchmarks measured for both are compared.
- **Catalog preview**: `nexus-share preview --results BLOCK` puts the block into the README preview. The section
  between the markers belongs to the network: whatever a publisher wrote there is replaced by a "pending" note, and
  a publisher line imitating the network heading is labelled as publisher text (CWE-345 / CWE-451).
- **Community tab**: search results carry their `scores`; the desktop card shows plain badges ("NEXUS score 640",
  "Best type T2T 92", "Benchmarked by the network", "25 % imported from cited sources").
- **Hugging Face export** (opt-in, NBS-D8): `nexus-bench hf-eval-results` writes `.eval_results` YAML of the
  network results for one model, mapped through the reviewed source map, with the run setup and the source URL; no
  `verifyToken`, never imported numbers. Real check: the 2026-12-21 Qwen2.5-0.5B run exports MMLU-Pro 0.116667
  (7/60) and our own importer reads it back unchanged as I2; a README that faked "Universal Score 999" shows the
  network block instead ([`HistoryTest/runs/2026-12-22_054625Z_bench_b1af6f6`](../../HistoryTest/runs/2026-12-22_054625Z_bench_b1af6f6/RUN.md), gate
  `scripts/real/nbs_hf_eval_export_real.sh`, pass; unit tests [`HistoryTest/runs/2026-12-22_054629Z_bench_b1af6f6`](../../HistoryTest/runs/2026-12-22_054629Z_bench_b1af6f6/RUN.md); claude-ui
  [`HistoryTest/runs/2026-12-22_054638Z_bench_b1af6f6`](../../HistoryTest/runs/2026-12-22_054638Z_bench_b1af6f6/RUN.md), 623 pass).

Still open in NBS-25: the publish wizard filling the README markers automatically and a history line across scoring
versions (needs more than one scoring version).

### Judge runner (NBS-13)

Benchmarks whose outputs need a grader (creative writing, open answers) use an open-weight judge pinned by CID
(`crates/nexus-bench/src/judge.rs`, `nexus-bench judge`, driver `scripts/bench/nbs_judge_run.py`):

1. **Blinded prompt.** The judge sees the rubric's instruction, the question, an optional reference and the answer,
   each fenced as data; never the candidate's name.
2. **Commit.** The judge's grade (last `Score: N` line of its reply) is hidden in a signed commit: a hash of a
   32-byte random salt, the grade, the answer's hash, the rubric's hash and the item.
3. **Reveal.** Only after the commit is stored is the candidate named; the judge signs the grade and salt. A judge of
   the candidate's own family is refused (self-preference bias, NBS-D6).
4. **Calibration.** Before its grades count, a judge grades items whose correct grade is known; `judge calibrate`
   reports mean error and agreement, and a judge passes at 10+ items with mean error at most 0.15 of the scale.
   `agreement` compares two judges on the same outputs (the two-judge sample).

Real check (2026-12-22): Qwen2.5-0.5B-Instruct as judge on 40 GSM8K answer-correctness items (half right, half wrong
numbers) graded all 40, but gave nearly every answer 10: exact 47.5 %, mean error 0.525 of the scale, **calibration
failed**, which is the outcome the step exists to catch; refusals for same family, wrong commit, other secret,
require-PQ and a tampered grade all held ([`HistoryTest/runs/2026-12-22_061523Z_bench_d0f4410`](../../HistoryTest/runs/2026-12-22_061523Z_bench_d0f4410/RUN.md)). A useful
judge needs a larger model (PC or GPU provider).

### Import review list (NBS-23, reader)

Master admins approve or reject imported records in the master's review queue (nexus-p2p-private
`docs/features/bench-import-reviews.md`), and the master serves a signed list of decisions. `src/review.rs` verifies
that list against a pinned master key (Ed25519 over `"NEXUS-BENCH-IMPORT-REVIEWS-V1\n" + list`, canonical list,
allow-listed reasons, one decision per digest) and every command that reads import records takes `--reviews FILE
--reviews-key HEX`: a rejected import is refused (`rejected_in_review:<reason>`); `--reviewed-only` also refuses
imports nobody approved (`not_reviewed`). A digest is SHA-256 of the import record's canonical bytes, the same on
both sides; a cross-language vector signed by the master's TypeScript code is in the unit tests.

### Reviewer trust lists (NBS-37, client side)

No single hub key has to decide which imports count (plan 8.7). `src/review_trust.rs` takes several signed lists
(`--reviews FILE`, repeated) and your own trust file (`--reviews-trust FILE`) with the reviewer keys you chose, an
`approve_quorum` and a `reject_quorum`. Each trusted reviewer has one vote, their newest list. An import is rejected when
`reject_quorum` reviewers reject it, whatever the approvals; approved when `approve_quorum` approve it and approvals
outnumber rejections; otherwise it stays unreviewed. An unknown or changed list, or a quorum that the given lists cannot
reach, stops the run. Format, reasons for the rule and edge cases:
[bench-review-trust](../files/bench-review-trust.md). `--reviews-key` works as before.

### Decentralized queue records and rules (NBS-32, NBS-33)

Owner rule: no part of benchmarking may depend on one gateway (plan 8.7). `crates/nexus-bench/src/decentral.rs` holds
four signed records and the rules every peer computes for itself; `tally.rs` works out verdicts and each key's
standing from them. These modules send nothing over the network; the transport is NBS-34.

- `nexus-bench-job-v1`: a submitter asks for a benchmark. The job id is the CID of the signed bytes.
- `nexus-bench-witness-v1`: a peer states when it first saw a job.
- `nexus-bench-claim-v1`: a provider takes a shard for at most one hour, as `primary`, `verify` or `tiebreak`.
- `nexus-bench-part-v1`: the producer of a result says which shard of which job the result is, and which result it
  checks, if any (see [jobs in several shards](#jobs-in-several-shards-nbs-36)).

Rules:

- **Order:** a job's place is the time of its k-th witness (default 2) from different keys, not counting the
  submitter, never before the job's own `posted_at`. Fewer witnesses means the job still waits. Ties go to the lower CID.
- **Winner of a shard:** the live claim with the lowest SHA-256 rank over job, shard, role and node key. Only keys on the
  peer's admission list compete when a list is given.
- **Verification draw:** for each published result a verifier signs the result CID with its node key. It may re-run
  the shard when SHA-256 of that signature falls under the job's `verify_permille`. The signature travels in the
  claim, so anyone can check it. The provider cannot work out an honest verifier's draw in advance.
- **Agreement:** two runs agree when enough item outcomes match (permille tolerance).

**Verdicts and standing (`tally.rs`, `nexus-bench queue tally`).** No gateway hands out verdicts or strikes. Each peer
works them out from the records it holds, its own list of admitted keys and its own tolerance (default 950 of 1000
items equal), so two peers with the same records and settings reach the same answer.

A *vote* on a result is a re-run by another key: its own result for the same model, benchmark version, item set,
settings and number of items, for a known job. A run with other settings, or with another seed and so other items, is
no vote: it may honestly differ. Either a part record with role `verify` or `tiebreak` says that a result is a re-run
(for any job; with several shards the checked result must have a part record for the same shard), or, for one-shard
jobs, a claim with that role that names the result, when the re-run was made inside the claim's time. A `verify` vote
must carry a winning draw. The result's producer and the job's submitter never vote, a key votes once per result, only
admitted keys vote, and tiebreak votes count only when a verify re-run disagreed. At most 32 verify and 32 tiebreak
re-runs count per result (the earliest claims).

| Verdict | When |
|---|---|
| `unchecked` | No verify re-run counted |
| `confirmed` | No re-run disagrees, or the result's side is larger than all disagreeing re-runs together. Its side is the re-runs that agree with it, plus the result itself when its producer is an admitted key |
| `rejected` | At least two disagreeing re-runs agree with each other, and that group is larger than the result's side. One of them (`replaced_by`) stands instead |
| `disputed` | Anything else, for example one objector alone, or re-runs that disagree with the result and with each other. Another tiebreak re-run is needed |

This is the gateway's rule of NBS-18 (primary, verify, tiebreak) for any number of re-runs. After `confirmed` or
`rejected` one group stands. A run outside it is *struck* when at least two runs of that group disagree with it and
more of them disagree than agree. So nobody is struck, and nothing is rejected, by one key alone, and a re-run inside
the tolerance of most of the standing group is left alone. A key's standing counts its own results per verdict, its
`checks` (re-runs that ended in the standing group) and its `strikes`. Nothing acts on strikes yet: the tally only
reports them.

### Jobs in several shards (NBS-36)

A large benchmark is split into shards that different providers run. A provider signs its result as always, plus a
`nexus-bench-part-v1` record: "this result is shard 2 of job X". `parts.rs` puts the shards together, and any peer that
holds the records gets the same answer:

- **Items.** Shard `s` of `N` holds the items `s, s+N, s+2N, ...` of the job's list, so the shards never overlap. The
  score is the mean over the items of all shards, with the interval the adapters would give one run of the whole list.
  Some shards alone are still a fair sample; such a job counts with the items it has and is marked `job_incomplete`.
- **Which run counts for a shard.** Runs with the same benchmark version, item data and settings belong together. For one
  shard the producer with the lowest claim rank counts, the same order that decides who may run it, so nobody gets in by
  dating a result earlier. A run whose item count does not fit the other shards, or whose value is not the mean of its
  items, is left out. With your list of trusted keys (`--admitted`), their runs come first: a stranger's run only fills a
  shard that none of them ran.
- **Checks.** Re-runs of a shard carry the result they check. With the list, a run that trusted re-runs reject is replaced
  by the re-run that stands instead.
- **Trust.** The job counts as one run (`job:<CID>` as its source), and its shard results no longer count on their own.
  It is reproduced (N2) when every shard was run again by another key (with the list: a trusted one) and agrees, or when a
  run by other producers agrees.

`nexus-bench score`, `block`, `export` and `hf-eval-results` do this whenever the job and part records lie beside the
results; `irt fit` and `quality` use complete jobs. `nexus-bench queue parts` shows the jobs themselves.

| Threat | Control |
|---|---|
| Labelling another provider's result, or a result for another model | A part record counts only when its signer produced the result and model and benchmark are the job's (CWE-345) |
| One result used for two shards, or as a first run and a check | Two different statements about one result: neither is believed |
| The job's submitter runs its own job | Never counted, nor as a check |
| Results that don't belong together | Same version, item data and settings; sizes must fit one list; the value must follow from the signed items (CWE-20) |
| Re-runs under fresh keys to push a result out | Re-runs reject a result only among the keys you list, and only when two of them agree with each other |
| Fresh keys made until one has the best claim rank, or a whole job filed with other settings | With your list, runs by listed keys come first, and the settings that most of them used count (CWE-345) |
| Floods | At most 100,000 records of each kind; the work grows with the number of records, not with its square (CWE-400) |

A provider can still publish a wrong shard that nobody checks. The result then has the trust of one unconfirmed run, as
with a job in one piece.

### Records between peers (NBS-34)

With `share_bench` on, NEXUS computers pass these records on to each other without a gateway. Page:
[benchmark-record-swarm](benchmark-record-swarm.md).

### Scores per hardware and the peer filter (NBS-43/44)

A provider can sign a host card that ties its node key, a model and its hardware class to its own results.
`host::check_host` then decides whether that peer meets a minimum score on a named benchmark. The newest known result
counts, a card can't list another node's results, and a caller can ask for the lower end of the 95 % interval or for
confirmation by admitted peers. Accuracy can be confirmed on any hardware; speed is never judged from a claim. Nothing
publishes or reads cards on the network yet (NBS-45, NBS-46). Plan: section 8.9.

### Scores per hardware class for catalog pages (NBS-55)

A model page can show "this model on hardware like mine". `hardware::HardwareFile::build` (`nexus-bench host
export`) turns verified results and host cards into one `nexus-bench-hardware-v1` file: per model and hardware class
the number of hosts, and per benchmark the middle host's value, the worst and best value, the same value on a 0 to
1000 scale, and the hosts' own speed and memory figures. It is a second export beside the scores file of NBS-26,
which does not change (its readers refuse unknown fields).

```mermaid
flowchart LR
  R[signed results] --> V{verify}
  C[signed host cards] --> V
  V -->|one voice per key: its newest run| G[group by model and hardware class]
  A[caller: admitted keys, age limit, cards only] --> G
  G -->|middle host, of two the worse| F[nexus-bench-hardware-v1 file]
  F --> P[catalog page]
```

One signer key is one host. Of a key's results for the same model, class and benchmark only the newest counts, at
the same second the worse one: the order `host::check_host` uses. If that newest result is too old, dated in the
future or has fewer items than the caller asks for (100 by default), the key does not count for that benchmark, and
no older run steps in. The middle host decides each row, and
of two middle hosts the worse, so from three hosts on a single lucky or broken host is never the number a page shows. The caller can
count only admitted keys (`--admitted`) and only results a live card of their signer lists (`--cards-only`: what
hosts that serve the model now measured). The file carries no key, record id or address, only counts and values.
The community hub reads it for its hardware view (its row CSH-31) with its own strict reader; the example file
`crates/nexus-bench/tests/data/hardware-export-v1.json` keeps the two readers in step.

### Evidence lines for records kept elsewhere (NBS-48, first part)

Other stores keep their own records about models and want to say "this model scored X on benchmark Y" with a
proof: nexus-database keeps a lineage record for a model that was merged, grown or converted (its row NXDB-73).
Such a store must not copy the signature check, and it knows its files by plain SHA-256, not by content id.
`evidence::EvidenceLine::from_signed` (`nexus-bench evidence`) is the bridge: it verifies a signed result with the
one verifier of this crate and gives one short JSON line (`nexus-bench-evidence-v1`, at most 4 KiB) with the
record's SHA-256 and id, the signer, the model's content id, the benchmark, the value in whole millionths, which
direction is better, the number of items, the hardware text and the time.

```mermaid
flowchart LR
  R[signed result bytes] --> V{HostResult::verify}
  V -->|refused| X[no line at all: exit 1]
  V -->|verified| G{registry knows the benchmark and its version?}
  G -->|no| X
  M[model file, optional] -->|one pass: content id + SHA-256| C{content id = record's model_cid?}
  C -->|no| X
  G -->|yes| L[evidence line]
  C -->|yes: adds model_sha256| L
  L --> S[store beside its own record, e.g. an NXDB lineage]
  S -->|read back| P[EvidenceLine::parse: strict values, unknown fields ignored]
```

Three choices matter. The constructor takes the record's **bytes**, not a parsed record, so no caller can pair one
record's values with another file's hash. With a model file the call is strict: every record must name that file,
and one that does not stops the whole call (`model_mismatch`); nothing is printed until every input passed, so a
store never keeps half a list. And the line carries `settings_sha256`, a hash over the benchmark, its version, the
item data hash and the run settings: two lines are a fair comparison (before and after a merge, for example) only
when it is equal. The reader ignores fields it does not know and refuses everything else that is off, including a
known field given twice; the shared vector file keeps a reader written elsewhere in step with this one.

The second half of the row, escalation that picks the next model by a minimum score, is described
[below](#escalation-picks-the-next-model-by-a-minimum-score-nbs-48-second-part).

### Smallest installed model that is good enough (NBS-47, first part)

`host::local_score` gives a model's score on this computer: the newest result that this computer's own key signed for
the model, judged by the same private rule that `check_host` uses (one function, so the two cannot drift apart).
`host::pick_smallest` sorts the installed models by size and returns the first one that passes, with the reason for
every one that did not. `nexus-bench host pick` is the command; with `--models-dir` it hashes the weight files itself.
A model with no own result, an old one, too few items or a score under the floor is never picked, and when nothing
passes the answer is "none" (CWE-636).

The runtime answers the same question for its own models folder with `GET /v1/nexus/bench/pick` (management token;
module `crates/nexus-runtime/src/bench_pick.rs`). A client asks once and then sends ordinary requests with the name
it got, instead of a fixed model name.

```mermaid
flowchart LR
  C[client: desktop, router, agent] -- "GET /v1/nexus/bench/pick?benchmark=gsm8k&min=0.5" --> R[nexus-runtime]
  R -- "verify each file" --> D[(own signed results folder)]
  R -- "smallest first: hash, then judge" --> M[(models folder)]
  R -- "name, content id, size, proof" --> C
  C -- "chat request with that name" --> R
```

| Query | Default | Meaning |
|---|---|---|
| `benchmark` | required | Registry id, 1..64 characters |
| `min` | required | Worst accepted value, inclusive (`0.5` = 50 %); for error metrics the largest accepted value |
| `min_items` | 100 | 1..10,000,000; smaller runs are refused |
| `max_age_days` | 30 | 1..3650; older results are refused |
| `confident` | false | The lower end of the 95 % interval must reach `min` |
| `hardware` | any | 1..200 characters; count only results measured on this hardware text |

Answer: `{"ok":true,"benchmark","pick":{"name","model_cid","bytes","met"}|null,"refused":[{"name","reason"}],
"models":N,"hashed":N,"skipped_files":N}`. 409 `not_configured` / `half_configured` / `bad_key` / `bad_results_dir`
until both settings are right: `nexus-runtime serve --bench-pick-key HEX --bench-pick-results DIR`, or the
[environment variables](../configuration/environment-variables.md) `NEXUS_BENCH_PICK_KEY` and
`NEXUS_BENCH_PICK_RESULTS` (an option wins over its variable; a wrong value never stops the start); 422 `bad_args` or `unknown_benchmark`. Unknown query fields are
refused. How it stays cheap and safe: models are hashed smallest first and the search stops at the first that passes,
so larger files are not read; an id is remembered while the file's size and change time stay the same; nothing is
hashed when the key has no result for the benchmark; one pick runs at a time, off the request threads. Single weight
files directly in the models folder count (`.gguf`, `.safetensors`, `.nexus`, `.nxm`, `.dbrt`), and so do model folders
in the NXDB format, whose id comes from the checked catalog `model.nxdbp`. Links and other folders do not count.
`nexus-bench host pick --models-dir` uses the same list of file types. The results folder is read again on every call,
so a new run counts at once.

**Desktop card.** The Swarm page of NEXUS Desktop has a card "Score on this computer"
(`claude-ui/src/components/BenchPick.tsx`, helpers `src/lib/benchPick.ts`, bridge action `benchPick`). The person
picks a benchmark, a minimum score in percent, the fewest questions a result must have and whether the lower end of
the 95 % range must reach the minimum. The card then shows the smallest installed model that meets it here, with its
score, question count, the hardware named in the result, its size and content id, and for every other model why it
was not picked. It only reads: one `GET /v1/nexus/bench/pick` per click, nothing is changed or sent to other
computers, so the shell does not ask for confirmation. The two settings are **Public benchmark key** and **Folder with
your signed results** in Settings › Services › NEXUS Runtime. They are saved as start options of the runtime
(`--bench-pick-key`, `--bench-pick-results`), saving them asks for a yes in the system dialog, and they apply at the next
start. The desktop does not pass on the two variables of its own environment. When a setting is missing, the card says
where to enter it and shows nothing else. The key and the results come from the terminal program `nexus-bench`; the
desktop does not make them.

Security of the card: the form follows the runtime's limits before a call (benchmark id pattern, 0 to 100 %, 1 to
10,000,000 questions; the minimum is sent as fixed-point text, CWE-20); the bridge builds only the four listed query
keys, length-capped and encoded, the same in TypeScript and Rust (CWE-74); the answer is shape-checked, strings lose
control and direction-override characters and are length-capped, lists stop at 1,000 entries (CWE-150, CWE-400);
everything is shown as React text (CWE-79).

Not built yet: the same card's comparison with the network's score for that model, and a model name that makes the
runtime pick inside a chat request by itself. A model stored as a folder of several safetensors files is not a
candidate yet; a model folder in the NXDB format is. The card has not been clicked through in the packaged desktop app
on Windows (PC check).

### Escalation picks the next model by a minimum score (NBS-48, second part)

`nexus-runtime decide` answers decisions (one of several options, a level on a scale, yes or no) with one probability
per option. With `--escalate-below T` a small model answers all of them, and only the ones it is unsure about are asked
once more of a larger model. The larger model can be named, or a score chooses it with the same rule as the pick above:
the smallest model in a folder (a single weight file, or a model folder in the NXDB format) that is larger than the
first model and whose newest own signed result meets the minimum.

```mermaid
flowchart LR
  I[items] --> F[small model] -- sure --> O[answers]
  F -- unsure --> P{"smallest larger model\nwith gsm8k >= 0.6 here"}
  P -- found --> L[larger model, once] --> O
  P -- nobody --> U[marked uncertain] --> O
```

"Unsure" is the nexus-database rule (`nxdb::escalate`: threshold, confidence read through a fitted temperature, one
escalation at most), called unchanged; that repository's row is NXDB-74. "Good enough" is `bench_pick`, also unchanged.
Module: `crates/nexus-runtime/src/decide_escalate.rs`. Every output line says which model answered, how sure it was, why
an item is still uncertain, and, when a score chose the model, the content ids of the model and of the signed result.

- A model whose confidence can't be read (no stored temperature) is not taken, however good its score is.
- A minimum that nobody meets is not lowered: the unsure items stay `uncertain`.
- When the second model fails, the first answers are printed, marked, and the command ends with exit code 1.
- Nothing leaves the computer and no gateway is involved: models, results and key are local. Asking a peer instead of a
  local second model is not built.

Flags, output fields and exit codes: [decide.md](../commands/decide.md). How the decisions work:
[decision-primitives.md](decision-primitives.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or edited results | Hybrid Ed25519 + ML-DSA-65 signature over the canonical text; non-canonical text refused | CWE-345, CWE-347, NIST SI-7, ASVS V6 |
| Signature downgrade | `--require-pq` / `NEXUS_REQUIRE_PQ` refuses Ed25519-only records (fail closed on odd values) | CWE-757, NIST SC-13 |
| One provider "reproducing" itself | N2 needs a different producer key; one vote per key | CWE-345 |
| Community claims inflating scores | I3 is shown, never scored; network beats imports on the same benchmark | CWE-345 |
| Lying intervals | An interval must contain its value; values capped at 10^15 millionths | CWE-20, NIST SI-10, ASVS V5 |
| Huge or hostile files | 512 KiB per record, 20,000 items, 10,000 observations, 20,000 files, 2,000 rounds; links refused | CWE-400, CWE-59 |
| NaN / division by zero | Non-finite values give 0; every denominator checked; registry refuses floor = ceiling | CWE-369, CWE-20 |
| Terminal / log injection via record text | No control characters, trimmed, length-capped text fields | CWE-117 |
| One hub or reviewer deciding which imports count | Client-pinned reviewer keys, two quorums, one vote per key (newest list), rejection first, unknown or changed lists and unreachable quorums stop the run | CWE-345, CWE-347, CWE-636, NIST SC-24 |
| One node deciding who cheated, or one key getting a provider struck | Verdicts and strikes are computed by every peer from public signed records (`tally.rs`): votes only from admitted keys, never from the producer or submitter, one per key; a verify vote needs its own winning signed draw; a rejection needs two re-runs that agree with each other; a strike needs two matching runs against it; an unadmitted producer is no voice for itself | CWE-345, CWE-347, NIST SI-7 |
| One provider making a model look good, or bad, on a hardware class | `hardware.rs`: one voice per signer key and its newest run decides (a lucky older run is never picked); the middle host decides a row, of two the worse; `--admitted` counts only the caller's own choice of keys and the file records whether a list was used; `--cards-only` needs a live card that lists the newest run | CWE-345 |
| Old numbers of a changed machine staying on a page | A newest result older than the age limit (30 days by default) or dated in the future counts for nobody; expired cards are ignored; a row can't be newer than its file | CWE-613 |
| A tiny run putting "100 %" on a page | A newest result with fewer than `--min-items` items (100 by default) counts for nobody; the file records the limit and each row its smallest run | CWE-345 |
| A hostile or broken hardware export reaching a page | Unsigned by design, so taken only from a trusted local producer; the reference reader refuses unknown fields, unsorted or doubled entries, counts above their parent's, values outside their own range and files over 64 MiB; the writer runs the reader's checks before it writes | CWE-20, CWE-400, NIST SI-10 |
| A store citing a score that no signed record backs | `evidence.rs`: a line is made only from bytes that passed `HostResult::verify`, and names them by SHA-256 and id; a changed, unsigned, non-canonical or other kind of record gives no line, and one refused input stops the whole call with nothing printed | CWE-345, CWE-347, CWE-636, NIST SI-7, AU-10 |
| A score bound to the wrong model file | The model's SHA-256 is printed only when the file's content id equals the signed `model_cid`; any other file stops the call (`model_mismatch`); both ids come from one pass over the bytes and a file that changed size while read is refused; links are not followed | CWE-345, CWE-367, CWE-59 |
| Numbers set side by side that were measured differently | A result on another benchmark version than the registry's is refused; every line carries `settings_sha256` (items and run settings) and the direction of the metric | CWE-345 |
| A hostile or broken evidence line reaching a store | Unsigned by design, so taken only from the store's own `nexus-bench` run; the reference reader caps a line at 4 KiB before parsing, refuses another format or kind, fractions, wrong types, hashes that are not 64 lower-case hex digits, a record id that does not carry the stated hash and a known field given twice; the writer runs the same checks before it prints | CWE-20, CWE-400, CWE-436, NIST SI-10 |
| A mistyped option silently weakening a check | `cli.rs`: each command has a list of the options it takes and the number of its arguments; anything else, an option without its value or with two values stops the tool with exit 2 before a file is read or a key made (a mistyped `--require-pq` would otherwise drop the post-quantum requirement); unit tests try every option on every command; error text shows the caller's words escaped | CWE-636, CWE-20, CWE-117, NIST SI-10 |
| A flood of made-up hardware classes | A model keeps its 64 classes with the most hosts; 1,000,000 results and cards per build; class texts follow the record rule `[a-z0-9-]{1,48}` | CWE-400 |
| A flood of claims or re-runs slowing a peer down | 100,000 records of each kind, 32 verify and 32 tiebreak re-runs per result, bounded claim times | CWE-400 |
| Key theft | Key file created owner-only (0600 / owner-only DACL) and checked private on every load | CWE-732, NIST SC-12 |
| Unreproducible scores | Pure functions + seeded bootstrap; anyone can recompute | NIST AU-10 |
| SSRF | No network code in the crate; source URLs are only checked (`https`) and printed; the fetcher uses fixed URLs | CWE-918 |
| Hostile downloads | Fetcher size caps, safe unzip (no absolute paths, `..`, links; size and member caps); importer opens only plain file names, bounded CSV reader (rows, columns, field size), values range-checked, text cleaned | CWE-22, CWE-409, CWE-400, CWE-117 |
| Markup injection into model pages | `block` escapes Markdown punctuation and `<`, `>`, `&` in every record text; links only as `https` autolinks; README filled only between one marker pair, output never overwrites | CWE-79, CWE-74, OWASP A03 |
| Packing data we may not share | Licence gate before any copy, fail closed on unknown SPDX ids; pointer-only data never packed or sealed; harness licence checked | NIST SA-9, SR-3 |
| Swapped or edited benchmark items | Signed pack manifest; items bound by SHA-256 and UnixFS CID; only the normal form accepted; unique ids | CWE-347, CWE-345, NIST SI-7 |
| Training on the held-out set | Sealed share picked with a never-stored CSPRNG salt; `sealed.jsonl` owner-only; only count and digest published | CWE-732, CWE-330 |
| Licence / attribution | Only CC BY 4.0 sources so far; every record carries publisher, title, link, licence and the file digest; Artificial Analysis blocked until its terms are checked | NIST SA-9 |

## 4. How to use it

```bash
cargo build -p nexus-bench
B=target/debug/nexus-bench
$B registry --signature t2t | head          # benchmarks that score text models
$B sign-result run.json --key-dir ~/.config/nexus/bench --out signed/run.json --pq
$B sign-import vendor.json --key-dir ~/.config/nexus/bench --out signed/vendor.json
$B verify signed/
$B score signed/ --rounds 200              # all evidence (default view)
$B score signed/ --view network --rounds 0 # network-verified only
$B cite signed/vendor.json
$B pack build spec.json --items items.jsonl --out-dir packs/ifeval --key-dir ~/.config/nexus/bench --sealed-permille 100 --pq
$B pack verify packs/ifeval --require-pq
$B block signed/ --model name:mymodel --readme README.md --out README.new.md   # results section
$B queue tally records/ --admitted KEY1,KEY2,KEY3   # this peer's verdict per result and standing per key
$B host export records/ --out hardware.json --admitted KEY1,KEY2,KEY3   # scores per model and hardware class
$B host export-check hardware.json                                      # what a reader must check
$B evidence records/ --model-file model.gguf > evidence.jsonl            # one line per verified result, bound to the file
$B evidence-check evidence.jsonl                                         # what a store must check when it reads them
# Published scores (network access needed only for the download step)
python3 -I scripts/research/nbs_fetch_sources.py --out /tmp/nbs-src
$B import epoch /tmp/nbs-src/epoch --key-dir ~/.config/nexus/bench --out-dir records/ --pq
$B import lmarena /tmp/nbs-src/lmarena --key-dir ~/.config/nexus/bench --out-dir records/ --pq
```

The record fields are listed in [bench-record-formats](../files/bench-record-formats.md); the gate
`scripts/real/nbs_score_check.sh` is a full worked example.

## 5. Dependencies

No new third-party crate. Workspace pins only: `serde`, `serde_json`, `sha2`, `hex`, `ring` (Ed25519),
`nexus-pq-sign` (hybrid envelope, key files), `nexus-share` (canonical JSON, CID and URL checks). Cargo.lock gained
only the `nexus-bench` entry (2026-12-21); no dependency versions changed, so the existing OSV/`cargo audit` status of
the workspace applies.

## 6. Limitations and known risks

- Judge grades are only as good as the judge: the calibration gate keeps a weak judge's grades out, and judge
  routing on the gateway (who judges which job, when the candidate is named) is the P2P-side part of NBS-13 still to
  build with the judge adapters (NBS-5). Commit-reveal stops a judge from changing a grade after seeing the
  candidate's name; it cannot stop a judge that recognises a model's style.

- Scores use `f64` (`powf`, `ln`); different platforms' maths libraries can differ in the last bits, which could
  move a rounded score by 1 in rare cases. Published reports are integers in thousandths.
- Family weights are equal; the demand-weighted switch and using IRT abilities as v2 axis scores are later
  scoring-version steps. The IRT fitter (NBS-14) and the quality review (NBS-28) are built; their proposals reach
  scores only through a reviewed registry change.
- The quality review's dated windows need packs whose items carry a `date`; none of the five built adapters'
  benchmarks are dated (they are static sets), so dated checks start with fresh-item packs such as LiveCodeBench.
  Sealed checks need runs of the sealed share, which come with the sealed vault (NBS-19).
- IRT needs records that ran the same items: runs with another `--limit`/`--seed` form another item set. Run full
  sets with seed 0 so they line up. Imported numbers have no items and stay in the version-1 scorer. The fit holds
  everything in memory (20,000 models × 500 sets × 20,000 items are the caps; real use is far smaller).
- The real-data check uses LiveBench judgments labelled with a placeholder registry id inside a temp folder; those
  TEST records are never published or scored.
- Config matching for discrepancy flags compares benchmarks only, not shots/thinking settings; the flag text names
  the source so a reader can check.
- Imports with another or unstated benchmark version are kept with a `version_differs` note.
- Each benchmark's data licence is not a registry field yet; it is listed in the benchmark catalog and is checked
  per harness and dataset when packs are built (NBS-2).
- Imported data alone gives no Universal Score yet (2026-12-21 real run: 2,342 records, 1,433 models, 994 with a
  type score, all provisional, best text coverage about 40 %): the sources cover knowledge, reasoning, math, coding
  and preference, not agents, instruction following, long context or language quality. LMArena ratings sit on the
  preference axis, which has weight 0 for text models, so they are shown but do not move T→T.
- Models without a CID are joined across sources by a **name key** (lowercase letters and digits only):
  `claude-3-5-sonnet-20241022` and `Claude 3.5 Sonnet (20241022)` become one model, while another date, size or
  effort setting stays separate. Every report lists all `names` it joined. Real data 2026-12-21 (Epoch AI + LMArena):
  143 models joined, 155 with both arena ratings and accuracy benchmarks.
- **Model alias table** (NBS-24, `aliases.rs`, `data/model-aliases-v1.json`, compiled in): Hugging Face repo ids
  of a reviewed list of original publishers' orgs (`deepseek-ai/DeepSeek-R1`, `meta-llama/...`, `Qwen/...`) drop
  their owner before the name key, and a short list of reviewed aliases joins names that differ by more than
  spelling (`Llama 3 8B Instruct` = `Meta-Llama-3-8B-Instruct`; the BF16 405B = Meta's release; the FP8 variant
  stays apart). Re-uploads by other owners (`unsloth/...`) are never joined. Real data 2026-12-22 (Epoch AI,
  LMArena, 150 Hugging Face repos, the DeepSeek-R1 card): 1,377 plain name keys became 1,330 models (47 joins);
  DeepSeek-R1 now carries Epoch AI, LMArena and DeepSeek's own numbers in one report. Names still split by
  release-date spellings (`chatgpt-4o-03-27-2025` vs `ChatGPT-4o Latest (20250326)`) need an alias entry with
  evidence before they are joined.
- Epoch rows collected from elsewhere with no stated source are treated as self-reported (I2) on purpose.
- Hugging Face eval results are mostly open pull requests (2026-12-21 sample of 127 repos: 2,405 of 2,638 entries,
  none verified), so they are mostly I3 and never scored; a card value between 0 and 1 for a percent benchmark would
  be misread as a fraction (rare; the source link lets a reader check).
- Pointer packs rely on the source staying online at the pinned revision; the provider rebuild step is part of the
  harness adapters (NBS-4). The sealed vault that receives `sealed.jsonl` is NBS-19 (P2P-AI-Private); until then
  the builder keeps the file. The licence list is a reviewed starting set, not legal advice; each new pack's
  dataset terms should still be read.
- Adapter scores are zero-shot chain-of-thought with NEXUS's own answer extraction, so they are comparable between
  NEXUS runs but not identical to lm-evaluation-harness few-shot numbers; MATH-500 uses string/numeric matching
  (no symbolic equivalence), which can under-count equivalent forms. A cross-check against lm-eval itself is open, and so is a
  check of the IFEval checkers against Google's reference code (language detection and sentence counting are
  approximations of langdetect and nltk punkt).
- Reviewer trust lists (NBS-37): the quorum counts keys, not people; withheld or outdated lists are only visible
  (warning, `issued_at`), not provable; no key expiry or revocation. Lists are given as files: finding and fetching
  other reviewers' lists is not built, and `nexus-bench` has no command to sign one (today the nexus-p2p-private
  master writes them).
- Host cards (NBS-43/44): a confirmed score proves the claim, not that the peer later serves the same model. A dishonest
  admitted peer could copy published item scores instead of running them.
- Decentralized queue records (NBS-32/33): order and winner are only as good as the key lists a peer uses: without
  `--admitted` anyone can generate keys until one ranks low, and unknown witness keys can shift the order. A
  submitter can still vary its own job until a key it knows ranks low. A verifier that wins a draw can stay silent
  or collude; the draw only stops the provider from predicting who will check it.
- Verdicts and standing (NBS-33): a verdict is only as good as the admitted list. Two admitted keys that collude can
  confirm a wrong result of one of them and get an honest objector struck; admit keys with care and never run
  without `--admitted` on an open network. An honest re-run on hardware or a runtime build that answers differently
  in more items than the tolerance allows looks like a disagreement, so a strike is evidence and not proof. Jobs
  with more than one shard get no verdicts (a result does not say which shard it holds), and a result without item
  scores can't be checked. Claim and result times are the signers' own clocks. The tally exists only in the
  engine (`nexus-bench`); the Go node and the runtime don't call it yet, and nothing blocks or pays a key because
  of it.

- Scores per hardware class (NBS-55): the file is a summary of what providers say. Without `--admitted` anyone can
  add hosts and move a middle value with fresh keys, and even with it two of three admitted hosts decide a row, so
  show rows with fewer than three hosts or with `admitted_only: false` as provisional. Speed and memory can't be
  re-run by anyone and are display only; tokens per second mean little for benchmarks with one-letter answers.
  Runs with different settings (shots, temperature, item set) of one benchmark share a row. The class is each
  provider's own text, so equal texts need not be equal machines, and a provider can state a class it
  does not have. The file is unsigned: a page must get it from its own trusted producer. Nothing writes the file on
  a schedule or passes it between peers yet, and the desktop does not show it; the community hub reads it.

- Evidence lines (NBS-48): a line is a derived, unsigned summary. It says what one signed record states, not that
  another node confirmed the value, that the signer is one you admit, or that the hardware text is true. A store
  must make its lines with its own `nexus-bench`, or keep the signed records and check again; `evidence-check` only
  says a line is well formed. Without `--model-file` a line names the model by content id alone, so a store that
  knows files by SHA-256 can't bind it. Only result records get a line: published (imported) numbers and judge
  grades do not. Hashing the model reads the whole file once (about 20 s for 491 MB in a debug build).

- Escalation by score (NBS-48): a benchmark score is a hint about another kind of question, so set the minimum above the
  first model's own score and measure on your own items. The first model's score is not looked at for you. The output is
  not signed. Only the command line escalates; the runtime's HTTP routes do not.

## 7. Troubleshooting

| Error | Meaning / fix |
|---|---|
| `not_canonical` | The file was pretty-printed or reordered after signing; use the bytes `sign-*` wrote. |
| `bad_signature` | The record was changed after signing. |
| `pq_required` | `--require-pq` or `NEXUS_REQUIRE_PQ` is on and the record has no ML-DSA-65 signature; sign with `--pq`. |
| `version_mismatch` note | The result was run on another benchmark version than the registry's; re-run on the pinned version. |
| `reviews_not_trusted_or_changed:N` | The N-th list file is not signed by a key in your trust file, or was changed. Fetch it again, add the key if you trust it, or leave the file out. |
| `reviews_quorum_unreachable` | Fewer trusted reviewers have a list here than a quorum needs; get more lists or lower the quorum. |
| `out_exists_or_unwritable` | `sign-*` never overwrites; pick a new `--out`. |
| `queue tally` says `unchecked` although a re-run exists | The re-run gave no vote (see `unused_claims`): its key is not in `--admitted`, the claim is not signed by the re-runner, a verify claim has no winning draw for this result, the job is unknown or has more than one shard, or the re-run is outside the claim's time or has another number of items. |
| `queue tally` says `disputed` | One objector alone, or re-runs that disagree with each other. Another admitted peer must re-run it as a tiebreak. |
| `host export` writes no row for a host | Look at `left_out` in its output: `stale` (the host's newest run is older than `--max-age-days`, or its clock is ahead), `too_few_items` (its newest run has fewer than `--min-items` items, for example a quick test run after the full one), `other_version` (run on another version of the benchmark), `not_admitted`, `not_on_card` (with `--cards-only` the host's live card must list its newest run: sign a new card), `superseded` is only an older run of the same host. `skipped_files` counts files that are not a valid card or result. |
| `bad_hardware_file`, `bad_hardware_format`, `bad_hardware_entry` | A `nexus-bench-hardware-v1` file has an unknown field or another shape, another format or a bad header, or an entry that breaks a rule (order, doubles, counts, ranges). It was edited or written by another version: run `host export` again. |
| `evidence` prints nothing and says `model_mismatch` | One record in the call is about another model than `--model-file`. The call is all or nothing: name only that model's records, or leave the option out to get lines without `model_sha256`. |
| `evidence` says `other_version`, `unknown_benchmark` or `bad_json` | The result was run on another version of the benchmark than this registry scores, the registry does not know the benchmark, or the file is not a result record (a host card, an import or a queue record). Leave that file out. |
| `evidence-check` says `bad_evidence_line`, `bad_evidence_entry`, `bad_evidence_format`, `unknown_evidence_kind` or `evidence_line_too_long` with a line number | That line was edited, cut or written by another tool or a newer format. Make it again from the signed record with `nexus-bench evidence`. |
| `error: unknown option`, `needs a value`, `given more than once`, `an argument is missing`, `unexpected argument` (exit 2) | The command line does not fit the command; the help lines below the error show what it takes. Nothing was read or written. Since NBS-56 this holds for every command: a script that passed an option which did nothing now stops, so remove that option ([rules](../commands/nexus-bench.md)). |
| `missing_confirmed` | `host check` got `--admitted` or `--tolerance` without `--confirmed`, where they would do nothing. Add `--confirmed N`, or leave them out. |
| `bad_registry_text` | A registry title or unit is too long or holds control characters, so no export is written; fix the registry entry. |
| `key-permissions`, `key-unreadable` | The key file is readable by others or is not a small regular file; fix permissions or use a new key folder. |

## 8. Test evidence

- Escalation by score (NBS-48, second half): 9 unit tests in `decide_escalate.rs`, 2 command-line tests, and the gate
  `scripts/real/nbs_decide_escalate_check.sh` with the real binaries, three tiny models and two real ones (the 1.5B
  model is chosen by its signed GSM8K score of 72 of 100) in
  [`2026-12-22_162340Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_162340Z_bench_1a699c7/RUN.md) (pass);
  300 test questions in [`2026-12-22_163135Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_163135Z_bench_1a699c7/RUN.md)
  (0.5B alone 198 right, 1.5B alone 250, the 0.5B asking the 1.5B below 0.8 confidence 246 with 196 asked twice; what
  that means is in [decision-primitives.md](decision-primitives.md), section 8).
- Strict options (NBS-56): 4 unit tests in `cli.rs` (every option tried on every command, help text and table equal)
  and 3 tests with the real program in `tests/cli_options.rs` (nothing read, written or signed after a refusal; the
  synopsis on the docs page equals the help text), in
  [`2026-12-22_151130Z_bench_125f885`](../../HistoryTest/runs/2026-12-22_151130Z_bench_125f885/RUN.md) (234 tests of nexus-bench and nexus-share passed). The 29 check
  scripts that call the tool, five of them in nexus-p2p-network, all pass with the new program:
  [`2026-12-22_151158Z_bench_125f885`](../../HistoryTest/runs/2026-12-22_151158Z_bench_125f885/RUN.md) (21 of 22; `nbs_pack_real.sh` broke its own pipe),
  [`2026-12-22_151529Z_bench_da3b86c`](../../HistoryTest/runs/2026-12-22_151529Z_bench_da3b86c/RUN.md) (6 of 9, `nbs_pack_real.sh` among them),
  [`2026-12-22_153000Z_bench_da3b86c`](../../HistoryTest/runs/2026-12-22_153000Z_bench_da3b86c/RUN.md) (2 of the 3 left) and
  [`2026-12-22_153554Z_bench_da3b86c`](../../HistoryTest/runs/2026-12-22_153554Z_bench_da3b86c/RUN.md) (the last one, after p2pbench learned to wait when
  Hugging Face answers "too many requests"). The notes of the runs say why the others failed at first.
- Score of a model posted with its licence text (NBS-26 fix): `a_model_with_its_licence_text_shows_its_score` in the
  crate tests above and `scripts/real/nbs_index_scores_real.sh` with the real model and 833 real scored models in
  [`2026-12-22_151158Z_bench_125f885`](../../HistoryTest/runs/2026-12-22_151158Z_bench_125f885/RUN.md); the 38 runtime tests that read the index in
  [`2026-12-22_155527Z_runtime_012e10d`](../../HistoryTest/runs/2026-12-22_155527Z_runtime_012e10d/RUN.md). Both crates again on the merged tree:
  [`2026-12-22_155948Z_bench_c8d56c6`](../../HistoryTest/runs/2026-12-22_155948Z_bench_c8d56c6/RUN.md).

- Evidence lines (NBS-48, first half): 9 unit tests in `evidence.rs` and 2 tests that pin the shared vector file to
  the writer and the reader, in [`2026-12-22_131943Z_bench_9a88a96`](../../HistoryTest/runs/2026-12-22_131943Z_bench_9a88a96/RUN.md) (130 crate tests passed); the gate
  `scripts/real/nbs_evidence_check.sh` with the real binaries in [`2026-12-22_132000Z_bench_9a88a96`](../../HistoryTest/runs/2026-12-22_132000Z_bench_9a88a96/RUN.md)
  (pass); the five real result records of Qwen2.5-0.5B with the real 491 MB model file in
  [`2026-12-22_132009Z_bench_9a88a96`](../../HistoryTest/runs/2026-12-22_132009Z_bench_9a88a96/RUN.md) (pass; each line's record hash and the model's SHA-256 equal `sha256sum`).

- Scores per hardware class (NBS-55): 10 unit tests in `hardware.rs` and 2 tests that pin the example file to the
  reader, in [`2026-12-22_124433Z_bench_d1ccc43`](../../HistoryTest/runs/2026-12-22_124433Z_bench_d1ccc43/RUN.md) (119 crate tests passed); the gate
  `scripts/real/nbs_hardware_export_check.sh` with the real binary in [`2026-12-22_124503Z_bench_d1ccc43`](../../HistoryTest/runs/2026-12-22_124503Z_bench_d1ccc43/RUN.md)
  (pass); the five real result records of Qwen2.5-0.5B through the export and its reader in
  [`2026-12-22_124525Z_bench_d1ccc43`](../../HistoryTest/runs/2026-12-22_124525Z_bench_d1ccc43/RUN.md) (pass; two rows at the default 100-item limit, five with
  `--min-items 60`).

- Runtime pick route (NBS-47): module tests [`2026-12-22_104837Z_bench_13c75d5`](../../HistoryTest/runs/2026-12-22_104837Z_bench_13c75d5/RUN.md) (2 passed) and the built runtime with a real
  model [`2026-12-22_105147Z_bench_13c75d5`](../../HistoryTest/runs/2026-12-22_105147Z_bench_13c75d5/RUN.md) (pass; the picked Qwen2.5-0.5B answered a chat request).

- Desktop card (NBS-47): claude-ui tests, type check, parity fixtures and the claude-rust core tests
  [`2026-12-22_114213Z_desktop_0e140fd`](../../HistoryTest/runs/2026-12-22_114213Z_desktop_0e140fd/RUN.md) (650 UI tests, 0 failed, 3
  skipped; 647 Rust tests passed); the card's own request and answer code against the real runtime and model
  [`2026-12-22_114316Z_bench_0e140fd`](../../HistoryTest/runs/2026-12-22_114316Z_bench_0e140fd/RUN.md) (pass; 51.0 % on 100 questions shown).
- Local pick (NBS-47): crate tests [`2026-12-22_103057Z_bench_c570d5e`](../../HistoryTest/runs/2026-12-22_103057Z_bench_c570d5e/RUN.md) (100 passed, 2 of them new; the 28 shared host cases unchanged) and the
  real-binary gate [`2026-12-22_103103Z_bench_c570d5e`](../../HistoryTest/runs/2026-12-22_103103Z_bench_c570d5e/RUN.md) (pass; real Qwen2.5-0.5B file picked at its real GSM8K 51 %, refused at 52 %).

- Host cards and peer filter (NBS-43/44): `HistoryTest/runs/2026-12-22_080507Z_bench_ded80c0/` (88 crate tests passed) and `HistoryTest/runs/2026-12-22_080516Z_bench_ded80c0/` (real binary, four nodes: pass).
- Reviewer trust lists (NBS-37): crate tests [`2026-12-22_075031Z_bench_f7b3700`](../../HistoryTest/runs/2026-12-22_075031Z_bench_f7b3700/RUN.md) (79 passed, 7 of them new),
  gate `scripts/real/nbs_review_trust_check.sh` [`2026-12-22_075039Z_bench_f7b3700`](../../HistoryTest/runs/2026-12-22_075039Z_bench_f7b3700/RUN.md) (pass), and the NBS-23 gate
  against the real master again for the old flags [`2026-12-22_075041Z_bench_f7b3700`](../../HistoryTest/runs/2026-12-22_075041Z_bench_f7b3700/RUN.md) (pass).
- Verdicts and standing (NBS-33): 7 unit tests in `tally.rs` (the gateway's three-run cases for any number of
  re-runs, votes that must not count, an unadmitted producer, sharded jobs, missing item scores, the vote cap,
  record order) in [`2026-12-22_121218Z_bench_a5d0512`](../../HistoryTest/runs/2026-12-22_121218Z_bench_a5d0512/RUN.md) (107 crate tests passed) and the gate
  `scripts/real/nbs_tally_check.sh` with the real binary in [`2026-12-22_121223Z_bench_a5d0512`](../../HistoryTest/runs/2026-12-22_121223Z_bench_a5d0512/RUN.md) (pass).
  Two earlier runs of a first draft of the rule are kept and marked invalid.
- Decentralized queue records and rules (NBS-32/33): `HistoryTest/runs/2026-12-22_074215Z_bench_ef0c79f/` (72 crate tests passed) and
  `HistoryTest/runs/2026-12-22_074224Z_bench_ef0c79f/` (real binary, five keys, rules recomputed in Python: pass).
- Import review list (NBS-23): 2 unit tests in `review.rs` (decisions, other key, tampered and non-canonical lists,
  bad reasons, master TypeScript vector) [`HistoryTest/runs/2026-12-22_062827Z_bench_98ddcc7`](../../HistoryTest/runs/2026-12-22_062827Z_bench_98ddcc7/RUN.md); real gate
  `scripts/real/nbs_reviews_real.sh` (real Epoch import records through the real master queue and server, rejected and
  unreviewed imports dropped, wrong key and tampered list stop the run) [`HistoryTest/runs/2026-12-22_062826Z_bench_98ddcc7`](../../HistoryTest/runs/2026-12-22_062826Z_bench_98ddcc7/RUN.md) (pass).

- Judge runner (NBS-13): 3 unit tests in `judge.rs` (fence cannot be closed by the answer, score parsing, same family,
  wrong commit, forged grade, other key, calibration family rules, require-PQ, calibration maths, two-judge
  agreement) and the real gate `scripts/real/nbs_judge_real.sh` ([2026-12-22_061523Z_bench_d0f4410](../../HistoryTest/runs/2026-12-22_061523Z_bench_d0f4410/RUN.md), pass).

- Unit tests: 40 (`cargo test -p nexus-bench`), including the plan's worked examples.
- Gate: `scripts/real/nbs_score_check.sh` (fmt, clippy, tests, end-to-end CLI run, Markdown block + README fill).
- Adapter unit tests: `python3 -I -m unittest discover -s scripts/bench` (extraction, normalisation, hostile output,
  pins, seeded selection). Gate `scripts/real/nbs_adapters_real.sh` (four adapters against a served model,
  tampered pack refused before any model call, results signed with `--pq` and scored).
- NBS-14: 5 IRT unit tests (recovery, Quick estimate beats random items, degenerate data stays finite, anchors,
  hostile files) and an adapter test for `--selection`: [`HistoryTest/runs/2026-12-22_042800Z_bench_134ee9b`](../../HistoryTest/runs/2026-12-22_042800Z_bench_134ee9b/RUN.md). Real-data gate
  `scripts/real/nbs_irt_real.sh` (LiveBench pinned commit + SHA-256; deterministic fit; selection binding; IRT
  beats random items): [`HistoryTest/runs/2026-12-22_042740Z_bench_134ee9b`](../../HistoryTest/runs/2026-12-22_042740Z_bench_134ee9b/RUN.md) (pass).
- NBS-21 model-index: unit test `huggingface_card_model_index` [`HistoryTest/runs/2026-12-22_051615Z_bench_59968e0`](../../HistoryTest/runs/2026-12-22_051615Z_bench_59968e0/RUN.md); gate
  `scripts/real/nbs_model_index_real.sh` on live cards (19 LibriSpeech WER records from Whisper, wav2vec2 and
  Parakeet cards, all verify, whisper-small clean 0.034 < other 0.076) [`HistoryTest/runs/2026-12-22_051223Z_bench_59968e0`](../../HistoryTest/runs/2026-12-22_051223Z_bench_59968e0/RUN.md) (pass).
- NBS-24: 2 alias unit tests (real pairs joined, re-uploads / FP8 / other dates kept apart, chains and duplicates
  refused) [`HistoryTest/runs/2026-12-22_050007Z_bench_5b9de48`](../../HistoryTest/runs/2026-12-22_050007Z_bench_5b9de48/RUN.md); gate `scripts/real/nbs_alias_real.sh`
  [`HistoryTest/runs/2026-12-22_045803Z_bench_5b9de48`](../../HistoryTest/runs/2026-12-22_045803Z_bench_5b9de48/RUN.md) (pass; LMArena from the 2026-12-21 download because the datasets
  server answered 503).
- NBS-22: 4 vendor unit tests (mapped cells, review queue, changed page, hostile maps, strict cells, bounded and
  HTML tables) and 4 fetcher URL/redirect tests [`HistoryTest/runs/2026-12-22_044518Z_bench_1304f41`](../../HistoryTest/runs/2026-12-22_044518Z_bench_1304f41/RUN.md); gate
  `scripts/real/nbs_vendor_real.sh` on the real DeepSeek-R1 model card (45 signed cells, spot values equal the
  page, 10 unmapped rows queued, changed page refused, re-run adds nothing)
  [`HistoryTest/runs/2026-12-22_044515Z_bench_1304f41`](../../HistoryTest/runs/2026-12-22_044515Z_bench_1304f41/RUN.md) (pass).
- NBS-28: 5 quality unit tests (seeded item order identical to the Python adapter, sealed and dated gaps flagged
  only when large and clear, saturation, hostile dates) [`HistoryTest/runs/2026-12-22_043611Z_bench_f31c69b`](../../HistoryTest/runs/2026-12-22_043611Z_bench_f31c69b/RUN.md);
  gate `scripts/real/nbs_quality_real.sh` (real Epoch AI review, deterministic, plus the CLI path on a signed TEST
  pack with dates and a sealed share) [`HistoryTest/runs/2026-12-22_043550Z_bench_f31c69b`](../../HistoryTest/runs/2026-12-22_043550Z_bench_f31c69b/RUN.md) (pass).
- Gate `scripts/real/nbs_pack_real.sh` (real IFEval download pinned by revision + SHA-256, pack with sealed share, verify with `--require-pq`, tampering and licence-gate refusals).
- Gate `scripts/real/nbs_import_real.sh` (live Epoch AI + LMArena download, import, verify with `--require-pq`, score).
- Adapters real gate (with usage facts): `HistoryTest/runs/2026-12-21_113039Z_bench_f6e33f8/` (pass, 3 items per
  adapter on the native runtime). The first attempt `2026-12-21_113028Z_bench_f6e33f8` is marked invalid (recorder
  misuse, the gate never started).
- Full wave-1 runs, Qwen2.5-0.5B-Instruct Q4_K_M on native `nexus-runtime serve`, signed and scored:
  `HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/` (GSM8K 51/100, MATH-500 17/60, BBH 29/135, IFEval 22/60
  loose, MMLU-Pro 7/60; T2T type score 92, coverage 0.457, provisional, so no Universal Score yet).
- Run: `HistoryTest/runs/2026-12-21_090321Z_bench_dc84e92/` (pass; t2t 549 [472, 633], U 379 for the gate's synthetic text model).
