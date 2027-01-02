# Autonomous distillation and the LoRA training service (DST and LTS plan)

Status: **In progress** (2026-12-26). Row ids `DST-*` (distillation) and `LTS-*` (LoRA training service); decisions
`DST-D*`. Section 12 lists what is built; [how it works today](../features/autonomous-distillation.md).
Covers nexus-engine and nexus-p2p-network, with small parts in nexus-p2p-private and nexus-p2p-ide. This page is the
master; nexus-p2p-network has a pointer page with its own rows, the other two get one with their first row.
Builds on [benchmark scoring](NETWORK-BENCHMARK-SCORING-PLAN.md) (NBS), the
[community sharing hub](COMMUNITY-SHARING-HUB-PLAN.md) (CSH), [network training](NETWORK-TRAINING-ROADMAP.md) (NT),
the [peer swarm](PEER-SWARM-PLAN.md) (SWM) and the [model building terms](MODEL-BUILDING-TERMS-PLAN.md), which already
reserve the verb **Distil**.

Owner ask (2026-12-22), in short:

- Find where nexus-engine and nexus-p2p-network can support distillation training, and make it potentially fully
  autonomous.
- Keep proper records in a decentralized ledger.
- Choose the pairs, never at random: work out automatically which model is better and should teach the other, using the
  planned benchmark scoring and the tier maths that already exists.
- Offer **LoRA training as a service** as well, locally and on the decentralized network where possible.

---

## 1. What exists today (checked on main 2026-12-22)

### 1.1 nexus-engine

| Piece | Where | State |
|---|---|---|
| Real language-model distillation step: the student learns the teacher's top-k next-token probabilities | `lora_train.rs` `LoraTrainer::step_distill` | Works, but only one test calls it (`tests/nns_recover.rs`, a model teaching a sparse copy of itself) |
| Distil and Heal jobs (MBT-7, MBT-8) | `heal_distil.rs` | One linear weight and vector pairs. No command, route or job calls them |
| Assimilate / harvest / distil functions of the fourth mode | `fourth_mode_growth.rs`, `fourth_mode_assimilation.rs`, `fourth_mode_iii_v_closure.rs` | Small cells, not language models. `POST /v1/nexus/assimilate/distill` is only a name in a list, no server route answers it |
| LoRA training of a language model, with memory budget, differential privacy, auto-tuning and replay receipts | `lora_job.rs`, `train-lora`, `POST /v1/nexus/jobs/lora-train` | Works |
| LoRA training **split over peers** (layer ranges on other machines) | `swarm_stage.rs`, `nexus-swarm/stage.rs` type 43 (SWM-19) | Works, same numbers as one machine |
| Signed adapters, adapter generations with a parent chain, off by default on arrival | `nxu.rs`, `adapter_generations.rs` | Works |
| Combining many peers' updates safely (trimmed mean, median, Multi-Krum, quarantine, strikes) | `aggregate.rs`, `network_training.rs` | Works |
| Idle, mains power and daily-budget gate with a keep-or-drop rule | `passive_train.rs`, `passive_scheduler.rs` | Works for small MLP models only |
| Signed benchmark results with per-item scores, type scores, intervals, provisional flag, decentralized claim and check rules | `crates/nexus-bench` | Works; peer transport is NBS-34 |
| Content-addressed packages, LoRA fit grades, lineage, peer fetch | `crates/nexus-share` | Works |
| Licence flags that cover training on outputs (`distill-derivative`, `output-naming`) | `registry/unx-license-flags.json` | Data exists; no code uses it to decide who may teach whom |

### 1.2 nexus-p2p-network

| Piece | Where | State |
|---|---|---|
| Experience sharing and idle evaluation jobs on all five node languages | `selftrain.go`, `experience.go` ([ADR-023 page](https://github.com/Shatoshinakamoto/nexus-p2p-network/blob/main/docs/features/network-self-training.md)) | Works. No model is trained |
| Local adapter training with distillation pairs (slice S5, `train_job`) | same page, level B | Design only |
| Adapter exchange between operators (slice S6) | same page, level C | Not proposed there. In nexus-engine it exists as NT-08..10 |
| Tier maths: chance that a tier solves a task class and the expected cost of climbing on failure (ADR-052) | `climb_best.go`, `internal/sched/ladder_index.go` | Works |
| Reputation, quarantine, contributor accounts, credits, dual-signed receipts | `reputation.go`, `credits.go`, `dual_ledger.go`, `contributor_accounts.go` | Works |
| Append-only receipt log with inclusion proofs | `P2P-AI-Nodes/Go/receiptlog`, Private `receipt_log.ts` | Works; optional witness |

**Conclusion.** Most parts exist, but nothing joins them. Missing: a real distillation job, a rule that picks teacher and
student, a licence decision for the pair, records of who taught whom, and a way to ask peers for training.

## 2. Design principles

1. **Choose by evidence, never at random.** A pair is a pure function of public signed scores. Every peer with the same
   records gets the same answer.
2. **Per skill, not per model.** Model A may teach B maths while B teaches A coding.
3. **A better score picks the direction; a short trial picks the teacher.** See 3.4 for why.
4. **Nobody teaches on a guess.** Provisional or missing scores produce a request for benchmarks, not a training run.
5. **No hub.** Records are signed, content-addressed and gossiped. Gateways and the master are optional relays and
   witnesses (owner rule of 2026-12-22, same as NBS 8.7).
6. **Fail closed on licences.** Unknown terms mean no training.
7. **Training data stays home unless its owner says otherwise.** Section 6 says who can read what.
8. **Nothing replaces a model silently.** The output is a signed adapter, stored switched off until it passes the gate.

## 3. Choosing who teaches whom

### 3.1 Evidence that counts

Two results are comparable only when benchmark, version, data digest, item count and the whole run setup (shots, tools,
thinking, temperature, seed, harness) are equal. Then item 17 of one run is the same question as item 17 of the other.

- Only signed results with per-item scores count. Imported and vendor scores can suggest what to measure; they never
  decide a pair.
- Only accuracy benchmarks count in version 1. Error, rating and Elo metrics need their own rule first.
- **Confirmed evidence.** For network decisions each side needs results from two different producer keys that agree item by
  item (`decentral::agree`), so one peer cannot appoint a teacher. For a local decision one producer is enough.
- One result per model and benchmark is used, chosen by a fixed order (same producer and hardware on both sides first, then
  newest, then lowest CID).

### 3.2 The rule per axis

For one axis (maths, coding, ...) pool the shared items of all comparable benchmarks:

- `wins` = items the candidate teacher scored higher on, `losses` = items the student scored higher on.
- `gain` = mean score difference over all shared items.
- `low` = Wilson 95 % lower bound of `wins / (wins + losses)`. This is the same bound the sharing hub uses for votes.
  With fewer than 6 differing items it is too generous (4 to 0 passes, and chance alone gives that once in 16), so 6 are
  required.

| Result | Condition |
|---|---|
| **teaches** | enough items (100 for a local plan, 300 for a network plan), at least 6 items that differ, `low > 0.5` and `gain >= 2 %` |
| **too close** | enough items, but no direction is proven. No training |
| **needs evidence** | too few shared items, or not confirmed. The missing runs are listed and can be queued as normal benchmark jobs |

Comparing item by item is much sharper than comparing two score intervals, because both models face the same questions.
300 is the same minimum NBS uses before a type score stops being provisional. A local plan may start from 100 items: a wrong
pair then costs only this machine's own time, and the held-out check after training still decides whether anything is kept.

### 3.3 Provisional scores

A provisional type score never blocks an axis that has enough paired items, because the paired test stands on its own. It
does block any claim that a model is better **overall**. When the paired items are missing too, the answer is
"needs evidence" and the autonomy loop asks for benchmarks first. It does not fall back to the name, size or tier.

### 3.4 Why a better score is not enough

Published measurements show that the most accurate teacher is often not the best one:

- [GRACE](https://arxiv.org/html/2511.02833v1) reports that a teacher's own accuracy had a rank correlation of about 0.11
  with the result of its student (LLaMA-1B on GSM8K), against 0.86 for a score computed on the student.
- ["Strong Teacher Not Needed?"](https://arxiv.org/abs/2605.23857) reports that scaling the teacher up can flatten or
  reverse the gain.

So the score decides **who may teach**, and a **pilot** decides **who does**: the best three allowed teachers each train a
short adapter on the same few prompts, and the one whose student improves most on held-out rows wins.

### 3.5 Which pair first: the tier maths

Every proven pair gets a priority, so limited idle time goes where it helps most:

`priority = demand x (cost(p) - cost(p + gain))`

`cost` is the expected climbing cost of ADR-052, `sum over r >= s of (c_r + V) x prod (1 - p_j)`, with the student on its own
rung, `p` its pass probability and `gain` the measured gap. A small model that becomes able to finish tasks saves every
climb to a bigger tier. `demand` is the share of requests per task class (equal when unknown). Ties go to the larger gain,
then the lower CID.

### 3.6 Controls against bad chains

- Evidence belongs to one exact artefact. A distilled model can teach its former teacher only after benchmarks of the
  distilled model itself prove it better.
- Depth cap: at most 3 generations of distilled-from-distilled per axis.
- Training prompts are checked against the benchmark items used as evidence (exact match after normalising, and shared
  13-word runs) and against the held-out rows. Every row that overlaps is removed and counted in the result record.
  Otherwise the student learns the test and its score means nothing.

## 4. The distillation job

| Mode | When | How |
|---|---|---|
| `logits` | Teacher and student share one vocabulary | The teacher reads each row; its top-64 probabilities per position train the student (`step_distill`) |
| `answers` | Any two models | The teacher answers each prompt; answers that fail the row's check are dropped; the student trains on the rest |

Chunk-aligned on-policy distillation across tokenizers ([paper](https://arxiv.org/pdf/2606.09456)) scored higher than
training on teacher answers in its authors' tests (40.7 against 35.1 on average for Qwen3-8B to Llama3.1-8B). It is not
built; the [study DST-12](../research/dst12-cross-tokenizer-distillation.md) says when to look again.

**Gate.** The adapter is kept only when the student's held-out loss falls by at least 1 % (the passive trainer's rule), the
adapter passes the node's own verifier (at most 5 % change per weight matrix) and the measured answers do not get clearly
worse (4.1). The student is then benchmarked again on the axis it was taught and on one other axis, so a gain in maths that
costs language is seen.

**Whose text.** By default the teacher writes the answers. With the same vocabulary the rows' own answers can be used
instead, weighted by the teacher's probabilities (`text: reference`): the teacher only reads, which is many times faster.

**Limits.** Same as LoRA jobs: steps, rank, memory budget, update lifetime, growth caps for parameters and storage, idle and
mains-power gate, stop between steps. CPU by default; GPU only with the person's yes and `gpu_safety`.

### 4.1 Answers, row by row (DST-14)

The first real run dropped a lesson because the student had 11 of 20 answers right after it and 12 before. One answer of 20
is chance. Comparing two totals drops a lesson that changes answers without helping or hurting in more than 30 of 100 runs
(20 questions, a fifth of the answers changing; a simulation in the crate's tests); the choice of the teacher (3.2) never
worked that way, and the gate now follows it.

- The student answers the **same** held-out rows without and with the adapter. Only rows whose result changed count:
  `wins` (wrong before, right after) and `losses` (right before, wrong after).
- **Dropped** when the losses are clearly more than the wins: `losses > wins` and
  `(losses - wins)² × 10000 > 38416 × (losses + wins)`, the Wilson 95 % bound above one half in whole numbers. Four losses
  against none are clear, three are not. Asked once at the end, a lesson without effect is dropped in fewer than 5 of 100
  runs. Since DST-16 the rows are asked in up to five blocks and the check ends at the first clear loss; looking five times
  raises this to about 7 of 100 (simulation).
- **Proven better** by the rule of 3.2 with the local numbers: at least 100 rows, at least 6 changed answers, a gain of at
  least 2 points, wins clearly more than losses. Everything between is `no_clear_difference`: kept when loss and size
  allow it, and not counted as an improvement.
- Both counts are in the signed result, so every reader recomputes the decision. Records without them keep the old strict
  rule (`after >= before`) and their bytes.
- The answer rounds come last. A lesson that fails the loss or the size check costs none.

**How many rows.** For a true gain `g` when a share `d` of the answers changes, `N = ((1.96 √d + z √(d - g²)) / g)²` rows
show it in 80 of 100 runs (`z` = 0.8416) or 90 (`z` = 1.2816). `nexus-distil answer-rows` prints it:

| Gain | 15 % of answers change | 25 % | 35 % |
|---|---|---|---|
| 8 points | 182 | 305 | 427 |
| 5 points | 469 | 783 | 1,097 |
| 3 points | 1,306 | 2,178 | 3,051 |

The number is fixed **before** a lesson and passed as `check_answers`. A run on fewer rows that ends
`no_clear_difference` says nothing about gains of that size.

## 5. The decentralized ledger

Three signed records, canonical integer-only JSON, Ed25519 with optional ML-DSA-65, id = CID of the signed bytes:

| Record | Signed by | Says |
|---|---|---|
| `nexus-distil-plan-v1` | whoever proposes the pair | teacher, student, axis, wins / losses / items, CIDs of every benchmark record used, licence decision and duties, mode |
| `nexus-distil-result-v1` | the trainer | plan CID, adapter id, data digests, settings, held-out before and after, kept or dropped |
| `nexus-distil-check-v1` | another peer | result CID, its own before and after, agree or not |

- **Each signer keeps a chain.** Every record carries `seq` and `prev` (the CID of the signer's record before it).
  Removing, reordering or editing an old record breaks the chain.
- **Lying about history is provable.** Two records of one signer with the same `seq` prove a fork; peers stop counting
  that signer.
- **No global chain, no coin, no mining.** Peers merge chains they receive. A result is *confirmed* when a different
  admitted key signed an agreeing check.
- **Failures are recorded too.** Dropped runs are results with `kept: false`, so nobody repeats them.
- **Who trains** uses the NBS claim rule (lowest rendezvous rank among admitted keys) and the NBS signed draw decides which
  results are re-checked, so a trainer cannot predict its checks.
- **Transport** (DST-9, built 2026-12-26) is the swarm session of the community exchange: machines that find each other ask for
  the records they lack ([page](../features/training-record-swarm.md)). There is no gossip topic. Gateways may relay and the
  receipt log may witness.
- The `.nxu` format does not change. Its field set is exact, so records are sidecars, like `.nxr`.

**Honest limit.** A chain shows what a signer said and that it was not changed later. It cannot show that a signer
reported everything it did.

## 6. LoRA training as a service

### 6.1 Three places a job can run

| Placement | Who trains | State |
|---|---|---|
| `local` | your machine | Works today (`train-lora`, `jobs/lora-train`) |
| `trusted` | machines whose keys you named | Job record and [encrypted data hand-over](../features/lora-data-handover.md), [provider and requester programs](../features/lora-training-service.md) built (LTS-1..4). A training board of a P2P gateway can carry the files (LTS-6) |
| `open` | any admitted provider that opted in | The same programs, public data only |

A provider opts in with its own switch, separate from inference and benchmarks, and sets caps on hours, memory, disk, bases
and licences. It must meet the job's needs. That includes the minimum benchmark score filter of the NBS plan (section 8.9,
`nexus_bench::host::check_host`): a job can ask for a machine that has reached a given score with this base model on its own
hardware. For an open job the score must be confirmed by at least one admitted peer, because a provider's own word is not
proof.

### 6.2 Who can see the training data

**A provider that trains on your data can read your data.** Encryption protects the way there and the disk; the trainer
needs the plain text in memory.

| Placement | Provider can read the text | What protects you |
|---|---|---|
| `local` | nobody else is involved | - |
| `trusted` | **yes** | you chose the machine; data is encrypted to that machine's key and deleted after the job |
| `open` | **yes, and so may others** | only data marked public is accepted |
| split over peers (SWM-19) | **treat as yes** | labels and the output head stay home, but published attacks rebuild the text from the values that are sent |
| confidential hardware | **treat as yes** when the provider can open the case | not built, because such a provider can forge the attestation ([LTS-9](../research/lts9-confidential-hardware.md)) |

- For split training, [a 2026 study](https://arxiv.org/html/2605.23158) reports above 98 % precision and recall rebuilding
  text from the hidden states of split inference without a defence, and about 70 % with seven layers kept on the client. NEXUS
  must not advertise split mode as private.
- Deletion on someone else's machine is a promise; it cannot be proven. `nexus-distil data-wipe` makes keeping it one command.
- The finished adapter can also leak what it learned. Differential privacy (already built, NT-06) limits that. It does not
  hide the data from the provider.

So every job states a `data_class`, checked by the record itself on both sides:

| `data_class` | Allowed placements |
|---|---|
| `private` (default) | `local` |
| `trusted` | `local`, `trusted` |
| `public` | all |

### 6.3 A job, end to end

1. The requester signs `nexus-lora-job-v1`: base CID, data digest, size and class, placement, settings, needs, price cap.
2. Providers that meet the needs claim it (`nexus-lora-claim-v1`). The requester picks one of them by the share of earlier jobs
   that ended accepted, then by a rank that every reader can recompute, and releases the data to that key only.
3. The provider checks the data digest, trains under its caps, runs the held-out gate and returns a signed `.nxu` with a
   replay receipt and a signed `nexus-lora-result-v1`. A job that ends without an adapter gets a signed result too.
4. The requester verifies the update against its own base, runs its own held-out check on rows the provider never saw and
   signs `nexus-lora-verdict-v1`: accepted or rejected. Verdicts are what later choices count. Credits are paid on acceptance
   or after a second provider's replay agrees (LTS-6, LTS-7).
5. Publishing is a separate yes. The hub stores the adapter as a `lora` package with its fit grades and lineage.

Distillation is the same service with a teacher added, so both share records, claims, checks and credits.

### 6.4 What a bad provider could do

| Threat | Control |
|---|---|
| Returns an untrained or random adapter | Requester's own held-out gate; replay by a second provider on the same CPU class (NT-16) |
| Hides a backdoor in the adapter | Norm cap, exact target list, canary prompts, off by default. **Not solved**: a small hidden trigger can pass. Do not run open-provider adapters with tools or secrets |
| Keeps the data | Data class rule; only public data reaches strangers |
| Takes jobs with many keys | Admission list, reputation, caps on new keys (NT-10) |

## 7. Licence rule for a pair

Terms read on 2026-12-22. This is an engineering control, not legal advice.

| Teacher | Decision |
|---|---|
| Apache-2.0, MIT, BSD, CC0, CC-BY (incl. Gemma 4, Qwen under Apache, DeepSeek under MIT) | Allowed; keep the attribution |
| Llama 3.1, 3.2, 3.3, 4 | Allowed; a distributed student's name must begin with "Llama" ([Llama 4 1.b.i](https://dev.meta.ai/llama/llama4/license)) |
| Qwen licence | Allowed; show "Built with Qwen" or "Improved using Qwen" when distributed |
| Gemma 1 to 3n | Local use allowed. The student counts as a Gemma "Model Derivative" ([terms](https://ai.google.dev/gemma/terms)), so sharing needs the operator's explicit yes and passes the terms on |
| Non-commercial, share-alike or copyleft weights | Local only, with the duty shown |
| Unknown or unlisted | Refused |
| Closed models behind an API | Refused. Anthropic's [terms](https://www.anthropic.com/legal/commercial-terms) forbid using the service to train competing models, and a [survey of seven labs](https://fourweekmba.com/ai-who-lets-you-train-on-their-ai-6-of-7-labs-not-anthropic/) lists similar clauses for OpenAI, Google and Meta's hosted API |

**Found while checking:** the shared licence table lacked `output-naming` for Llama 3.3 and Llama 4, although both licences
have the same naming clause (1.b.i). The engine's table has it since 2026-12-26; DST-13 also corrects the mirrors in the
other repositories.

## 8. Autonomy

| Level | Behaviour |
|---|---|
| `off` (default) | Nothing runs |
| `suggest` | Shows proven pairs and missing benchmarks |
| `local` | Trains, checks and stores adapters on this machine while idle. Kept adapters wait switched off, or switch on when the person allowed it |
| `network` | Also claims jobs, checks others' results and publishes records and adapters, each behind its own switch |

One tick: idle and power gate; read scores; list pairs; licence; ask for missing benchmarks; pilot; train; gate; record;
store; benchmark the new artefact. The improved student has its own CID and scores, so it can teach others later. That is
the self-improving loop, and every step of it can be recomputed from public records.

## 9. Threats and controls

| Threat | Control |
|---|---|
| Faked benchmark to become a teacher | Two agreeing producers, signed draws for re-runs, held-out gate on the student |
| Poisoned teacher answers | Row checks, held-out gate, second axis check, quarantine, adapter off by default |
| Student trained on the test | Overlap check against evidence items; sealed and fresh items (NBS) |
| Forged or edited history | Signatures, `seq` / `prev` chain, fork proof (CWE-345, CWE-347, NIST AU-10) |
| Oversized or malformed records | Size caps before parsing, exact fields, canonical text only (CWE-20, CWE-400) |
| Data leak to a provider | `data_class` rule in the record (CWE-200, NIST AC-4) |
| Disk, power or display trouble | Growth caps, idle gate, GPU rule of 2026-12-01 |

Formal compliance with any of the named standards needs an assessment.

## 10. What goes in which repository

| Repository | Part |
|---|---|
| nexus-engine | Selection, licence gate, records, ledger, distil job, autonomy loop, desktop card |
| nexus-p2p-network | Provider switch, job relay, credits, Go record verifier, tier demand export, optional witness of ledger heads; replaces ADR-023 slice S5's trainer image with the native trainer |
| nexus-p2p-private | Nothing new: its receipt log takes the ledger heads that `p2pwitness` sends |
| nexus-p2p-ide | Read-only lineage view in the community panel |
| nexus-database | Teacher answers stored as checked pages already exist (NXDB-49); no change |

## 11. Decisions (auto-decided with the recommended option; each is a switch or a default)

| Id | Question | Decision |
|---|---|---|
| DST-D1 | What proves "better" | Paired items per axis, Wilson 95 % bound above one half, gain of at least 2 % |
| DST-D2 | Provisional or missing scores | Nobody teaches; ask for the missing benchmarks |
| DST-D3 | Best score or measured trial | Score picks who may teach, pilot of three picks who does |
| DST-D4 | Unknown licence, closed API models | Refused |
| DST-D5 | Default autonomy | `off`; `suggest` once the person turns it on |
| DST-D6 | Ledger shape | One signed chain per peer, merged by gossip; no blockchain |
| DST-D7 | Default data class for LoRA jobs | `private`, which only runs locally |
| DST-D8 | Split training as a privacy feature | No; described as readable by the peer |

## 12. Rows

| Id | Repo | Task | Depends | Status |
|---|---|---|---|---|
| DST-0 | engine | Audit, licence and method check, this plan | - | done |
| DST-1 | engine | `crates/nexus-distil`: comparable results, paired evidence per axis, direction, missing evidence, confirmed producers | NBS-1, NBS-32 | done |
| DST-2 | engine | Licence decision for a pair with duties and name check | 1 | done |
| DST-3 | engine | Priority from the ADR-052 tier maths; pilot choice | 1 | done |
| DST-4 | engine | Plan, result and check records; per-signer chains, fork proof, merge, confirmed status; `nexus-distil` command | 1, 2 | done |
| DST-5 | engine | Real distil job for language models (`nexus-runtime distil`, modes `logits` and `answers`), held-out gate, signed `.nxu`, report | - | done |
| DST-6 | engine | Overlap check of training prompts against benchmark items | 5 | done |
| DST-7 | engine | Autonomy loop with levels, idle and power gate, growth caps, job route and desktop card | 3, 4, 5, 6 | done 2026-12-26: `nexus-runtime distil-auto` with levels `off`, `suggest`, `local`, power gate, daily budget and growth caps; the same steps inside `nexus-runtime serve` while it is idle, route `/v1/nexus/training/lessons`, card in NEXUS Desktop |
| DST-8 | engine | Benchmark the student before and after on the taught axis and one other; link the records to the result. The record after training names the adapter's content id and its base, so that it can never raise the score of the plain model | 5, NBS-4 | done 2026-12-26: `nexus-distil effect` signs `nexus-distil-effect-v1`, `audit --effect` recomputes it, and the README of a shared adapter shows it ([how](../commands/nexus-distil.md#before-and-after); gate [`dst_effect_real.sh`](../commands/dst-effect-real.md)). Run by hand; `distil-auto` does not start benchmarks yet |
| DST-9 | engine | Exchange of records between machines without a gateway | 4, NBS-34 | done 2026-12-26: swarm request types 52 and 53, switch `share_distil` (off), only records of believed signers are taken, status in the desktop card ([page](../features/training-record-swarm.md)). It moves records. A LoRA job for a stranger still goes over a gateway's training board. Not tried between two networks yet |
| DST-10 | P2P | Go verifier with shared vectors; gateway as optional relay; demand per task class from `climb_best.go` | 4 | done 2026-12-26: the Go verifier `VerifyDistilRecord` reads the records of this crate (shared vectors, 2026-12-22); the training board of the gateway, off by default, passes signed ledger records on, and `GET /v1/training/demand` says which task classes lack a good model (nexus-p2p-network, `docs/features/training-board.md`); `distil-auto` orders its lessons by it ([how](../commands/distil-auto.md#what-a-gateway-is-asked-for-most)) |
| DST-11 | P2P, IDE | Head witness; lineage view | 9 | done 2026-12-26: `p2pwitness` in nexus-p2p-network (`docs/commands/p2pwitness.md`) puts the newest record of each chain into the receipt log of a master as a SHA-256 and finds a chain that was written anew, also for a peer that joined later; the log of nexus-p2p-private takes it as it is. nexus-p2p-ide shows on a community adapter who taught it, who measured it again and which key signed that (`docs/features/community-panel.md`). Only lessons between models are shown, not LoRA jobs |
| DST-12 | engine | Study: chunk-aligned on-policy distillation across tokenizers; build only with a measured gain | 5 | done 2026-12-26, decision: not built ([study](../research/dst12-cross-tokenizer-distillation.md)). To look at again when `--text student` shows a proven gain with one vocabulary |
| DST-13 | all | Add `output-naming` to Llama 3.3 and 4 in every mirror of the licence table | 2 | done 2026-12-26: engine table (both licence texts read again) and the mirrors in nexus-p2p-network and nexus-p2p-private |
| DST-14 | engine, P2P | Answer check that compares the same held-out answers row by row and drops only on a clear loss, as the choice of the teacher does (4.1) | 5 | done 2026-12-22: `answers.rs`, `wins` and `losses` in results and checks, verdict `better` / `worse` / `no_clear_difference`, `nexus-distil answer-rows`, the same whole-number rule in the Go reader. The long lesson that shows whether answers improve is a PC check (section 13) |
| DST-15 | engine | Lessons that build on each other. Today every lesson starts from the plain student and a kept adapter stays switched off, so the 5 % size cap of one adapter is also the most a student can ever learn. A second lesson would start from the student with its kept adapters; the cap, the answer check and the lineage then have to count the whole chain, not the last step. Build only when a long lesson (DST-PC-1) shows a gain worth chaining | 5, 8, 14 | open |
| DST-16 | engine | Lessons that make answers better. The first kept lesson that public benchmarks judged (DST-8, 2026-12-26) lost 13 points at the taught skill, although its loss fell by 14 %: it learned the short wording of the rows (`--text reference`). Measure the same lesson with the teacher's own checked answers, then settle the default text, the held-out loss (today against the rows' own answers) and how many answers a lesson has to be checked on before it is kept | 4.1, 8, 14 | done 2027-01-02 ([numbers](../features/autonomous-distillation.md#measured)): 100 answers are checked by default, in blocks, and the loss is measured on the kind of text that is taught. No harm is seen with the student's own answers (48 to 49 of 100) or the teacher's right answers (48 to 48); the rows' short answers did harm (51 to 38). The default stays `teacher`. **No gain is shown**; whether a longer lesson brings one is DST-PC-2 |
| DST-17 | engine | A lesson that goes on after a restart. The long lesson was cut off twice (12 h slot, step 970 on 22 December and step 530 on 26 December, both by a restart of the PC) and started from zero each time | 5 | done 2026-12-26 for `nexus-runtime distil --checkpoint` and `dst_long_lesson.py --continue` ([how](../commands/distil.md#going-on-after-a-restart)): the same adapter bit for bit as without the cut. `distil-auto` and the lessons in the server use it too, so a lesson that the daily minutes end goes on the next day |
| LTS-1 | engine | `nexus-lora-job-v1` record with the data class and placement rule | 4 | done |
| LTS-2 | engine | Encrypted data hand-over to one provider key, deletion after the job | 1 | done 2026-12-22: `nexus-distil data-key`, `data-seal`, `data-open`, `data-wipe` ([feature page](../features/lora-data-handover.md)). Follow-ups, not blocking LTS-3: an outside review of the package format before the open network carries data that matters; a P-256 suite with the FIPS build of the library; the file and permission rules on Windows were checked on 2026-12-26 (LTS-PC-1, passed) |
| LTS-3 | engine | Provider mode: switch, caps, claim, train, return `.nxu` and receipt | 1, 2 | done 2026-12-26: `nexus-runtime lora-provider`, off by default ([feature page](../features/lora-training-service.md)). It works on folders; the network transport is LTS-6. Not offered yet: graphics cards, jobs with a teacher |
| LTS-4 | engine | Requester side: verify, own held-out check, accept or reject | 3 | done 2026-12-26: `nexus-distil claims` and `release` choose the provider by accepted earlier work and, when asked, by a proven benchmark score on its own hardware; `nexus-runtime lora-accept` measures and signs the verdict |
| LTS-5 | engine | Publish an accepted adapter to the community hub with fit grades and lineage. Before an adapter that was trained on `private` or `trusted` data is shared, say in plain words that training text can sometimes be read back out of an adapter and ask again (asked by the community hub thread, 2026-12-22) | 4, CSH | partial: `nexus-distil share` prepares the folder for `nexus-share pack` with the second yes ([how](../commands/nexus-distil.md#sharing-an-adapter)); the hub reads the result and the verdict of a job since 2026-12-27 ([how](../features/community-sharing-hub.md#4h-what-was-measured-signed-test-records-csh-28)); open: one step in the desktop (CSH-29) |
| LTS-6 | both | Provider advert, optional relay, credits on acceptance | 3 | done 2026-12-26: the engine writes the signed offer `nexus-lora-offer-v1` ([format](../files/distil-record-formats.md)); the board on the gateway (off by default), credits on acceptance and `p2pai train` are in nexus-p2p-network (`docs/features/training-board.md`) |
| LTS-7 | engine | Second-provider replay for a drawn share of jobs | 3, NT-16 | done 2026-12-26: `nexus-distil repeat` draws and signs the second job, `nexus-runtime lora-compare` measures the distance and signs `nexus-lora-replay-v1`; a disputed result counts for nobody and cannot be shared ([how](../features/lora-training-service.md#repeating-a-job)). Two really different machines were compared on 2026-12-26 (LTS-PC-2, passed: 0.30 % apart, limit 2 %) |
| LTS-8 | engine | Desktop: "Train on my machine / on machines I trust / on the network", with the data table of 6.2 in plain words | 3 | done 2026-12-26: the choice *Where to train* in Model Workshop › Train LoRA, jobs with offers, release and check through `/v1/nexus/training/orders` ([how](../features/lora-training-service.md#from-nexus-desktop)); `p2pai train carry` moves the files over a gateway |
| LTS-9 | engine | Study: confidential hardware with remote attestation for private data | 3 | done 2026-12-26, decision: not built ([study](../research/lts9-confidential-hardware.md)). Whoever can open the case can forge the statement with a device for a few hundred dollars; private data stays at home |

## 13. Tests

Hostile records (edited, reordered, forked, oversized, wrong domain), unequal run setups, reversed scores, exact threshold
values, licence table by row, data class against placement, shared vectors for Go, and a real run with two different models
where the student improves on held-out rows. Every run goes to `HistoryTest/`.

First real run (2026-12-22, [results](../features/autonomous-distillation.md#measured)): from signed GSM8K scores the step
chose Qwen2.5-1.5B as teacher of Qwen2.5-0.5B, trained 20 minutes on 4 CPU cores and dropped the adapter itself: the held-out
loss fell 15 %, the student's answers did not improve (11 of 20 right after, 12 before). All checks of the gate held. An
accuracy gain is not shown yet.

Second real run with the row-by-row answer check (4.1): the same lesson is kept, with the verdict `no_clear_difference`
(1 of 20 answers changed). Its adapter changes one weight matrix by 2.1 %, 43 % of the 5 % a lesson may have, after 60 steps.

**The long lesson (PC check DST-PC-1).** One question: does a lesson make the student answer more held-out questions right,
by more than chance explains? Fixed before the run:

| Setting | Value | Why |
|---|---|---|
| Models | Qwen2.5-0.5B-Instruct (student) and Qwen2.5-1.5B-Instruct (teacher), both Q4_K_M, pinned by SHA-256 | The pair the signed GSM8K scores proved (72 against 51 of 100) |
| Rows | `dst_rows_gsm8k.py --heldout 1100 --train 3000` (held-out file SHA-256 `b8090aef...4201b7`, training file `025a6203...b4f419`; the full values are on the [runner page](../commands/dst-long-lesson.md)) | Same bytes on every machine. 1,100 rows are written so that 1,000 are left if a few are longer than the trainer allows |
| Held-out questions answered | 1,000 | Shows a gain of 5 points in four of five runs while no more than 31 % of the answers change (4.1) |
| Pass rule | Adapter kept **and** answers `better` | The rule that chooses a teacher, applied to the student before and after |
| Steps and learning rate | 1,000 steps at learning rate 0.00005 | The pilot below: 300 steps at this rate change a weight matrix by 1.3 %. In proportion to the steps (the worst case) 1,000 steps end at 4.4 %, under the 5 % cap; growing as it did so far, between 2 and 3 % |
| The one allowed rerun | Only after `norm_too_large`: once more with the learning rate times 0.04 divided by the reported `largest_change`, rounded down to two digits. Nothing else changes | A lesson that ends at the size cap says nothing about answers. The rule is written before the run so that the rerun is not a second try at a better result |

A run that does not pass is a result too: with 1,000 questions, `no_clear_difference` means that a gain of 5 points or more
is unlikely for this lesson.

Pilot in the cloud (2026-12-22, [results](../features/autonomous-distillation.md#measured)): 300 steps at learning rate
0.00005 with the same two models, pass rule "kept", fixed beforehand. Kept; held-out loss 14 % lower; largest change of a
weight matrix 1.3 %; 13 of 20 answers right after and 12 before (3 gained, 2 lost), `no_clear_difference`; 70.5 minutes on
4 CPU cores, memory peak 12.1 GiB. From its speeds the long lesson takes about 11 hours on that machine (teacher 1.9, training
1.4, held-out loss 0.7, the two answer rounds about 6.8); the PC has three times the cores. The exact PC steps are in
the project file `pc-pass/distillation-long-lesson-pc-steps.md`; the coordinator schedules the run.

DST-PC-1 has no result. Restarts of the PC cut it off twice, at step 970 on 22 December and at step 530 on 26 December, and it
is not run again: it teaches the kind of text (`--text reference`) that made the pilot's student worse (below, DST-8). A later
long lesson, DST-PC-2, continues after a restart (DST-17). The trials of row DST-16 saw no harm with either text; it takes
`--text student`, because the small model writes its answers faster than the teacher. Fixed beforehand: 1,000
steps at learning rate 0.00005, 1,000 held-out questions, pass rule `--need better`. The steps are in the project file
`pc-pass/distillation-long-lesson-2-pc-steps.md`; the coordinator schedules the run.

PC check LTS-PC-1 (minutes, CPU only): `cargo test --locked -p nexus-distil` on the owner's Windows PC. The cloud cannot show
that the owner-only key and data files, the rename of the part file and the refused links of the data hand-over (LTS-2) work
the same way on Windows. Done 2026-12-26: 74 passed, 0 failed (`HistoryTest/runs/2026-12-26_134000Z_distil_fcc3447`).

First real run of the LoRA service (2026-12-26, [results](../features/lora-training-service.md#8-measured)): a small model, 160
rows, 40 steps on 4 processor cores. The provider trained 5 minutes; the requester's own check on rows the provider never saw
took 8 minutes and showed the loss 29 % lower and the answers unchanged within chance (15 of 24 before, 13 after). The
refusals held. An accuracy gain is not shown by this run either.

What benchmarks say about the kept pilot lesson (DST-8, 2026-12-26, [numbers](../features/autonomous-distillation.md#measured)):
GSM8K 51 of 100 right before and 38 after (6 gained, 19 lost: `worse`), BIG-Bench Hard 26 and 26. The lesson had lowered the
held-out loss by 14 %, and its own 20 answers had gone from 12 to 13. What follows from it is row DST-16.

**LTS-PC-2, the same training on two different machines (LTS-7).** The 40-step training of the feature page
([section "Repeating a job"](../features/lora-training-service.md#repeating-a-job)) runs on the owner's Windows PC as well, and
the two adapters are compared. It passes when they are at most 2 % apart in every matrix; the number itself goes into the
table there. About five minutes on the processor, no graphics card. Done 2026-12-26: passed, 0.30 % in the matrix where they
differ most and 0.05 % over all 168 (`HistoryTest/runs/2026-12-26_195500Z_lora-service_e6627d6`). `nexus-distil` passes there
too at the same commit (106 passed, 0 failed, `HistoryTest/runs/2026-12-26_194500Z_distil_e6627d6`).

Other PC checks later: 1.5B to 7B teachers on the owner's Windows PC; a two-machine LoRA job; GPU runs under the display rule.

## 14. Known limits

- 300 items with two agreeing producers mean most models cannot be paired by the network yet. Benchmarks have to come first.
- A short lesson on a CPU lowers the loss and leaves the answers where they were. Lessons that change answers take hours on a
  CPU; a 0.5B student with a 1.5B teacher needs 9 to 13 GB of memory.
- Kept is not proven better. With few checked answers nearly every lesson ends as `no_clear_difference`; showing a gain of
  5 points takes about 500 to 1,100 held-out questions (4.1).
- A lesson may change no weight matrix by more than 5 %. How much a student can learn under that cap is not measured yet.
- Lessons do not build on each other: each starts from the plain student and a kept adapter stays switched off, so the cap
  of one adapter is also the most a student can learn today (DST-15).
- Small students forget; the second axis check sees some of it, not all.
- Paired items need the same data version, so a benchmark update resets the evidence.
- The papers cited in 3.4, 4 and 6.2 are their authors' own results and were not reproduced here.
