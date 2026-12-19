# Names for building models from other models: merge, fuse, grow and training (`MBT-*`)

Plan only, 2026-12-13. Thread "Plan names for merge, fuse and grow", from the owner's note of 2026-12-13 07:07Z in the
thread "Design the new database LLM architecture". **No code, route, CLI flag or file is renamed by this page.** It
records what each feature really does today, where the current names overlap, the naming scheme NEXUS should move to,
and the rows (`MBT-*`) that would carry out any rename later, each with aliases so nothing that works today breaks.

Owner's point, in short: merge, fuse and grow are all ways of "training from existing models", the new database LLM
architecture should support all of them natively for every model type, and the terms need careful thought because
they will get confusing. This page answers three questions:

1. How does each feature work, and in what sense is it "training from existing models"? (sections 1 and 2)
2. Where do the current names overlap or mislead? (section 3)
3. What should the names be, and how do we get there safely? (sections 4 to 7)

Judged on the owner's triangle (standing rule 2026-12-13 06:10Z): **speed** (how fast a person finds and runs the right
thing, and how fast the operation is), **accuracy** (the name says truthfully what the result is, including whether it
is trained), **usage** (tokens, clicks, resources, and the cost of migrating).

---

## 1. Inventory: every "make a model from other models" feature in NEXUS today

Surveyed on `main` at `75f6a440` (nexus-engine) and `cd4f4f7` (nexus-database), 2026-12-13.

| # | Today's name (UI / CLI / route) | Code | What it really does | Params change? | Needs data / gradients? | Same architecture required? |
|---|---|---|---|---|---|---|
| 1 | **Merge** (Workshop step "Merge", `POST /v1/nexus/jobs/merge`) | `merge_native.rs`, plus the mergekit path in `merge_backend.rs` | Blends 2 (or base + 2) same-shape safetensors checkpoints: linear, SLERP, TIES, DARE | No | No | Yes |
| 2 | **Fuse** (Workshop step "Fuse", `POST /v1/nexus/jobs/fuse`) | `fuse_native.rs` | The same arithmetic as Merge for 2..8 models, each with a weight; GGUF and sharded safetensors in. With two models it calls `merge_native::merge_tensor` and is byte-identical to Merge | No | No | Yes |
| 3 | **Slice fuse** (`nexus-ollama slice-fuse`, `POST /v1/nexus/tasks/slice-fuse`, Workshop "Big models", card subtitle "Slice, load and merge") | `nexus-ollama/src/big_model.rs` `fuse_shard_sets` | Streams a linear / SLERP merge of two GGUF shard sets one tensor at a time, for models bigger than RAM (600B+) | No | No | Yes |
| 4 | **LoRA merge** / adapter merge (`NativeWork::LoraMerge`, `POST /v1/nexus/adapters/merge`, `UNX-CMP-13`) | `lora_native.rs`, `unx_routes.rs` | Adds a trained low-rank adapter into the base weights permanently (`W + (alpha/r) B A`) | No | No (the adapter was trained earlier) | Yes (adapter made for that base) |
| 5 | **Grow** (Workshop "Grow", `nexus-runtime grow`, `POST /v1/nexus/jobs/grow`) | `grow_native.rs`, `grow_nxm.rs` | Makes a **bigger** model: `depth` (stack layer ranges, SOLAR-style), `widen` (concatenate FFN neurons, Net2Net), `moe` (FFNs of several models become experts plus a router, sparse up-cycling) | **Yes, up** | No | Same width / family |
| 6 | **Grow** (fourth mode, `/v1/nexus/grow/determined-size`, `/v1/nexus/distributed/grow`) | `fourth_mode_domains.rs`, under `growth_limits.rs` | Sweep expansion / distributed growth sized to a target | Yes, up | No | Yes |
| 7 | **Growth plane** (`/v1/nexus/growth/consolidate`, `mitosis`, `apoptosis`, `unlearn`, ...) | `xiv_growth.rs`, `fourth_mode_growth.rs` | NEXUS's own micro-cell layer **trains itself** on verified rows; a cell that keeps failing splits into two (mitosis), weak cells are removed (apoptosis), lineage can be unlearned | Yes, up or down | **Yes** (self-training) | n/a (own cells) |
| 8 | **Train LoRA** (Workshop, `nexus-runtime train-lora`, `POST /v1/nexus/jobs/lora-train`) | `lora_train.rs`, `lora_job.rs` | Gradient training of a low-rank adapter on the person's examples. The card subtitle says "**Teach** a .nexus model" | Adds a small adapter | **Yes** | n/a |
| 9 | **Train / fine-tune** (`NativeWork::Train`, `FineTune`) | `train_native.rs` | CPU full or LoRA fine-tune | No | **Yes** | n/a |
| 10 | **Passive training**, **network training** (`/v1/nexus/training/passive`, `/v1/nexus/network/training`) | `passive_train.rs`, `network_training.rs` | Background and opt-in peer training under growth limits; results are signed `.nxu` updates | Adapter-sized | **Yes** | n/a |
| 11 | **Aggregate** / "combine updates" (Workshop "Updates (.nxu)", `update aggregate`) | `aggregate_job.rs`, `swarm_train_agg.rs` | Robust averaging of several peers' `.nxu` updates into one (federated averaging) | No | No (updates were trained) | Same base |
| 12 | **State merge** (`POST /v1/nexus/state/merge`) | `server.rs` `handle_v1_nexus_state_merge` | Fisher-weighted merge of two state commits | No | No | Yes |
| 13 | **Carve** and **merge-delta** (`/v1/nexus/models/carve`, `/v1/nexus/models/merge-delta`, CAP-522/523) | `fourth_mode_api.rs` | Carve: cut a smaller model out of a parent. Merge-delta: write the cells a carved model changed back into its parent | Down / none | No | Yes |
| 14 | **Assimilation** / grafting / harvesting (fourth mode Domain V, CAP-161..200; `POST /v1/nexus/harvest/teacher`, CAP-535) | `fourth_mode_assimilation.rs`, `xiv_growth.rs` | Converts tensors between families, grafts parts, and has a teacher model answer probes whose verified answers train student cells (**distillation**) | Varies | Teacher harvest: **yes** | No (cross-family) |
| 15 | **Connector training** (`connector_native.rs`) | | Trains a projector / adapter between two models' feature spaces (e.g. a vision encoder into an LLM) | Adds a connector | **Yes** | No (bridges two families) |
| 16 | **Compose .nxm v2.1** (Workshop "Compose .nxm v2.1 Bundle", `nexus-ollama composite-create/add/replace/...`) | `nexus-ollama` `composite_v21` | Puts different models (backbone, projector, LoRA, tokenizer, a grown GGUF, any family) into one container **without changing any weights**: NEXUS's heterogeneous / "polyglot" model | No | No | **No** (the point is mixing) |
| 17 | **Convert** (Workshop "Convert", convert job) | `nexus-ir`, quant-convert | Changes the format (GGUF / safetensors / Ollama -> `.nexus` / `.nxm`), optionally quantises | No | No | n/a |
| 18 | **Teach / forget** (catdb, NXDB `store teach`) | `nexus-catdb`, nexus-database `store_edit.rs` | Writes or removes a document in a database store; no weights change; bit-exact and instant | n/a (store grows) | No gradients | n/a |

Lineage today: `native_work.rs` records the parent relation as `"merge"` for Merge, Fuse, LoRA merge **and Grow**;
`"adapter"` for fine-tune, LoRA train and Aggregate; `"finetune"` for Train. The modification record
(`modification_record.rs`) has `fine-tune | adapter | quantized | merge | distilled | converted`. These follow the
Hugging Face `base_model_relation` values (`adapter`, `merge`, `quantized`, `finetune`).

## 2. How each family works, and in what sense it is "training from existing models"

The owner's framing is right in spirit and needs one honest split. Every feature above **reuses what other models
already learned** instead of learning from scratch. That is the shared idea, and it is why they belong together. But
only some of them **train** (run gradient steps on data). The others **build**: they do arithmetic on weights that
were trained before, in seconds to hours, with no data. The result of a build is exactly as good as the arithmetic,
and for new capacity (grown layers, mixed experts, a new router) that means **untrained** until something trains it
(`model-growth.md` section 1 already says this, and the measured runs agree: copies stay within 1 % perplexity of the
parent, mixed experts land between parents, stacked layers are clearly worse until trained; unrelated parents with
weight cosine about 0.5 gave 0 / 8 answers on the PC, which is why the kinship check exists).

```mermaid
flowchart LR
  subgraph BUILD["Build from existing models (instant, no data)"]
    M[Merge: same shape, same size, blend weights]
    G[Grow: same family, bigger: stack / widen / experts]
    B[Bundle: different models side by side in one .nxm, no weights changed]
    A[Bake: put a trained adapter into the base]
    C[Carve: cut a smaller model out]
  end
  subgraph TRAIN["Train from existing models (needs data or a teacher)"]
    T[Train: LoRA / fine-tune / passive / network]
    D[Distil: a teacher model's answers train a student]
    F[Fuse: knowledge of DIFFERENT model families into one, by distillation or trained bridges]
    H[Heal: short training after a build to recover quality]
    S[Self-train: the model trains itself and may grow its own cells]
  end
  M --> H
  G --> H
  B --> F
  H --> R[(Result + lineage record)]
  T --> R
  D --> R
  F --> R
  S --> R
```

| Question | Build | Train |
|---|---|---|
| What goes in | trained models | trained models **plus** data or a teacher |
| Time | seconds to hours, bound by disk reads | minutes to days, bound by compute |
| Quality of new capacity | none until trained (copies preserve, mixes approximate) | learned |
| Reversible | yes (inputs untouched; output is a new file) | yes (adapters, `.nxu`, new generation) |
| Deterministic | yes, byte-identical repeats (UNX-QA-11) | only with fixed seeds |

So the plain description the owner asked for is:

* **Merge** = "average what several versions of the same model learned". Same size, instant. Works when the models
  share a parent (fine-tunes of one base). It is a cheap stand-in for multi-task training.
* **Grow** = "make room for more knowledge by copying what is already there". Bigger, instant, and the starting point
  for training the new room. It is the first step of growth training in the literature (Du et al. 2024, *Stacking Your
  Transformers*, NeurIPS 2024: growing a small trained model then continuing training reaches a loss target faster than
  training the big one from scratch).
* **Fuse** (in the research sense, see section 3.2) = "teach one model what several *different* models know". Needs
  training (distillation), because different families do not share a weight space.
* **Bundle** = "keep several different models side by side and route between them". No training, nothing blended.
  This is the heterogeneous / polyglot `.nxm`.
* **Train / distil / heal / self-train** = actual learning, from data, from a teacher, after a build, or by the model
  itself.

"Training from existing models" is therefore a good **umbrella for the whole area** and a misleading **label on any
single build step**, because a person who clicks "train" expects a trained result.

## 3. Where the current names overlap or confuse

### 3.1 Four names for one operation

Merge (2 models), Fuse (2..8 models), Slice fuse (2 big models, streamed), State merge (Fisher, state commits) are all
**the same thing**: blending same-shape weights. A person in the Workshop sees "Merge" and "Fuse" side by side and
cannot tell from the names that the only difference is the model count (the subtitles say so, the titles do not).
`fuse_native.rs` even delegates to the merger for two models, and the lineage writes `merge` for both.

### 3.2 "Fuse" means the opposite in the research literature and in NEXUS's own earlier spec

* In NEXUS code today, **fuse = same-architecture weight blending**.
* In the research literature, **fusion** means combining models of **different** architectures, usually by
  distillation of their output distributions into one target: FuseLLM (Wan et al., *Knowledge Fusion of Large Language
  Models*, ICLR 2024, arXiv 2401.10491), FuseChat (arXiv 2402.16107), ProFuser (arXiv 2408.04998). Those papers contrast
  fusion with merging precisely because merging needs the same architecture.
* NEXUS's own track-2 spec (`docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md` section 7)
  used the research meaning: Tier 1 `pack` (heterogeneous, weights unchanged), Tier 2 `merge` ("homogeneous merging",
  same architecture), Tier 3 `fuse` ("cross-architecture fusion": SSM + attention grafting, LLM-to-diffusion bridges,
  dense-to-MoE). The code later used "fuse" for Tier 2.

This is the biggest confusion, and it matters for the owner's goal: the homogeneous / heterogeneous split is exactly
what the database LLM must support, and today the word for "heterogeneous" is spent on a homogeneous operation.

### 3.3 "Grow" means two different things

* Workshop / CLI / `jobs/grow`: **instant structural growth** from existing models (build, no data).
* Fourth-mode growth plane (`/v1/nexus/growth/*`): **self-training** micro-cells that split and prune themselves.

The owner already flagged this ("we have the abilities to enable self training and allowing it to grow itself"). Both
are "growth" in the literature, but one is a build step and the other is a training loop.

### 3.4 "Teach" means two different things

* catdb / NXDB `teach`: write a document into a database store (no gradients, instant, bit-exact undo with `forget`).
* Workshop "Train LoRA" card: "**Teach** a .nexus model from your own examples" (gradient training).

For the database LLM this overlap will get worse, because a database model can "learn" either way.

### 3.5 "Compose" means two different things

* Workshop "Compose .nxm v2.1 Bundle": put components in a container.
* NXDB `compose`: build the context for one question from routed partitions.

### 3.6 Lineage loses the difference

Grow records relation `merge`. A grown 603B model and an averaged 7B model look the same in the production record,
the licence page and the provenance view. Distillation (`distilled`) exists in the modification record but no build
path writes it; teacher harvest and connector training record `adapter` / `extracted`.

### 3.7 "Merge" also names unrelated things

`/v1/nexus/models/merge-delta` (write a carved model's changes back), `NativeWork::LoraMerge` (bake an adapter),
answer merging in sliced retrieval ("splits the slices and merges the answers"). These are fine as plain English but
should not be listed as model-merge methods.

## 4. Options considered

| Option | Idea | Speed (find + run) | Accuracy (name tells the truth) | Usage (migration cost, clicks) | Verdict |
|---|---|---|---|---|---|
| A. Keep every name | Document only | Same as today | Poor: 3.1 to 3.6 stay | Zero | Rejected: the owner asked for clarity before the database LLM adds a third meaning |
| B. One verb "Train from existing models" for everything | Merge, fuse, grow all become modes of "train" | Fast to find (one place) | **Poor**: a merged or grown model is not trained, and the project's honesty rule (`model-growth.md`: "always say grown capacity is untrained") would be broken on the label | Big rename | Rejected as a per-feature label; **kept as the umbrella heading** |
| C. Research-aligned verbs, two lanes (recommended) | Umbrella "Build and train from existing models", lane **Build** (merge, grow, bundle, bake, carve) and lane **Train** (train, distil, fuse, heal, self-train); old names stay as aliases | Fast: the lane answers "instant or needs data" before the click; one Merge step instead of three | Good: each verb matches the literature and the lineage record | Moderate, spread over rows; aliases keep scripts and saved jobs working | **Recommended** |
| D. New coined brand words (e.g. "forge", "splice") | Fresh words with no baggage | Slow: nobody knows them | Neutral | Big | Rejected: adds words instead of removing confusion |

## 5. Recommended names

### 5.1 Umbrella

**"Build and train from existing models"**: the Workshop section heading, the docs section and the database-LLM plan
heading. Short form in menus: **"From existing models"**. This carries the owner's idea (everything reuses what other
models learned) without claiming that a build step trains.

### 5.2 The verbs

| Canonical verb | Lane | Meaning (one line a person sees) | Absorbs today's | Lineage relation (NEXUS) | HF `base_model_relation` on export |
|---|---|---|---|---|---|
| **Merge** | Build | Blend 2..8 versions of the **same** model into one of the same size. Methods: linear, SLERP (2 only), TIES, DARE, Fisher. "Streamed" when the models do not fit in memory | Merge, Fuse (today's), Slice fuse, State merge | `merge` | `merge` |
| **Grow** | Build | Make a **bigger** model of the same family by copying parts: Stack (depth), Widen (FFN), Experts (MoE up-cycling). New room is untrained until healed | Grow (Workshop / CLI / `jobs/grow`, determined-size, distributed grow) | `grow` (new) | `merge` |
| **Bundle** | Build | Keep **different** models (any family, format or modality) side by side in one `.nxm`, weights unchanged, with routing. This is the polyglot / heterogeneous model | Compose .nxm v2.1, `composite-*` | `bundled` (new, per component) | none (components keep their own) |
| **Bake** | Build | Put a trained adapter into the base permanently | LoRA merge, adapter merge | `merge` (as today) | `merge` |
| **Carve** / **Fold back** | Build | Cut a smaller model out of a parent / write its changes back | carve, merge-delta | `extracted` / `merge` | none |
| **Train** | Train | Learn from your examples (LoRA, fine-tune, passive, network) | Train LoRA, fine-tune, passive, network training | `adapter` / `finetune` (as today) | same |
| **Combine updates** | Train | Robustly average signed `.nxu` updates from several people (federated averaging) | Aggregate | `adapter` | `adapter` |
| **Distil** | Train | A teacher model's verified answers train a student | teacher harvest (CAP-535), future distillation jobs | `distilled` | `finetune` |
| **Fuse** (new meaning, after the transition in section 6) | Train | Teach one model what several **different** models know: multi-teacher distillation (FuseLLM style) or trained bridges between families (connectors, SSM + attention grafts, LLM to diffusion) | connector training, assimilation grafting, the old track-2 "Tier 3 fuse" | `fused` (new) | `finetune` |
| **Heal** | Train | Short training right after a Merge or Grow so the new parts work (router, stacked layers) | nothing yet (the track-2 spec called it `calibrate`) | `finetune` | `finetune` |
| **Self-train** | Train | The model trains itself on verified data and may grow or prune its own cells | fourth-mode growth plane (`/v1/nexus/growth/*`) | `self-trained` (new) | `finetune` |
| **Teach** / **Forget** | Database | Add or remove knowledge in a database store, instantly and exactly; no weights change | catdb / NXDB teach, forget | store edit log (as today) | none |

Rules that keep the scheme stable:

1. **Build verbs never say "train"; train verbs never run without data or a teacher.** A screen that runs a build
   offers "Heal next" instead of implying the result is trained.
2. **Same shape -> Merge. Same family, bigger -> Grow. Different families, unchanged -> Bundle. Different families,
   learned into one -> Fuse.** This is the homogeneous / heterogeneous split the owner asked for, in four words.
3. **"Teach" belongs to databases** (knowledge written to a store). Weight learning is "Train". The Train LoRA card
   subtitle changes from "Teach a .nexus model" to "Train a .nexus model".
4. **"Compose" belongs to NXDB context building**; the container operation is "Bundle".
5. **"Grow" alone is the build step.** The self-training loop is "Self-train"; when it adds cells, its report says
   "grew N cells", which stays true because growth is one step inside it.
6. **Every result says its lane** in the job report and lineage (`lane: build | train`), and every build that adds
   capacity says `untrained_capacity: true` until a Heal or Train run on it passes its gate.

### 5.3 Why "Fuse" is moved rather than dropped

Dropping "fuse" removes the confusion fastest, but the owner's database LLM needs a word for "combine different model
families by learning", and both the literature and NEXUS's own track-2 spec already use "fuse" for exactly that. Re-using
it with a transition period (section 6) costs one release of aliases; inventing a new word costs a new term every
person has to learn. Judged on the triangle: accuracy (matches the literature), speed (people who read papers find it),
usage (no new term). The one risk, an old script calling the old `jobs/fuse` and getting the new meaning, is removed by
never re-using the old identifiers: `jobs/fuse` stays a permanent alias of Merge, and the new operation gets its own route
id (`jobs/fusion`).

## 6. Migration rules (when any `MBT` row is built)

* **Aliases forever for machine names, one release for screen labels.** Routes, CLI subcommands, JSON fields, job
  kinds and `NativeWork` variants keep their old names as accepted aliases with no end date; reports add the canonical
  name next to the old one (`"kind": "fuse", "canonical": "merge"`). Screen labels switch at once with a one-release
  hint ("Merge (was Fuse)").
* **Never give an old identifier a new meaning.** `jobs/fuse`, `slice-fuse`, `NativeWork::Fuse` mean Merge forever.
* **Lineage: add, never rewrite.** New relations (`grow`, `fused`, `bundled`, `self-trained`) are added; old records
  stay as written (append-only provenance, NIST AU-9 / AU-10). Readers map old `merge` records that came from a grow
  job (job kind `grow` is in the record) to `grow` for display only.
* **Export stays HF-compatible.** Model cards written by NEXUS keep `base_model_relation` in the four HF values; the NEXUS
  relation goes in a NEXUS field.
* **Security does not change with a name.** Every alias goes through the same validation, caps, growth limits, kinship
  check, licence inheritance (D31) and management-token gate as the canonical route; the rename rows add tests that the
  alias and the canonical route refuse the same hostile inputs (CWE-20, CWE-306).
* **Docs first.** Each row updates the feature page, command page, `docs/CHANGELOG.md` and this page's row status.

## 7. Database LLM (NXDB): what it needs for each verb

The database LLM keeps knowledge and weights in partitions. Each verb above has a natural database form, which is why
the owner's "database models that can quickly be trained from existing models" works: most of it is a **build**, so it is
fast, and the training parts can run per partition.

| Verb | Database form | Why it is fast | Status in the NXDB plan (`nexus-database` `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`, read 2026-12-13) |
|---|---|---|---|
| Import / Convert | An existing model's weights become partitions (`nxdb gguf import`, TwIL-8B `.dbrt`) | Copy plus checksum | Built for GGUF import and TwIL |
| Merge | A merged layer is written as a new partition generation; parents stay as older generations, so undo is free | Per-partition, only changed partitions are rewritten | **Not in the plan** |
| Grow (Experts) | Each source model's FFN becomes an **expert partition**; the router reads only top-k experts per token, so a grown model costs disk, not RAM | Reuses NXDB-11 MoE placement | Placement (NXDB-11) only; **building experts from several models is not in the plan** |
| Bundle | Different model families as sibling partition groups with a routing table: the polyglot `.nxm` idea inside a store | No weights change | **Not in the plan** (NXDB-10 chose its own partition format instead of `.nxm`; no row for bundling families) |
| Fuse | A trained bridge partition (connector) between two families' partition groups | Only the small bridge trains | **Not in the plan** |
| Distil / Teach | A teacher's verified answers are written as knowledge partitions (teach) or train a student partition | Teach is instant and exact (NXDB-35) | Teach / forget built (NXDB-35/37); distil not in the plan |
| Heal / Train | Train only the partitions a build touched (router, new experts) | Bounded by the touched partitions | Consolidation loop NXDB-30 (episodic, not weights); **no weight-training row** |
| Self-train | Consolidation loop plus wear budget | Writes bounded by NXDB-25 | NXDB-30, not started |

Families the owner listed and the plan's family table (section 2.5) as read on 2026-12-13: dense, MoE, Mamba / SSM,
ternary, ONNX, graph, diffusion (image), audio, embeddings, decision models and agentic are there. **Vision-language
models, video generation and tool-capable models as a family are not named**, and the plan never mentions merge, fuse,
grow, bundling, `.nxm` composites / polyglot, or the dynamic sliced full-audit sweep as model-building inputs. These gaps
are passed to the thread "Design the new database LLM architecture", which owns that plan; rows `MBT-12`..`MBT-14` below
hold them for nexus-engine until that thread takes them.

**Update 2026-12-13 07:12Z.** That thread reports a new section 2.10 in the NXDB plan with rows under today's words:
`NXDB-47` "merge, fuse and grow with the store" (lineage records; grown or merged models kept by reference so unchanged
tensors are shared by partition root and only new parts are written), `NXDB-48` "self-training and self-growth" under
both growth caps, and `NXDB-49` "train from existing models" (working name: pick or merge per-category experts and
adapters from existing models, keep a teacher's checked answers as store pages, then one short training round). Mapped
to this page's names: `NXDB-47` = **Merge / Grow / Bundle with the store**, `NXDB-48` = **Self-train**, `NXDB-49` =
**Build and train from existing models** (its last step is **Heal**, its teacher step is **Distil** + **Teach**). The
table above is as read at `cd4f4f7`, before those rows.

## 8. Rows

All rows are **not started** unless a status says otherwise. Each rename row is gated on the migration rules in
section 6 and on the alias tests passing.

| Id | Item | Status | Done when |
|---|---|---|---|
| MBT-0 | This plan: inventory, overlaps, recommended names, migration rules, NXDB needs | **done 2026-12-13** | This page on main |
| MBT-1 | Workshop: one **Merge** step (2..8 models, method list incl. streamed for big models) replacing the separate Merge and Fuse steps; "Big models" keeps slicing and links to streamed Merge; label hint "Merge (was Fuse)" for one release | done 2026-12-16 (`ModelWorkshop.tsx` unified Merge step + Big models link) | Click-through: same jobs submitted as before; old saved Fuse settings open in Merge |
| MBT-2 | Workshop grouping: section heading "Build and train from existing models", two lanes Build (Merge, Grow, Bundle) and Train (Train, Combine updates, Passive), Heal shown as the next step after a build | done 2026-12-16 (`ModelWorkshop.tsx` heading, Build/Train lanes, Heal next-step hint) | Click-through; every step reachable in at most the same clicks as today |
| MBT-3 | Canonical route and CLI aliases: `jobs/merge` accepts 2..8 models; `jobs/fuse` and `slice-fuse` stay permanent aliases; reports carry `canonical`; `nexus-ollama slice-merge` alias for `slice-fuse` | done 2026-12-16 (`/v1/nexus/jobs/merge`, `/v1/nexus/jobs/fuse`, `/v1/nexus/tasks/slice-merge` alias in `server.rs`) | Alias and canonical routes return identical results and identical refusals (hostile-input test, CWE-20 / CWE-306) |
| MBT-4 | Lineage: add relations `grow`, `fused`, `bundled`, `self-trained`; Grow writes `grow` instead of `merge`; add `lane` and `untrained_capacity` to job reports; HF export keeps the four HF values | done 2026-12-16 (`NativeWork::Grow => "grow"` in `native_work.rs`; `hf_export_relation` in `production.rs`) | Unit tests on `native_work.rs` relation mapping; old records read unchanged |
| MBT-5 | Train LoRA card subtitle "Teach" -> "Train"; Compose card -> "Bundle .nxm" (CLI `composite-*` unchanged) | done 2026-12-16 (`ModelWorkshop.tsx` card title/tab/subtitle updated) | UI string test |
| MBT-6 | Fourth-mode growth plane named "Self-train" in docs and UI; `/v1/nexus/self-train/*` aliases for `/v1/nexus/growth/*` (old routes kept) | done 2026-12-16 (`/v1/nexus/self-train/*` aliases and management guards in `server.rs`) | Alias tests; docs updated |
| MBT-7 | **Heal** job: short LoRA or router training run right after a Grow or Merge, on a small set, with a before / after LiveCodeBench-style score (owner's main test method, 2026-12-12) | done 2026-12-16 (`run_heal_job` in `crates/nexus-runtime/src/heal_distil.rs`; `mbt7_heal_job_improves_grown_model_score_and_verifies_nxu` passed) | Measured: healed grown model scores above the unhealed one on the same set |
| MBT-8 | **Distil** job: teacher answers (CAP-535 harvest path) train a student adapter for any loaded native model, lineage `distilled` | done 2026-12-16 (`run_distil_job` in `crates/nexus-runtime/src/heal_distil.rs`; `mbt8_distil_job_improves_heldout_score_with_distilled_lineage` passed) | Measured score gain on a held-out set |
| MBT-9 | **Fuse** (new meaning) design: multi-teacher distillation across different families (FuseLLM style) and trained bridges (connectors) in one job kind `jobs/fusion`; study first, build only with a measured gain (accuracy counts, owner rule 2026-12-13) | not started (study) | Study page with a measured result on two different-family teachers |
| MBT-10 | Docs: `model-growth.md`, `native-production-backends.md` section 4a, `big-model-slicing.md`, `docs/commands/grow.md` point to this page and use the canonical verbs with old names in brackets | done 2026-12-16 | Docs review |
| MBT-11 | Glossary page `docs/features/building-from-existing-models.md`: one page that explains every verb with the lane table, for people and for the `nexus` CLI agent's help | done 2026-12-16 ([`docs/features/building-from-existing-models.md`](../features/building-from-existing-models.md)) | Linked from docs README and the Workshop help |
| MBT-12 | NXDB: Merge, Grow (experts from several models) and Bundle as partition-generation operations | **owned by nexus-database NXDB-47 / NXDB-49** (renamed to these verbs 2026-12-13 07:13Z) | Built and measured there |
| MBT-13 | NXDB family table: vision-language, video / image generation and tool-capable models | **owned by NXDB-41 (video and image generation), NXDB-42 (vision-language), NXDB-43 (tool-capable)** (2026-12-13) | Built and measured there |
| MBT-14 | NXDB: heterogeneous / polyglot bundles and sliced full-audit sweeps over bundled families | **owned by NXDB-44 (declared polyglot .nxm / .nexus), NXDB-45 (homogeneous and heterogeneous Bundle stores), NXDB-46 (sliced full-audit sweeps, each slice to its family executor)**; NXDB-48 = Self-train (2026-12-13) | Built and measured there |

## 9. How it is secure

This page changes no code. The rules that keep any later rename safe are in section 6: aliases share one validated code
path (no second, weaker route; CWE-20, NIST SI-10), management routes keep the token and cross-origin checks (CWE-306,
CWE-352), provenance stays append-only (NIST AU-9, AU-10), and licence inheritance (D31: a grown or merged model carries
the licence of every source) applies to every verb, including the new Fuse and Distil, so a restrictive teacher or donor
is never laundered through a new name (CWE-863, NIST AC-3). A name that says "trained" when nothing was trained is an
integrity problem for the person relying on it (CWE-345 spirit: the report must carry measured truth), which is why rule
5.2 (1) and `untrained_capacity` exist.

## 10. Sources

* Wan et al., *Knowledge Fusion of Large Language Models* (FuseLLM), ICLR 2024: <https://arxiv.org/abs/2401.10491>
* FuseChat: <https://arxiv.org/abs/2402.16107>; ProFuser: <https://arxiv.org/abs/2408.04998>
* Du et al., *Stacking Your Transformers: A Closer Look at Model Growth for Efficient LLM Pre-Training*, NeurIPS 2024:
  <https://arxiv.org/abs/2405.15319>
* Methods already cited in the code: SOLAR depth up-scaling (Kim et al. 2023), Net2Net (Chen et al. 2016), Sparse
  Upcycling (Komatsuzaki et al. 2023), TIES, DARE, SLERP (mergekit definitions).
* NEXUS sources read: `crates/nexus-runtime/src/{merge_native,fuse_native,grow_native,grow_nxm,native_work,xiv_growth,
  fourth_mode_growth,fourth_mode_assimilation,modification_record}.rs`, `crates/nexus-ollama/src/big_model.rs`,
  `claude-ui/src/views/ModelWorkshop.tsx`, `docs/features/{model-growth,native-production-backends,big-model-slicing}.md`,
  `docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md` section 7, nexus-database
  `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`.
