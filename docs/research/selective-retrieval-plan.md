# Research plan: smarter selective retrieval for sliced sweeps

*Written 2026-11-30 for the owner's request to "include plans to come up with better optimized dataset sweeping
mechanisms utilizing Mamba technology or other existing advanced data retrieval mechanisms ... able to selectively
pull and know where to pull from based on prompts". Companion to the [sweep modes feature](../features/sweep-modes.md)
and the task list in [`roadmap/SWEEP-MODES-ROADMAP.md`](../roadmap/SWEEP-MODES-ROADMAP.md) (`SWP-*` ids). Every
claim about a published method cites its paper; every claim about NEXUS names the file that implements it or says
that nothing does yet.*

## 1. The question

A sweep visits slices (pieces of a document, a codebase, a `.nxdataset`, or of model weights) in cycles. Visiting
every slice for every prompt is the "full audit" sweep: thorough, and as slow as a one-shot run over everything.
The efficiency question is: **for a given prompt, which slices should be pulled first, and when is it safe to stop
pulling?** That splits into three problems, each with established research:

| Problem | Data slices (text, code, datasets) | Weight slices (layers, experts) |
|---|---|---|
| Predict where to look | Retrieval / ranking (BM25, dense retrievers, late interaction, hierarchical indexes) | Expert-routing prediction and prefetch (MoE offloading) |
| Decide when to stop | Grounded-answer checks, self-consistency, adaptive retrieval | Early exit with calibrated confidence |
| Carry state between cycles | Running notes (chain-of-agents), recurrent summaries, SSM state | KV cache / SSM state handoff between layers |

What NEXUS has today (2026-11-30):

- `crates/nexus-runtime/src/sweep_exec.rs` (sweep modes, this plan's step 1): a real model answers over data slices
  in cycles, with BM25 ranking, a grounded stopping rule and carried notes.
- `crates/nexus-runtime/src/engine.rs`: native forward pass, including Mamba/SSM layers (Granite 4 hybrid, MA-25 in
  [the mock audit](../qa/mock-audit-2026-11-29.md)) and MoE with top-k routing.
- `crates/nexus-ollama/src/big_model.rs`: sliced, budgeted loading of 600B-class weights, no forward pass.
- `crates/nexus-runtime/src/fourth_mode.rs`: `ProgressiveModelCycler` and the slice governor plan slice indexes from
  parameter counts only. Its "SSM recurrent state" is a 64-float decay of a scalar signal, not a model state; it
  is bookkeeping, not retrieval (see MA-36).

## 2. Predicting where to look (data slices)

### 2.1 Lexical ranking — shipped first

**Okapi BM25** (Robertson and Zaragoza, *The Probabilistic Relevance Framework: BM25 and Beyond*, Foundations and
Trends in IR 3(4), 2009) scores each slice by term frequency, inverse document frequency and length normalisation.
It needs no model, no training and no new dependency, it is fast on CPU, and it remains a strong baseline that dense
retrievers are still compared against. `sweep_exec.rs` ranks slices with BM25 (k1 = 1.2, b = 0.75) when
`order = ranked`, so "sweep till answered" usually stops in the first cycle when the answer is lexically close to
the question.

Weakness: vocabulary mismatch ("car" vs "automobile") and questions whose answer shares no words with the question.

### 2.2 Query expansion with the model itself

**HyDE** (Gao et al., *Precise Zero-Shot Dense Retrieval without Relevance Labels*, ACL 2023,
[arXiv:2212.10496](https://arxiv.org/abs/2212.10496)) asks the model to write a hypothetical answer and retrieves
with that instead of the question. In a sweep this is cheap: cycle 0 can generate a short hypothetical answer, and
its terms are added to the BM25 query (`SWP-R2`). It fixes much of the vocabulary mismatch without any embedding
model.

### 2.3 Dense and late-interaction retrievers

- **ColBERT** (Khattab and Zaharia, SIGIR 2020, [arXiv:2004.12832](https://arxiv.org/abs/2004.12832)) keeps one
  vector per token and scores with MaxSim; it is more accurate than single-vector retrieval and can be indexed
  offline per slice.
- **Mamba Retriever** (Zhang et al., 2024, [arXiv:2408.08066](https://arxiv.org/abs/2408.08066)) uses a Mamba
  encoder as a dense retriever and reports effectiveness comparable to or better than Transformer retrievers of the
  same size, with linear-time encoding of long passages, which matters for long code files.

NEXUS dependency: the runtime refuses embedding models today (MA-33/MA-34). A native embedding forward
(`forward_embeddings_block`, being added by the "Build full native NEXUS runtime" thread) is the prerequisite for
`SWP-R3` (dense slice index stored next to a `.nxdataset`). Plan: index each slice once (vectors + SHA-256 of the
slice text), rank by cosine, and fuse with BM25 by reciprocal-rank fusion so neither signal is lost.

### 2.4 Hierarchical indexes for very large corpora

**RAPTOR** (Sarthi et al., ICLR 2024, [arXiv:2401.18059](https://arxiv.org/abs/2401.18059)) clusters chunks,
summarises each cluster recursively and retrieves from the tree, which helps questions that need a whole-document
view. For sweeps this maps to a two-level sweep (`SWP-R4`): sweep cluster summaries first, then descend only into
the clusters the model marks relevant. Cost: one summarisation pass per corpus, cached by content hash.

### 2.5 Where Mamba / state-space models fit

**Mamba** (Gu and Dao, 2023, [arXiv:2312.00752](https://arxiv.org/abs/2312.00752)) is a selective state-space model:
its state transition depends on the input, so it can choose what to remember, and inference costs O(1) memory per
token regardless of how much has been read. **Mamba-2** (Dao and Gu, ICML 2024,
[arXiv:2405.21060](https://arxiv.org/abs/2405.21060)) shows the state-space / attention duality and makes training
faster. Three honest ways to use this in sweeps:

1. **Streaming reader with a fixed-size state** (`SWP-R5`). Feed slices through a Mamba (or hybrid) model one after
   another and keep only its recurrent state between cycles. The incremental sweep then resumes from the state
   instead of re-reading earlier slices: per-cycle cost stays constant. NEXUS already runs Mamba-2 layers natively
   (Granite 4 hybrid); what is missing is exporting and re-importing a session's SSM state, and a size bound on it.
   Caveat: a fixed-size state is lossy; exact recall of a detail read many slices ago is weaker than with
   attention, so the stopping rule (section 3) must still check evidence against the stored slice text.
2. **Mamba as the retriever** (section 2.3): linear-time encoding of long slices for a dense index.
3. **Not** a magic router over weights: an SSM state does not tell you which weight slice holds a fact. Any plan
   that says "Mamba picks the weight slices" needs its own evidence; it is listed as a falsifiable experiment
   (`EXP-SWP-05`), not as a feature.

### 2.6 Retrieval inside the attention itself

- **Landmark Attention** (Mohtashami and Jaggi, NeurIPS 2023, [arXiv:2305.16300](https://arxiv.org/abs/2305.16300))
  adds a landmark token per block and lets attention pick which blocks to load.
- **Memorizing Transformers** (Wu et al., ICLR 2022, [arXiv:2203.08913](https://arxiv.org/abs/2203.08913)) look up
  the k nearest past (key, value) pairs from an external memory.
- **Quest** (Tang et al., ICML 2024, [arXiv:2406.10774](https://arxiv.org/abs/2406.10774)) keeps min/max key
  statistics per KV page and loads only the pages whose upper-bound score is high for the current query, without
  retraining.

Quest is the closest fit for NEXUS: the runtime already has paged KV (`paged_kv.rs`, 16-token pages). Per-page
key bounds plus top-k page selection is `SWP-R6`; it would make a long sweep context cheaper per decoded token
without changing which slices are read. It belongs to the native runtime and is coordinated with that thread.

## 3. Deciding when to stop

### 3.1 Grounded answers — shipped first

**ALCE** (Gao et al., EMNLP 2023, [arXiv:2305.14627](https://arxiv.org/abs/2305.14627)) measures whether generated
statements are supported by cited passages. `sweep_exec.rs` uses the cheap, checkable part of that idea as its stop
rule: an answer only stops the sweep when it comes with an evidence quote that appears verbatim (after whitespace
and case normalisation) in a slice shown in that cycle. A quote the model invented cannot stop the sweep. This is
"grounded", not "proven correct": a real quote can still be misread. The optional confirm pass reduces that risk.

### 3.2 Agreement across samples

**Self-consistency** (Wang et al., ICLR 2023, [arXiv:2203.11171](https://arxiv.org/abs/2203.11171)) samples
several reasoning paths and takes the majority answer. The `confirm` option is a minimal, deterministic version:
re-ask using only the evidence slice and require the same normalised answer. A sampled k-way vote is `SWP-R7`.

### 3.3 Deciding whether to retrieve at all

- **Self-RAG** (Asai et al., ICLR 2024, [arXiv:2310.11511](https://arxiv.org/abs/2310.11511)) trains the model to
  emit reflection tokens that say when to retrieve and whether a passage supports the output.
- **FLARE** (Jiang et al., EMNLP 2023, [arXiv:2305.06983](https://arxiv.org/abs/2305.06983)) retrieves again when
  the next sentence has low-confidence tokens, using the tentative sentence as the query.
- **Adaptive-RAG** (Jeong et al., NAACL 2024, [arXiv:2403.14403](https://arxiv.org/abs/2403.14403)) routes each
  question to no retrieval, single-step or multi-step retrieval with a small complexity classifier.

For NEXUS: FLARE's signal needs token log-probabilities, which `GenerationResult` does not expose yet (`SWP-R8`:
add per-token log-probs to the native session; then "sweep till answered" can also require a confidence floor).
An Adaptive-RAG-style router picks the sweep mode automatically (`SWP-R9`: `mode = auto`).

### 3.4 Carrying partial answers across cycles

**Chain-of-Agents** (Zhang et al., NeurIPS 2024, [arXiv:2406.02818](https://arxiv.org/abs/2406.02818)) has worker
agents read chunks in sequence and pass a communication unit forward, then a manager answers; it beats both RAG and
full-context baselines on long-context tasks. `sweep_exec.rs` carries short `NOTE:` lines from each cycle into the
next (bounded), which is the same idea and lets two facts found in different cycles be combined.

## 4. Weight-slice sweeps (depends on the native runtime)

These change which **weights** run, not which data is read. They are planned only; none is built.

| Idea | Source | What NEXUS would need | Task |
|---|---|---|---|
| Early exit per token with calibrated confidence | **CALM**, Schuster et al., NeurIPS 2022, [arXiv:2207.07061](https://arxiv.org/abs/2207.07061) | Exit heads or a shared LM head usable at intermediate layers, and a calibrated threshold; untrained models degrade sharply if layers are skipped | `SWP-W1` |
| Early exit plus self-speculative verification | **LayerSkip**, Elhoushi et al., ACL 2024, [arXiv:2404.16710](https://arxiv.org/abs/2404.16710) | Models trained with layer dropout and early-exit loss (Meta ships some); the remaining layers verify the draft, so output is unchanged | `SWP-W2` |
| Per-token compute routing | **Mixture-of-Depths**, Raposo et al., 2024, [arXiv:2404.02258](https://arxiv.org/abs/2404.02258) | Only for models trained with MoD routers; inference must honour the router | `SWP-W3` |
| Expert offloading with an LRU cache and speculative expert loading | Eliseev and Mazur, 2023, [arXiv:2312.17238](https://arxiv.org/abs/2312.17238) | Sliced expert loading from `big_model.rs` joined to the native MoE forward; prefetch the next layer's likely experts | `SWP-W4` |
| Predict next-layer experts one layer ahead | **Pre-gated MoE**, Hwang et al., ISCA 2024, [arXiv:2308.12066](https://arxiv.org/abs/2308.12066) | A pre-gate (trained) or a heuristic: reuse the current layer's router output on the next layer's gate | `SWP-W5` |

Honesty rule for this table: skipping layers or experts of a model that was not trained for it changes its answers.
Any weight-slice mode must be measured against the full forward pass on the same prompts before it ships, and the
desktop must say when an answer came from a reduced pass.

## 5. Experiments (falsifiable)

Each experiment states a hypothesis that can fail, and is archived under `HistoryTest/` when run.

| Id | Hypothesis | Measure | Pass if |
|---|---|---|---|
| `EXP-SWP-01` | Ranked "sweep till answered" answers single-fact questions over a 50-slice corpus with fewer prefill tokens than the full sweep, at equal accuracy | accuracy, prefill tokens, wall time, cycles | accuracy within 2 points of full, prefill tokens at most 40% of full |
| `EXP-SWP-02` | The grounded stop rule rarely stops on a wrong answer | false-stop rate (stopped, answer wrong) | at most 5% on the planted-fact set |
| `EXP-SWP-03` | Carried notes let the sweep combine two facts from different cycles | two-hop accuracy with vs without notes | notes improve accuracy |
| `EXP-SWP-04` | HyDE expansion lowers cycles-to-answer when the question and answer share no words | mean cycles, paraphrased set | fewer cycles than plain BM25 |
| `EXP-SWP-05` | A Mamba hybrid's carried SSM state can replace re-reading earlier slices | accuracy and cost of state carry vs notes | equal accuracy, lower cost |
| `EXP-SWP-06` | Doubling schedule (1, 2, 4, ... slices per cycle) costs at most about twice the best fixed schedule when the answer position is unknown | prefill tokens vs oracle | at most 2.2x the oracle |

## 6. Order of work

1. Shipped with this plan: BM25 ranking, grounded stop, notes, doubling schedule, confirm pass (data slices).
2. Per-token log-probs in the native session (`SWP-R8`), then a confidence floor for the stop rule.
3. HyDE expansion (`SWP-R2`) — no new model needed.
4. Native embeddings, then a dense slice index fused with BM25 (`SWP-R3`).
5. SSM state export/import for incremental sweeps on Mamba hybrids (`SWP-R5`).
6. Quest-style KV page selection (`SWP-R6`), with the native runtime thread.
7. Weight-slice modes (`SWP-W1`..`W5`), each behind a measured quality gate.

## 7. Security notes for the plan

Retrieved slices are untrusted text that goes into a prompt: a slice can contain instructions aimed at the model
(prompt injection, OWASP LLM01). The sweep prompt marks slices as data, the stop rule only trusts what it can check
(the verbatim quote), and the runtime's content gate still checks prompt and output. Indexes and saved sweep states
are bound to the SHA-256 of the slice set so a resumed sweep cannot silently run against different data
(CWE-345, NIST SI-7). All sizes are bounded (CWE-400, CWE-770).
