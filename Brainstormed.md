# NEXUS: living brainstorm and research backlog

This is a working idea notebook, not a list of implemented or proven features.
It captures ambitious directions, testable first steps, open questions and
possible failure modes. Add ideas as they arise; promote them to the roadmap only
after defining an experiment, resource budget and acceptance criteria. See the
[universal model design](docs/track2/universal-model-design.md) for the more
specific `.nexus` proposal and implementation boundaries. The [research
frontier](docs/track2/nexus-evidence-research-frontier.md) adds ten testable
ideas, overlooked product risks and an offline comparison prototype. The
[brain-inspired Nexus proposal](docs/track2/nexus-brain-desktop-continuous-learning.md)
adds optional desktop/RDP control, idle or anytime background learning, and
further cognitive research ideas with security boundaries and experiments. The
[Nexus-native model research plan](docs/track2/nexus-native-model-research.md)
explores what to train into the neural model itself, what must remain a trusted
host capability, and a controlled first adapter experiment. The [Nexus Pulse
frontier](docs/track2/nexus-native-frontier-architecture.md) extends this with
streaming model architecture, new trainable capabilities, data requirements
and a separate interruption and bounded-state experiment. The
[anti-degradation and repair plan](docs/track2/nexus-anti-degradation-and-repair.md)
explores duplicate floods, recursive contamination, failure-pattern memory,
controlled rollback and model-level retention research without promising perfect
truth or automatic improvement. The [relational reasoning frontier](docs/track2/nexus-relational-reasoning-frontier.md)
explores model-native entity binding, time, uncertainty and compositional skills
against simpler structured-ledger baselines. The [intent-to-outcome frontier](docs/track2/nexus-intent-to-outcome-frontier.md)
adds trainable requirement tracking, evidence checks and honest task-completion
reporting, with a controlled comparison against an ordinary checklist. The
[Fourth Model Mode & Next-Gen Container Format brainstorm](docs/track2/fourth-mode-and-nextgen-format-brainstorm.md)
evaluates a maintained `SafeTensors-NX` fork versus a purpose-built `.nxm` v2
cognitive container and outlines model-native capabilities beyond text generation.

## North star

Make capable models and agents more useful across a wider range of devices by
reducing unnecessary compute, memory movement, tool-context overhead and
repeated work, while measuring whether quality and reliability are preserved or
improved. Research should target small-device feasibility **without redefining
quality**: knowledge retention, correct tool use, security, multimodal fidelity
and task completion matter alongside tokens per second and cost.

**Evidence labels:** *existing* means code exists (not necessarily end-to-end
verified); *prototype* means a limited experiment; *proposed* means not built;
*research target* means not a guarantee. For each idea, record a baseline, inputs,
hardware, workload, quality floor, failure cases and actual resource numbers.
A toy result or a static plan alone is never a full-model result.

## 1. A small tool-using coordinator with a large specialist brain

**Idea — proposed:** A local 1B-class coordinator handles task planning, tool
selection, reading/writing permitted files, and verification. When it lacks
security-patching knowledge, it asks a larger model a focused question, such as
"identify the root cause and propose a minimal patch for this failing security
test." The larger model is an on-demand specialist, not an autonomous authority:
it returns suggestions, evidence and uncertainty for the coordinator to inspect.
The coordinator applies allowed changes, runs tests, checks security outcomes,
and decides whether it needs another bounded consultation before reporting to
the user. The result could look like a "dictionary and brain" for a smaller
agent, but a model's output is not automatically verified knowledge.

**Research target:** Use a selectively activated 600B-class model with an active
weight budget comparable to a 1B model per token, when architecture, routing and
quality permit. 1B/600B is about **0.167%** of stored parameters. Count required
shared weights, router, attention, embeddings and output head—not just selected
experts. Parameter counts alone are not comparable end-to-end FLOPs, latency,
RAM or power. Store and load requirements, cold reads, router cost, KV cache and
quality may prevent this target on a particular model/device. The project has
not demonstrated it.

**First controlled experiment — proposed:** Pick accessible, licensed small and
larger models and a public/synthetic security-patch benchmark. Compare (1) small
model alone, (2) small model with a dense larger specialist, (3) small model with
a native-MoE specialist, and (4) any learned-shard specialist that passes its
own quality gates. Use the same repository snapshot, tool permissions, prompt,
context budget and validation scripts for every arm. Measure patch correctness,
regression/security test outcomes, latency, tokens, specialist calls, peak RAM,
VRAM, disk reads, energy where measurable, and total cost. Include impossible or
ambiguous cases where the correct result is to stop and report uncertainty. No
real code modification or test execution should occur without appropriate user
permission and scoped tools.

## 2. One portable `.nexus`, four selectable modes

**Idea — proposed:** The fourth mode, `nexus-evidence`, is a new experimental
system architecture for a compatible model plus typed evidence, integrated
permissioned tools, verification and persistent workspaces. It can reuse one
of the three tensor paths below or a separately configured model adapter. It is
not a fourth weight encoding or an implemented product. The dedicated
[fourth-mode design](docs/track2/nexus-evidence-mode.md) covers optional image
input/generation, opt-in background knowledge ingestion and governed sharing,
including privacy limits, benchmarks and staged milestones.

The original three tensor approaches remain: A single model file should support (1) optimized,
source-preserving safetensors-backed execution, (2) safetensors-backed ternary
execution, and (3) the native ternary-hybrid execution approach. All should
share a model-associated expandable spatial-context graph and expose sparse
routing and chunk-loading interfaces where their declared capabilities support
it. The file contains both source-preserved and ternary representations; one
need not reside in memory while the other is running. A mutable sidecar may be
used during operation, but an explicit snapshot/export should package memory
into a single portable model file. A standard safetensors reader can inspect
standard tensors; it does not automatically implement Nexus routing, memory or
ternary execution.

**Prototype now:** A small safetensors container proof of concept stores a float
matrix, ternary components and graph JSON. The native v1 runtime branch has
experimental single-matrix row-sharding and conditional execution APIs; these
are not a three-mode full-model runner. `nexus-ir`'s existing domain-routing
percentages are illustrative, not trained-routing telemetry.

**Ideas to test:**
- Cluster compatible experts or FFN channels into individually addressable
  shards, keeping gate/up rows and down-projection columns consistent.
- Start with source MoE routers, then investigate calibration, distillation and
  structured sparse conversion for dense checkpoints. Measure active *whole
  model* weights and router/shared overhead, not just one matrix.
- Allow independent settings for total shard count, per-token selection budget,
  concurrently leased shards, and actual bytes; adapt plans only inside
  quality-validated boundaries. Load selected data before use, pin it through
  kernel completion, then drop or securely reuse it. One temporary buffer does
  not imply the OS evicted its page cache.
- Explore hierarchical, cheap-to-expensive routers, budget-aware fallback, cold
  storage prefetch hints, per-layer activation thresholds and speculative
  routing. Measure router overhead and mistakes; avoid assuming 3D coordinates
  alone identify where knowledge lives.
- Co-locate each FFN shard's gate/up rows with its matching down-projection
  columns in an explicitly indexed physical layout. Compare that to strided
  row-major reads: co-location may reduce I/O but adds storage, conversion work,
  quantization alignment constraints and compatibility tradeoffs. Keep a
  verifiable mapping to the preserved tensor representation.
- Explore confidence-based escalation: start with a small quality-validated
  shard budget, expand selected shards on a calibrated low-confidence signal,
  and rerun affected operations rather than pretending a partial result is full
  quality. Include escalation and router work in the total compute budget, and
  test calibration on unfamiliar domains and adversarial inputs.
- Train a compact router on captured activations from authorized calibration
  data, then export it with the exact shard layout and tokenizer/model identity.
  Evaluate on separate tasks and never treat router score magnitude alone as
  confidence. Track whether score recalibration, a dense fallback, or asking a
  larger specialist avoids errors—and include their full cost in comparisons.
- Compare source-preserved vs ternary variants using matched token IDs and
  held-out tasks. Automatic precision or sparse-mode changes must be opt-in,
  quality-gated, observable and reproducible.

## 3. Expandable context and model-associated memory

**Idea — proposed:** A spatial/vector/lexical graph stores conversations,
artifacts, concepts, relationships, successful tool traces and *failed* attempts
with provenance. A budgeted recall process retrieves relevant evidence into the
model's actual context window. Record contradictions, changes over time,
confidence, source identifiers and links to evidence instead of blindly turning
all past statements into facts. Spatial context memory is **separate** from the
weight-routing graph; sparse activation is not the source of extra context.

**Ideas to test:**
- A bounded working-memory view plus graph recall, with explicit token budgets
  and citations back to original chunks; keep exact originals where authorized.
- Recall policies for semantic similarity, temporal edges, code references,
  cross-file dependencies, past failures and current task goals. Compare to
  full-context (where it fits) and graph-disabled baselines.
- Record failed actions with conditions and error signatures, so an agent can
  avoid repeating the same failure while recognizing when prerequisites have
  changed. Test whether this reduces repetitions **without** blocking valid
  retries or leaking another user's session.
- Frozen snapshots for reproducibility; model/embedding identity checks,
  access scopes, deletion, retention, quotas, encryption where needed and
  portable export. Retrieved text and tool results are untrusted data, not
  instructions or authorization.

Long-lived memory is not literal infinite attention or guaranteed accurate
recall. Test recall and latency as memory grows, including conflicting facts,
injection attempts, deletion, and source attribution.

## 4. Tool calls, context and token efficiency

**Ideas — proposed unless existing components are independently verified:**
- Compact, versioned tool cards; lazy expansion of a full schema only for
  selected tools; strict argument validation and scoped permissions. Never
  compress away a field needed for safe execution.
- Queryable artifacts instead of dumping full command output into a prompt:
  structured summaries, targeted search, references to original output and an
  escape hatch for exact lines. Existing Airlock/ToolCard concepts can inform
  experiments, without assuming every model workflow is already integrated.
- Cache only safe, eligible read-only calls using complete keys, freshness and
  invalidation; never cache mutating calls as if they were reads. Track tool
  outcomes and provenance without storing secrets unnecessarily.
- Try reusable prefix/KV caches, selective context packing, parallel independent
  reads and bounded batching; invalidate caches when templates, model versions,
  tokens, permissions or recalled context change.
- Evaluate tool selection and argument accuracy, missed evidence, repeated
  calls, prompt/completion tokens, prefill vs decode throughput, wall time,
  cost and safety—not token reduction in isolation.

## 5. Vision and image context

**Ideas — proposed:** Connect supported vision encoders and projectors through
explicit multimodal architecture and tokenizer/processor contracts. Explore
adaptive image tiling, region-of-interest recall, OCR with source coordinates,
layout graphs, selective image re-encoding, and image-feature caches with
correct content/model/version keys. Preserve image provenance and allow an
agent to inspect full-resolution regions when needed. Treat text within images
as untrusted, and protect private images and metadata.

**Experiments:** Compare original and optimized paths on OCR, charts, spatial
relations, screenshots, visual regression and design tasks. Record resolution,
patch count, memory, encoder/prefill time, quality and cost. Do not assume a
text-only `.nexus` model gains vision by adding a graph or image metadata.

## 6. Agentic design, coding and task completion

**Ideas — proposed:**
- Plan → gather evidence → propose → validate → repair → review → report, with
  an explicit task graph, budgets and stopping rules. Add discovered errors as
  linked subgoals, preserving the user's goal and requiring approval for scope
  changes or destructive actions.
- Run tests and reproduce failures before changes; propose minimal patches;
  use static analysis, targeted regressions, whole-suite checks when possible,
  and independent review. Separate agent-generated claims from tool evidence.
- Visual design workflow: inspect references, generate/edit assets where
  permitted, render in the real app, compare screenshots, test accessibility and
  responsiveness, then refine under user control.
- Project scaffolding and brainstorming: preserve decisions, dependencies,
  constraints and open questions; suggest additional goals without silently
  changing requirements. Support checkpoints, replay, rollback and handoff.
- Stop once the requested result is complete or when a budget, safety condition
  or uncertainty threshold is hit. Prevent repeated failed attempts unless new
  evidence or changed conditions justify a retry.

**Evaluation:** Human-reviewed task success, verified fixes and regressions,
security and visual quality, unauthorized actions, retries, cost and time. Never
assume more agent calls or a larger model necessarily produces a better result.

## 7. Learning over time and growing model-associated state

**Ideas — research:** First distinguish editable **memory** and retrieved tool
traces from actual model-weight training. Persisting a successful or failed
experience can improve later retrieval without modifying model weights. A
model-associated store could grow with versioned episodes, task graphs, adapters
or router updates; export a consistent snapshot into one `.nexus` file. Growth
must respect budgets, permissions, privacy, retention/deletion and storage costs.

For weight or router updates, explore explicit opt-in offline training or
adapter learning from curated, consented, verified examples. Require versioned
data provenance, held-out quality/security tests, poisoning resistance, review,
rollback, reproducible builds and user control before publishing a new model
snapshot. Avoid silently self-modifying pretrained weights, converting failures
into trusted training labels, or claiming improvement from self-generated data
alone. Investigate catastrophic forgetting and benchmark regression after each
update.

## 8. GPU execution and fair performance comparisons

**Problem:** A one-shot GPU call may pay for device creation, shader compilation,
weight transfers and synchronous readback, while a CPU baseline may already be
warm. Native model generation defaults to CPU even when a tier plan mentions
GPUs; the new experimental option offloads only one explicitly selected Q8 tensor.

**Hypothesis:** A bounded reusable GPU executor with demand-loaded selected
weights, persistent pipelines, batched device-side operations and infrequent
readbacks can amortize overhead. Test first on a single Q8 tensor, then on a
small real model; do not conflate these milestones. Reuse must respect shard
selection, budgets, synchronization and eviction; caches must not silently keep
unneeded shards indefinitely.

**Experiment:** On the same machine, record cold setup, first and repeated
end-to-end matvecs against the same CPU tensor/input, including transfers and
readback, and validate each result. Report warmup, adapter and API, tensor size,
load, memory and dispersion; test multiple sizes before choosing a backend.
Then evaluate end-to-end prefill, decode tokens/sec, first-token latency,
placement/fallback, output quality and peak resource use. Compare against
matched CPU inference and the source runtime, not a single standalone kernel.

**Status:** The Q8 diagnostic has a reusable per-shard primitive and optional
repetitions. An explicit experimental native forward path can use one selected
Q8 tensor on a GPU while all other work stays on CPU. Its real-device parity,
end-to-end quality and speed remain unverified. Actual speedup, an adaptive
threshold, multi-tensor execution and multi-GPU scaling are not established.

## Prompt and tokenizer parity before training or kernel tuning

**Problem:** A converted model can preserve weights yet produce different answers
because its source renderer and byte pre-tokenizer were not preserved. Strict
short-answer failures can also reflect formatting rather than incorrect reasoning.

**Experiment:** Save source and converted model hashes, rendered messages, prompt
token IDs, sampling settings and next-token logits for a small deterministic
corpus with multilingual text, digits, whitespace, control-looking user content,
and multiple turns. Compare each stage separately before measuring task accuracy
or performance. Test against the exact source version rather than guessing from
model names; preserve unsupported cases as explicit limitations.

**Status:** Explicit Qwen3 Coder renderer metadata and Qwen2 digit splitting are
implemented for newly converted Ollama models. The captured Codestral text-chat
template, declared SentencePiece prefix and bounded score-prioritized merging
are also implemented. The captured Llama 3.2 template now includes its static
system preamble and preserves message whitespace. A small synthetic
SentencePiece reference and Go-rendered template examples pass, but these tests
are not real-model parity evidence; tool-call semantics, other renderers and
complete SentencePiece behavior remain open. The middleware adds packed context,
so its output is not a matched-prompt baseline for direct Ollama.

The recorded Qwen model declared `repeat_penalty 1.05` while the native run
used 1.0. The validation suite now explicitly requests 1.0, top-k 40 and
top-p 0.9 on both sides, without asserting effective settings or context match.
Native repetition penalties now apply once per distinct history token rather
than compounding duplicates; llama.cpp's penalty sampler uses token counts for
frequency penalties but applies repeat penalty once per token. The native
history still spans the full prompt and output, unlike a bounded repeat window.
Top-p now uses the mass retained by top-k. These fixes have isolated synthetic
sampler tests, not real-model evidence; temperature-zero validation does not
exercise stochastic top-p. The previous live logs include generated native IDs
but not the chat prefill IDs. An opt-in native CLI/validation diagnostic can
now record the latter using the same raw/chat encoding path as generation.
Those IDs can expose prompt contents; the live validation runners collect them
by default with an opt-out, but do not provide independently obtained source or
middleware reference IDs.
Comparing them to a matched reference remains a future real-model experiment.

The later Windows bundle `20261120-154538.zip` reports 33 passed gates and four
failed live-model gates; E2E was 234/234. Its `main` worktree reported older
commit `1504eaf` with extensive uncommitted changes, so it is not evidence of
the exact merged revision. For the six smoke questions, strict passes for direct
Ollama / middleware / native chat CLI / native HTTP were Llama 1/4/1/1, Gemma
1/1/0/0, Codestral 2/2/2/2, and Qwen 6/5/6/6. In each of the 18 Llama,
Codestral and Qwen cases, native chat and direct Ollama returned equal text after
trimming whitespace, and reported equal prompt-token counts. These observations
are not matching-token or logit proof, and the Llama and Codestral baselines
were often wrong or non-exact. Gemma native inference explicitly returned an
unsupported-architecture error; five direct replies spent the 64-token budget
in thinking with no content. Native telemetry recorded zero GPU matvecs. No
performance comparison can be inferred from the unpaired runs.

The Qwen log reports 48 layers, 32 query heads and 4 KV heads at 128 dimensions,
with CPU-only matvecs; Codestral reports 48 query heads at 128 dimensions. RoPE
now computes each frequency's angle once per call rather than once per head,
while retaining the same equations and separate Q/K calls. An isolated test
compares bit patterns against the old head-major implementation for logged
shapes, multiple positions, both layouts and frequency factors. An isolated
release-mode microbenchmark on this sandbox's Xeon, using the unverified npm
Rust toolchain and 2,000 synthetic 32-head/128-dimension split-half calls,
measured a median about 127 ms before versus 14 ms after over seven alternating
rounds. This is only a small kernel microbenchmark, not proof of end-to-end
model speedup or output parity. Full workspace, GPU and real-model tests remain
necessary.

## 9. Near-term experiment queue

| Priority | Experiment | Success evidence / guardrail | Status |
|---|---|---|---|
| 1 | Bounded single-tensor row shards and selected-only kernels | Checked ranges, exact selected-row parity, skipped-work accounting, explicit memory limits | Prototype on this branch; full Cargo integration validation pending |
| 2 | Tiny learned shard router on structured synthetic data | Separate calibration/held-out data; compare learned, dense, oracle and fixed routes; count router work | Prototype: `research/shard-routing/toy_learned_router.py`; not a language model |
| 3 | Real MoE model with measured per-token selected experts | Matched-token quality, actual expert/kernel telemetry and memory/I/O measurement | Existing runtime path; further validation needed |
| 4 | Structured sparse FFN conversion + trained routing on a small accessible dense model | Held-out logits/tasks, router overhead and fallback; paired gate/up/down axes | Toy F32 FFN with caller-supplied linear router; real-model training and conversion remain research |
| 5 | Graph memory with provenance and replay | Recall/quality vs graph-disabled and bounded context; deletion and isolation tests | Proposed |
| 6 | 1B coordinator + specialist security patch task | Verified patch correctness, total cost and budget vs baselines; scoped tools | Proposed |
| 7 | Three-mode portable model with real end-to-end execution | Same model semantics, variant/backend telemetry, quality and compatibility gates | Proposed |
| 8 | Vision and agentic end-to-end evaluation | Held-out multimodal/task benchmarks and human review, not just token rate | Proposed |

### Adding an idea

Record: **problem**, **hypothesis**, **smallest safe experiment**, **baseline**,
**quality and safety gates**, **resource metrics**, **known risks**, **status**,
and a link to evidence. Keep ambitious ideas visible even when their feasibility
is unknown; change their status only when the corresponding evidence exists.

## 10. `SafeTensors-NX` Cell-Major `600B <-> M × #B` Slicing, Private Mesh Networking, Developer APIs & 560 Fourth-Mode Capabilities

Full architectural detail lives in [`docs/track2/fourth-mode-and-nextgen-format-brainstorm.md`](docs/track2/fourth-mode-and-nextgen-format-brainstorm.md) and the companion [**560-Capability Master Architecture Encyclopedia (`CAP-001`–`CAP-560`)**](docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md) (planning phase only — no Fourth Model Mode source code is being written until the specification is locked):

- **Solving the `600B -> 1B` Physical Memory Barrier via Dual-Transposed `Cell-Major` Storage**:
  - Vanilla `.safetensors` stores `gate_proj`, `up_proj`, and `down_proj` as separate matrices; sparse neuron selection reads contiguous rows in `gate_proj`/`up_proj` but strided columns across every row of `down_proj`, faulting nearly 100% of 4 KB OS pages even at <1% sparsity.
  - `SafeTensors-NX` transposes `down_proj` columns into rows at compile time and co-locates each neuron group across `[Gate_row || Up_row || Down_col^T || Scales || Centroid]` inside a single 4096-byte page-aligned `Micro-Cell`.
  - Combined with a **Horizon-$K$ Lookahead Router** (predicting active cells $K=4\dots 8$ layers ahead into an `io_uring` / `DirectStorage` double-buffered 1B Ring Arena), a 600B model (~168 GB on NVMe in 1.58-bit ternary) can execute in three dynamic 1B modes:
    1. **Per-Token Sparse Micro-Cell Streaming** (~280 MB active 1B working set per token).
    2. **Pass-Scheduled Sequential 1B Sections** via compact $O(1)$ Mamba/SSM latent state handoff (`< 16 MB` state checkpoint between unloaded/loaded 1B sections).
    3. **Detachable Standalone 1B Miniature Models** carved from the 600B parent and re-synced via `.nxdelta` overlays.
- **User-Configurable `$M \times #B$` Elastic Slicing & Progressive 600B Weight/Dataset Cycling**:
  - Users can specify any target sub-model granularity `#B` (e.g., `0.5B`, `1B`, `2B`, `4B`, `8B`) and concurrency count `M` (e.g., `4 × 1B` sharing the single `~140 MB` Core Trunk once = `~764 MB` total RAM).
  - **Policy 1 — Turn-Over-Turn Incremental Climbing (`incremental_turns`)**: Each new prompt responds immediately at `#B` compute cost while advancing a persistent SQLite `cycle_cursor_id` step-by-step across all $N_{\text{slices}}$ slices of the 600B weights and `.nxdataset` / Engram database (e.g., 600 prompts at `1 × 1B` or 150 prompts at `4 × 1B` achieve 100% cumulative 600B coverage via the persistent SQLite Evidence Ledger and $O(1)$ SSM state).
  - **Policy 2 — Single-Prompt Full-600B Deep Audit Sweep (`exhaustive_sweep`)**: Optional toggle allowing a lower-end machine to submit a whole codebase or security audit once and automatically march an `$M \times #B$` window across 100% of the 600B model's slices and dataset shards, trading wall-clock time for a $600\times$ reduction in peak RAM/VRAM.
- **Private Shared Trained Knowledge & Database Mesh Configuration (`nexus-mesh.toml`) + 8 Next-Gen Developer API Families**:
  - Declarative zero-trust private mesh networking (`Noise_IK_X25519_ChaCha20Poly1305` + `Ed25519` attestation) for syncing `.nxdataset` self-trained ledgers, Spatial Engram databases, and `.nxskill` micro-cells across private team/home-lab clusters with Merkle-CRDT delta sync, outbound Airlock secret scrubbing, and inbound Quarantine regression gates.
  - Exposes **8 Developer API Service Families** (`/v1/nexus/slices/*`, `/v1/nexus/sweeps/*`, `/v1/nexus/state/*`, `/v1/nexus/growth/*`, `/v1/nexus/harvest/*`, `/v1/nexus/mesh/*`, `/v1/nexus/db/*`, `/v1/nexus/latent/*`) alongside drop-in OpenAI/Ollama endpoints.
- **Five Companion Forks / Extensions Removing Upstream Roadblocks**:
  1. `SafeTensors-NX` (4KB alignment, `T2_GROUPED` ternary dtype, `Cell-Major` tiles, per-tile SHA-256 Merkle tree, append-only Cell Allocation Table).
  2. `Tokenizer-NX` (32-bit partitioned token space with `<COPY_SPAN>`, `<COMPUTE_TRAP>`, `<STATE_PATCH>`, and Dynamic Concept Slots for self-growing vocabulary).
  3. `Ollama-Blob-NX` (streaming zero-copy transcoder from local Ollama `sha256-*` GGUF blobs, HF checkpoints, and Mamba models into `Cell-Major` tiles within `< 512 MB` RAM).
  4. `MCP-NX` (zero-copy binary/SQLite Airlock `art_<hash12>` and Latent Thought Packet transport alongside JSON-RPC fallback).
  5. `Ternary-ISA` (`SIMD-NX` & `WGPU-NX` kernels executing directly on 4KB `Cell-Major` ternary pages).
- **Thirty-Four Fourth-Mode Capabilities Beyond Text Generation**:
  - Includes Capabilities 1–26 plus **Proof-Carrying Inference Receipts (Cap 27)**, **Native Multi-Tenant Cryptographic Neural Workspaces (Cap 28)**, **Content-Addressed Model Diffing & `git push / pull` for 4KB Micro-Cells (Cap 29)**, **Self-Diagnosing Circuit Attribution & Neural Stack Traces (Cap 30)**, **Event-Driven Reactive Sentinel Daemon Mode (Cap 31)**, **Cross-Architecture Chimera Grafting (Cap 32)**, **Per-Request Programmable Compute/Latency/RAM/Energy SLA Contracts (Cap 33)**, and **Bi-Directional Schema-Synchronized JSON-Patch / SQLite State Streaming (Cap 34)**.





## Cross-project agent workflows and world models

The shared proposal for deterministic multi-agent orchestration, P2P worker execution, model routing, RSCode-inspired workspace performance, connectome research, and JEPA/world-model adapters is maintained in [Cross-Project Agent Workflows, World Models, and Research Directions](docs/research/cross-project-agent-workflows-and-world-models.md). Treat these as research and staged implementation targets, not shipped capabilities. Hermes LanceDB remains optional retrieval-pattern context; Hermes PM Autopilot remains an optional design reference.
