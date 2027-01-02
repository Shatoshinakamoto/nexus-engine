# Universal model package: design proposal and implementation plan

**Status: proposal, not a supported file format or a claim of universal model
execution.** This design grows from the current `.nexus` v1 compiler and CPU
runtime. The intended finalized Nexus model system includes a spatial context
graph to support expandable, persistent context across its sessions. Sparse
expert activation and chunked weight loading are separate compute and placement
features; they do not themselves provide context memory. The design targets
faithful import, quality-validated mixed precision, sparse execution and bounded
loading alongside that model-integrated graph. All capabilities must be
negotiated explicitly; an unknown operation or missing semantic parameter must
not silently become a generic Transformer.

## 1. What the latest evidence says

The Windows bundle `20261119-201718.zip` reported 28 passing, 5 failing and 2
blocked gates. Rust build, workspace/all-target tests and Clippy passed there;
the source-header E2E test failed for three GPU diagnostic files, three Git
checks were run outside a worktree, and all four live-model gates failed.
Those Git checks must run in a proper clone, not be skipped or weakened.

Qwen3-Coder's packed experts now compiled to a roughly 32.45 GB `.nexus` file
(previous run: 59.62 GB), and native telemetry reported expert evaluation and
skipping. This is evidence that the conversion and a sparse path ran, **not**
proof of expert math, model quality, GPU residency, or parity. Its native output
continued past the emitted `<|endoftext|>` token; Ollama's model parameters
explicitly include that string as a stop. This branch carries those source stop
strings forward for newly converted Ollama models and adds a CLI stop override
for old artifacts. Stop behavior alone cannot correct other tokenizer, chat
template, sampling or graph differences. Gemma 4 native execution remains
explicitly unsupported; direct Ollama and middleware still need testing.

## 2. Distinguish five independent concerns

1. **Container**: safetensors is a tensor storage format; it does not itself
   define architecture semantics, routing or scheduling. A `.nexus` v1 file
   is *not* a safetensors file, even when it contains F16 tensors.
2. **Numerical encoding**: F32, F16, BF16, GGML quantization and grouped ternary
   are alternative tensor representations. The current `ternary-hybrid` policy
   uses ternary for eligible tensors and F16/F32 elsewhere; it does not retain
   original safetensors bytes or guarantee quality. `q8_0` is not ternary.
3. **Execution semantics**: operations, tensor axes, layer-specific attention,
   tokenizer, templates, stopping and recurrent state define the model. A
   storage conversion alone cannot establish equivalence.
4. **Spatial context graph**: model-associated, persistent knowledge and
   conversation memory with explicit relationships and provenance. Its purpose
   is to extend usable context over time; it is distinct from the weight graph,
   native attention/KV state, and the model's expert router.
5. **Placement**: where and when to load weight or graph chunks is a runtime
   decision, not a change in the model's mathematical graph. Memory mapping is
   lazy virtual addressing, not a bounded cache, guaranteed physical residency
   or GPU use.

## 3. Proposed single-file, four-mode model system (future v2)

**The proposed deliverable is one portable `.nexus` package advertising four
explicitly selectable modes**, not four separate files. The first three select
tensor representations and execution approaches for a compatible model; the
fourth is a higher-level evidence-and-tool system mode that can use a selected
compatible executor or a separately configured model adapter. Multi-model
experts retain their own tokenizer and architecture rather than assuming those
are shared. Mutable private workspace state remains outside the immutable package;
a user-controlled portable export may include independently protected snapshots.
The original three tensor modes are:

| Proposed mode | Selected weight representation | Execution path | Intended capabilities |
|---|---|---|---|
| `safetensors-source` | Original supported source tensor bytes in their preserved dtype | Nexus-optimized safetensors-backed executor | Spatial context, chunked loading, native MoE or validated added sparse routing; no ternarization |
| `safetensors-ternary` | Packed ternary codes/scales exposed as safetensors-compatible tensors, plus required higher-precision tensors | Nexus-aware safetensors-backed executor with ternary operations | Same context, chunking and routing interfaces, with ternary arithmetic where supported |
| `native-ternary` | Native-compatible packed ternary codes/scales and required higher-precision tensors | Original Nexus native ternary-hybrid execution lineage, extended to this container and shared services | Same context, chunking and routing interfaces, without requiring a safetensors execution backend |
| `nexus-evidence` | Chosen compatible model representation plus optional authorized evidence snapshots | Proposed capability-aware model, evidence, tool and verification coordinator; it can use a selected tensor executor or independently configured model adapter | Typed evidence memory, approved integrated tools, durable workspaces and optional multimodal adapters; all require separately implemented services and permissions |

The fourth mode is not a tensor quantization and does not claim to turn weights
into training data or to merge unrelated model competencies. Its design,
security boundaries, optional shared knowledge and evaluation gates are in the
[Nexus Evidence proposal](./nexus-evidence-mode.md). All four names are
illustrative configuration values, **not implemented CLI flags**.
The first is the optimized preserved-weight path, not the original model
executable unchanged. The second uses the safetensors-backed path with
Nexus-aware ternary decoding/kernels; merely using a standard safetensors reader
cannot execute ternary operations. The third preserves the intended separate
native execution approach rather than replacing it with the safetensors-backed
executor. The packaging format is independent of the executor: a native reader
can read validated indexed byte ranges directly without using a safetensors
runtime, even if the outer container also follows safetensors rules. Conversely,
a standard safetensors reader understands physical tensors, not the model's
routing, context or ternary semantics.

The default dual-weight artifact should contain a source-preserved
representation and a ternary-hybrid representation, plus execution metadata and
an initial spatial-memory graph. The two ternary modes may share the same
physical codes/scales **only if** their declared layout, alignment, group sizes,
scale encoding, padding and decoder/kernel contracts match exactly. Otherwise
store separately indexed native and safetensors-compatible encodings inside the
same file, accounting for their additional size; never reinterpret incompatible
bytes. The current native grouped payload `[scales_le_f32 || row-aligned 2-bit
codes]` differs structurally from the separate scale/code tensors in the toy
prototype, so compatibility must be established or an explicit adapter built.

Mode choice, precision, routing policy and context settings must be explicit and
reported, along with actual backend and any fallback. No mode should silently
change precision or executor. All three should expose the same *interfaces*,
while the manifest states which operators, routing methods, devices and graph
features each actually supports. Native MoE can retain its trained routing;
dense-to-sparse routing requires a validated transformed model and may need a
variant-specific router or weights. A faithful dense fallback remains necessary
when that transformation is absent or fails quality gates; the existence of the
source-preserved bytes alone does not make sparse execution equivalent.
Ternary quantization and learned routing may both change output relative to the
source. Other source encodings need explicit decoder support. This is a proposed
format and set of modes, not the current v1 file's capabilities.

A promising design is to make the **whole v2 file a valid safetensors file**,
despite its `.nexus` extension: standard F32/F16/BF16 tensors hold the original
weights, named `U8` tensors hold ternary codes and serialized manifest/graph
assets, and ordinary F32 tensors hold scales. Short `__metadata__` string entries
identify the Nexus schema and the tensor containing its full manifest. A normal
safetensors reader can inspect these physical tensors, including the auxiliary
bytes; it will not automatically understand the Nexus graph, packed quantization,
model architecture or load extra keys into an existing framework model. A Nexus
reader must recognize the explicit schema marker, validate the manifest, and
reject unknown required features; an old `.nexus` v1 reader will not read it.
This needs broader interoperability tests across safetensors implementations,
large files and realistic header limits before committing to the wire format.

The original logical tensor can remain one ordinary contiguous safetensors
entry while the Nexus index describes safe row/block ranges within it for
on-demand loading. Ternary scales and row-aligned packed codes can be separate
ordinary tensors; existing MoE experts can have independently addressable
ranges. Chunks cannot violate quantization-group, row, dtype or tensor bounds.
The final file must follow safetensors' offset and full-payload rules, not append
an unindexed Nexus footer. F32/F16/BF16 source tensor bytes can be retained when
supported, but their names/container headers may change; this is tensor-byte
preservation, not a byte-identical copy of the original file. GGUF originals
may instead be packed as `U8` with their exact source encoding metadata; that is
not a standard float tensor and needs a matching decoder. Unsupported sources
must not be advertised as losslessly preserved.

The obvious cost is that storing source and ternary variants uses approximately
the sum of both, plus indexes and context state; a second incompatible ternary
layout adds more. A single portable file does not mean all variants must be
resident simultaneously; disk space, temporary conversion space, I/O and actual
loading still matter. Optional single-variant export is a future space-saving
choice, not the default multi-mode goal. The evidence mode's optional models,
read-only corpus snapshots and tool assets can add further storage costs.

A bounded, non-executable proof of this *container idea* exists in
`research/weight-compiler/prototype_unified_container.py`, with interoperability
tests in `tests/test_unified_container_prototype.py`. It writes one small F32
matrix, grouped ternary codes and scales, graph JSON and manifest into a real
safetensors file; a standard reader verifies the preserved source bytes, opens a
row slice and reads each component. This is not a general converter, semantic
graph builder, streaming model loader, or native inference implementation, and
it has not established compatibility with arbitrary models or older readers.

Safetensors does not standardize a ternary quantized dtype. Proposed ternary
representation uses ordinary `U8` tensors for packed codes and separate standard
numeric tensors for scales/zero points, together with versioned manifest
encoding, shape, axis, group size, bit ordering and padding rules. Ordinary
readers can retrieve those components, but need a Nexus-aware decoder to recover
logical weights. Do not advertise opaque packed bytes as a standard float tensor.
Store each expert's gate/up/down independently where beneficial; chunks may be
individual tensors or contiguous, non-overlapping tile tensors. Chunks must
respect the encoding's group/quantization-block and row boundaries.

Illustrative logical manifest (field names and ABI are not finalized):

```json
{
  "schema": "nexus-package/2-proposal",
  "execution_modes": [
    {"id": "safetensors-source", "weight_variant": "source", "executor": "nexus-safetensors", "context_graph": "shared", "routing": "native-moe"},
    {"id": "safetensors-ternary", "weight_variant": "ternary", "executor": "nexus-safetensors-ternary", "context_graph": "shared", "routing": "native-moe"},
    {"id": "native-ternary", "weight_variant": "ternary", "executor": "nexus-native-ternary", "context_graph": "shared", "routing": "native-moe", "requires_layout_compatibility": true}
  ],
  "required_capabilities": ["rmsnorm/1", "rope-neox/1", "moe-topk-softmax/1"],
  "graph": [{"id": "layer.0.moe", "op": "moe-topk-softmax/1", "router": "layer.0.router", "expert_set": "layer.0.experts", "top_k": 2}],
  "tensors": [{"id": "layer.0.expert.0.gate", "shape": [768, 2048], "layout": "row-major", "variants": [{"encoding": "safetensors-bf16", "chunks": ["c0"]}, {"encoding": "nexus-ternary-grouped/1", "group_size": 128, "codes": "c1", "scales": "c2"}]}],
  "chunks": [{"id": "c0", "tensor_key": "expert.0.gate", "row_range": [0, 768], "sha256": "<digest>"}, {"id": "c1", "tensor_key": "nexus.expert.0.gate.codes", "byte_range": [0, 393216], "sha256": "<digest>"}, {"id": "c2", "tensor_key": "nexus.expert.0.gate.scales", "byte_range": [0, 49152], "sha256": "<digest>"}],
  "context_graph": {"schema": "nexus-spatial-context/1-proposal", "snapshot_tensor": "nexus.context.snapshot", "index_tensor": "nexus.context.index", "embedding_space": "declared-model-and-version", "required_capabilities": ["context-graph-recall/1"]},
  "tokenizer": {"asset_tensors": ["nexus.tokenizer.json"], "eos_ids": [2], "stop_strings": []},
  "source": {"format": "safetensors", "digest_algorithm": "sha256"}
}
```

This example assumes an existing MoE and shared compatible ternary encoding;
it does not assert that those assumptions hold for every source. The real schema
needs stable IDs, per-mode required capabilities and routing/fallback policies,
explicit relationships for each encoding's codes/scales, axis and element ranges,
per-chunk lengths and digests, and exact mapping to physical tensor keys. Require canonical versioned operator definitions
with parameters, broadcasting/accumulation dtype, masks, norm order and
activation details. Attention must describe *each layer's* query/KV heads,
key/value/rotary dimensions, RoPE mode/base/scaling, sliding/global window,
causal masking, attention scaling/softcapping and norm placement. MoE must
specify router weights/bias, score function, top-k/ties, expert scaling,
normalization, shared experts, activation and the ordering of gate/up/down.
Describe SSM/recurrent and hybrid graphs explicitly rather than treating a
layer as MoE merely because a name matches a pattern. Preserve all tokenizer
assets, added tokens, pre-tokenization rules, EOS IDs, BOS settings, chat
rendering and source generation defaults with provenance. Non-text modalities,
adapters, speculative heads and unknown operators require explicit capability
handling; no finite current schema can promise support for every future model.

## 4. Conversion contract

- **Discover without mutation**: enumerate tensors, source metadata, aliases,
  tied weights, shards and projectors; validate counts, shapes, byte ranges,
  source dtypes, quantization parameters, operator requirements and tokenizer
  dependencies. Record unsupported fields and fail closed for inference rather
  than emitting a misleadingly runnable model. Offer an inspection-only result.
- **Lower using adapters**: source-format adapters parse Safetensors/HF, GGUF,
  Ollama and eventually other formats; model-family adapters map semantics to a
  common versioned operator graph, not only canonical names. This reduces
  per-model duplication but cannot eliminate validation for distinct semantics.
  Conversion requires legally accessible weights, tokenizer and architecture
  information; a hosted proprietary GPT API without its weights is not a
  convertible checkpoint. Respect each source model's license and access terms.
- **Choose variants explicitly**: a lossless source-preservation profile and
  independently produced ternary/Q8/etc. variants have separate provenance,
  dimensions, checksums, quality measurements and compatibility constraints.
  Do not switch precision merely because a prompt appears to prefer it. Any
  automatic choice is opt-in, quality-gated on representative tasks and logits,
  reproducible, and reported. Lack of quality evidence means no recommendation.
- **Stream transactionally**: bounded source slices to a new staging directory,
  preflight disk and space for both old and new files, verify chunk boundaries
  and checksums, flush and publish atomically where the platform supports it.
  Never overwrite the source or silently fetch a model. Cancellation and disk
  exhaustion leave an identifiable incomplete artifact, not a valid package.
- **Validate before execution**: cap manifest, file count and graph complexity;
  prevent path traversal/symlink escape and integer overflow; reject overlap,
  missing/duplicate chunks, incompatible variants and missing operators. Check
  payload hashes, not just manifest hashes. Hashes detect corruption only when
  the trusted expected digest is authenticated; signatures/key management are
  a separate design. Current v1 hashes the manifest, not its tensor payload.

## 5. Runtime scheduling and multi-GPU

A graph executor resolves exact operations to backend kernels; a resource
manager tracks *actual* CPU/RAM, VRAM and storage budgets, in-flight transfers,
cache entries and pinned leases. First implement deterministic, bounded
per-expert demand loads after the router selects experts; never skip a required
expert. Evict only unpinned buffers after synchronization. Prefetch is a hint,
not a routing decision; measure hit rate, bytes read, cold/warm latency, stalls,
peak RSS, KV bytes and GPU allocation. Windows and Linux implementations must
account for OS page cache and transfer staging, not promise a process RAM cap
from a planner. Tests should force tiny budgets, eviction, cancellation,
concurrency, corrupted chunks and disk-full conditions.

For multiple NVIDIA/AMD devices enumerate physical identities without counting
multiple APIs for one device, check driver/backend capabilities, and choose a
supported expert/layer/tensor split with explicit synchronization. Capacities
are not automatically pooled, peer access is not guaranteed, and CPU fallback
must be reported. Reuse device buffers and pipelines; per-token device creation,
re-upload and readback is a diagnostic, not an inference backend. Compare
measured device work against a CPU reference and report effective placement.
By default native forward inference uses CPU only. An experimental, explicit
single-tensor Q8 GPU option now routes that matrix's actual native forward
matvecs to one WGPU adapter; all other operators remain on CPU. It lazily prepares
and retains that tensor, reuses its buffers, and reports actual matvec counts and
adapter identity. Every matvec still uploads input, synchronizes, and reads
output back. The caller can release the prepared tensor, but dropping GPU
buffers is not a scrubbing guarantee. The buffer budget excludes driver
allocations and is not a VRAM limit. This path requires real-device correctness
and performance validation and is not full GPU inference or a speed claim.
The separate Q8 tensor diagnostic also reports cold and warm host timings.

### Configurable sharded execution: incremental foundation

The requested direction is **conditional weight-shard execution**, not merely
paging every shard. A router should select only a subset of weight shards for
an input/token; the rest should not be evaluated. Users should be able to choose
how finely the weights are partitioned and, subject to validated model support,
how many shards are selected. This is intended for the three tensor execution modes; the fourth evidence system mode would use it only through a compatible underlying executor.
Three different controls are needed: `shard_count` describes a partition;
`selection_budget` bounds how many shards the router selects for an operation or
token; `max_active_shards` limits concurrently loaded/leased shards. A batch
size alone is not a compute-selection budget. A practical executor also needs an
explicit **byte budget**, because shard sizes need not be equal, plus reservations
for shared tensors, temporary activations, KV/recurrent state, allocator and
OS overhead. Requests that cannot hold even the minimum required working set
must fail clearly, not silently exceed the budget. Counts are not a substitute
for measured RAM/VRAM and I/O. Physical file shards need not match execution
shards: logical ranges can be selected at runtime from a single `.nexus` file.

As an initial, narrowly scoped step, `nexus-runtime shard-plan` can inspect a
**single 2D tensor in an existing v1 file** and produce an advisory row partition
with `--shards` and `--max-active`. It validates sizes for F32, F16, Q8_0,
Q4_0 and grouped ternary and keeps ternary scale and code ranges row-aligned.
The experimental `matvec_tensor_sharded` Rust API computes all rows, whereas
`matvec_tensor_routed_shards` calls the existing kernels **only for the caller's
selected row shards**, writes zeros to inactive output rows, and reports selected
and skipped shards, matrix elements and encoded range bytes. `select_top_k_shards`
selects from externally provided scores; it is not a learned router. These are
single-matrix primitives, not model generation. Skipping arbitrary rows changes
the computation, so the caller must provide routing and a compatible downstream
graph; total model compute and task quality are not established. Selected byte
ranges are logical kernel inputs, not measured physical I/O. The experimental
`matvec_tensor_routed_buffered` optionally copies exactly one selected shard's
encoded data and scales into a temporary owned buffer at a time, rejects any
selected shard exceeding a caller-specified encoded-byte limit before changing
the output, and drops the buffer before proceeding. Optional best-effort volatile
clearing overwrites the initialized bytes of that owned copy before release,
including error/unwind paths. It does not scrub mapped source pages, OS caches,
allocator internals, CPU registers, kernel-created copies or GPU buffers. A drop
releases the allocation to its allocator, not necessarily to the OS. The budget
is not a bound on RSS or total memory, especially with concurrent calls. Batch
labels do not enforce a memory or I/O limit or actually run multiple shards concurrently.
mmap and the OS page cache can keep more pages resident than a shard. This work
does not load v2 or raw safetensors models, implement graph memory or train a
router. It does not
provide the user-facing runtime controls for model inference yet. For example,
replace the tensor name with a 2D tensor actually present in the model:

```sh
nexus-runtime shard-plan model.nexus --tensor layers.0.attn.q_proj.weight --shards 8 --max-active 2
```

The output's ranges are relative to the tensor start, not absolute file
positions; each `row_range` and byte range is end-exclusive. The requested
shard count cannot exceed the number of rows or 4,096, and `max-active` cannot
exceed the shard count. It is an inspection command, not a `run` flag.

A future model executor needs an operator dependency scheduler that loads each
required layer/tensor range or selected trained MoE expert, protects buffers in
use, releases or evicts under budget, and keeps residuals, attention state,
embeddings and output head correct. Row sharding is natural for matvec outputs;
column splitting instead requires correct accumulation, while grouped ternary
and Q4/Q8 chunks must align with their encoding. Inter-layer dependencies mean
that planning batches of a single tensor does not automatically define safe
whole-model concurrency. Safetensors source and safetensors-ternary need their
own compatible validated readers/kernels; the native v1 path must not be
mistaken for them. Cancellation, concurrent requests, CPU/GPU synchronization,
cache eviction, OOM and I/O errors need explicit tests. Each selected buffer
must remain leased until its kernel/transfer completes, then be dropped or
explicitly reused under a declared policy. Cancellation, stop strings and EOS
must prevent scheduling any subsequent token's shards after a completed final
answer; an in-flight asynchronous operation must be safely synchronized or
cancelled before releasing its memory. Current stop handling is independent of
the new single-matrix experiment, which is not connected to generation.

**Compute target:** 1B active weight elements out of 600B total is about
0.167%, not 2–5% (which would be 12–30B). Count embeddings/output, attention,
routers, shared experts and any dense fallback as well as selected expert or
micro-shard weights; otherwise the number is misleading. A model whose mandatory
active components already exceed 1B cannot meet this target without changing
those components too. A selected-row fraction in one matrix is not evidence
that the whole model reaches the target. Parameter counts also omit router,
attention/KV, activation, communication and other work, so even matching the
count does not guarantee the same FLOPs, latency or energy as a 1B model.

A path to genuinely lower compute is a model-aware sparse graph: preserve a
source MoE's trained per-token expert routing first; for a dense checkpoint,
experiment with structured FFN neuron groups, corresponding gate/up rows and
down-projection columns, and a small trained per-token router. Routing must
happen *before* accessing selected weights and execute only the chosen groups;
paired tensor axes and accumulation must remain mathematically consistent.
Collect teacher activations on calibration prompts, train/distill the router and
where necessary fine-tune the model, then evaluate held-out logits and tasks
against the original and a dense fallback at declared target budgets. The
experimental `selected_swiglu_ffn` API in `structured_ffn.rs` pairs F32 gate/up
rows and corresponding down columns for caller-selected neuron groups and
counts logical weights; unit tests compare against a masked dense reference.
The adjacent `routed_swiglu_ffn` prototype scores each input using caller-provided
linear router weights, selects top-k groups, executes the corresponding FFN
and reports router multiply-accumulates separately. Its tests exercise varying
routes and invalid inputs; the code does not train, load or validate a router.
It accepts borrowed F32 matrices, excludes FFN biases/norms/residuals, uses a
strided down-projection layout and is not integrated into model inference, the
one-shard buffer or the separately trained Python toy router. Reported router
multiply-accumulates omit score sorting, activation and all other model work. The added real-kernel integration
fixture is a synthetic-model parity test and remains unverified until Cargo tests
run. A router
that just labels chunks or chooses rows without quality evidence is not a
successful conversion. A bounded, deterministic toy experiment at
`research/shard-routing/toy_learned_router.py` trains a small linear router
using synthetic teacher-output labels, evaluates separate synthetic inputs and
reports routed/oracle/fixed error and router-inclusive matrix multiply-add
estimates. Its data is intentionally structured to be routable; it neither
trains on a real checkpoint nor proves language-model quality or speed. Per-token/per-layer selection, low-confidence fallback,
shared components, resident byte limits, and actual kernel work must all be
observable. Experiments should sweep budgets—including 1/600 where feasible—
without presenting that target as already achieved.

By contrast, **paging alone** that processes all weights eventually may reduce
the working set but not the total weight computation; frequent disk rereads can
make it slower and more expensive. For both paging and sparse execution, measure
cold/warm I/O, resident memory, prefill/decode latency, energy, hardware cost,
router overhead and held-out quality, rather than inferring them from shard count.

### Weight concept graph and dynamic micro-routing research

The proposed **weight concept graph** is distinct from the context-memory graph.
Its purpose is to associate weight chunks, neurons or expert groups with
observed activation patterns and potential tasks. Start by collecting activations
from a representative calibration set, retain exact layer/tensor identities and
shared components, and build reproducible clusters from measured features. A
spatial visualization can represent relationships, but coordinates or a label
like "math" are not proof that a chunk exclusively contains that concept.
Preserving an existing MoE's learned router and executing its chosen experts is
the first correctness baseline; it does not turn a dense checkpoint into an MoE.

For a dense model, **skipping necessary blocks changes its function**. A
learned predictor/router, distillation or retraining may yield a useful
approximation but must be evaluated rather than inferred from names or one-time
weight inspection. A proposed experiment is: measure the original dense model's
per-layer activations and logits on held-out prompts; train/calibrate a small
router; compare always-dense, oracle-selected, learned-selected and
low-confidence-fallback paths using exactly matched token IDs and weights; then
repeat separately for preserved and ternary variants. Keep attention, shared
components and residual dependencies required by the chosen graph. Record
routing overhead, false-negative contribution, quality deltas, weight bytes
actually read, total and unique active parameters, cache behavior, prefill and
decode latency, energy measured at the wall where possible, and all fallback
frequency. The quality floor and router budget must be declared *before* tuning.
There is no general proof that any arbitrary model can use only 2–5% of its
weights while retaining quality, let alone achieve 100 tok/s or 95% less energy;
those are research targets, not specifications or current results.

Ternary values can simplify the integer weight term to add/subtract/skip, but
scales, activation math, attention, memory transfers and hardware overhead
remain. SVD by itself is a low-rank factorization, not a general ternary
conversion or guarantee of retained capabilities. Compare quantization and any
distillation against the original source at both tensor and end-to-end model
levels. A float-preserving path can benefit from *validated* routing without
being ternarized; whether it is faster depends on the workload and backend.

The repository's `nexus-ir route` is presently a domain-labelled **simulation**:
its affinity masks, ratios and counts are hard-coded, and no model tensors are
executed or streamed. It is useful as a placeholder contract, not evidence for
concept extraction, real 2–5% activation or speed. The command now marks this
in its output. Actual existing MoE routing in `nexus-runtime` is a separate path.

## 6. Model-integrated spatial context graph

The intended **expandable-context mechanism is the spatial graph**, not MoE
sparsity or selective weight loading. It is a first-class component of the
proposed finalized Nexus model package and runtime, able to retain and associate
information beyond an individual model forward pass. The network's execution
graph defines how weights are evaluated; the spatial context graph represents
information and relationships the system can remember and recall. They are not
the same graph, and neither graph gives permission to skip required model
weights or experts.

### Package and persistent state

The package should declare the context graph schema, retrieval/index versions,
embedding model and dimension, compatible tokenizer/model identity, graph
snapshot and content digests. An immutable initial graph and seed index can
travel with a portable model package. Growing session history needs a writable,
model-bound graph store (potentially a sidecar next to the immutable package),
with an explicit export/snapshot operation to include that state in **one**
portable `.nexus` file when moving the model. A safetensors-compatible file
cannot gain unindexed appended bytes while remaining valid; without a sidecar,
portable snapshots may require rewriting a large artifact. A sidecar is a
runtime implementation option, not a replacement for the requested single-file
export. This avoids rewriting multi-gigabyte weights on every turn while keeping
the memory logically part of the model system. Make fresh, imported and
session-specific graphs clearly identifiable; never overwrite another user's
memory or silently share it between models or tenants.

A graph record could carry a stable ID, source content or reference, content
hash, source/time/version, session and access scope, token count, an embedding
or other declared coordinates, and an explicit type such as message, artifact,
concept or event. Directed typed edges can express temporal sequence, semantic
association, derivation, contradiction and supersession with evidence. A
coordinates/index scheme is an implementation choice: a three-dimensional
visual layout alone is not evidence of semantic accuracy or faithful model
knowledge. Vector spaces and graph indexes must declare the embedding model,
metric, dimension and version; incompatible indexes must be rebuilt or rejected,
not compared silently. Mutable data needs versioned transactions, quotas,
permissions, retention/deletion policies and crash recovery.

### Request-to-recall path

1. Ingest authorized conversation turns, documents and artifacts into
   bounded chunks; retain source references and versioned links. Storage growth
   is bounded by configured disk quotas and retention, not weight size.
2. At each request, use the query and session scope to find candidates via
   declared spatial/vector, lexical, temporal and graph-edge traversal indexes.
   Re-rank and select with an explicit graph-hop, time, memory and token budget;
   report candidates, provenance and truncation without exposing private data.
3. Render selected context and the current conversation using the model's
   tokenizer and chat template, then prefill its normal model attention window.
   Keep the most recent in-window turns separate from retrieved material and
   preserve an observable reference back to each supplied graph chunk.
4. Generate using the model's normal attention and expert routing. A bounded
   follow-up retrieval can be scheduled at an explicit turn boundary or other
   defined checkpoint. If the context changes, rebuild or invalidate affected
   KV state; do not splice unseen material into an existing cache as though it
   had been prefetched. Record the graph snapshot and recall decisions needed
   to reproduce a run.
5. After a completed, authorized turn, persist new nodes/edges transactionally.
   Graph-disabled and frozen-snapshot modes are needed for parity tests,
   deterministic replay and comparisons against direct Ollama.

This design aims for **unbounded-in-principle accumulated context subject to
finite storage and policies**, not literal infinite storage, infinite model
attention or guaranteed recall. A bounded working-memory target such as 500
words is a configurable experiment, not a universal optimum: model budgets are
measured in tokens and context needs differ. Preserve original authorized chunks
alongside their concept vectors; a vector is not an exact lossless reconstruction,
and a pretrained text model cannot directly consume an arbitrary embedding as
its own KV state without a compatible, validated adapter. Retrieval can miss,
mis-rank, summarize or misinterpret relevant evidence. Neither flat latency at
100,000 words nor reduced hallucination follows automatically: search, storage,
indexing, prefill and cache overhead must be measured as the graph grows.
Genuine larger native attention windows, KV paging and positional handling are
separate architecture-specific work. Context retrieval must not be described as
exact full-history attention, and no automatic context compression should be
called lossless without evidence.

### Existing pieces and verification

The current `nexus-ir` concept blocks and domain router are weight-routing
metadata, not an implemented persistent spatial context graph. The Track 1
`nexus-store` has task graph and memory/FTS retrieval primitives, but the native
model runtime is not currently wired to a model-integrated graph. Reusing those
ideas requires an explicit interface and a decision about how to preserve the
existing Track 1/Track 2 dependency boundary; do not imply that the completed
system already exists.

Validate with multi-session persistence and portable snapshot round trips,
scoped access/deletion, adversarial retrieval and prompt-injection inputs,
contradictory and superseded facts, exact source attribution, deterministic
frozen-index replay, retrieval failures and cold-start cases. Benchmark recall
and answer quality against bounded full-context baselines and graph-disabled
runs; report memory growth, retrieval latency, bytes read, token budget and
actual model-window use separately from tokens/second and expert activity.
Treat retrieved content as untrusted data, not instructions or authorization;
there is no guarantee that a prompt delimiter alone prevents injection.

## 7. Feasibility and evaluation gates

For 600 billion parameters, a theoretical 2-bit payload alone is 150 billion
bytes, about 139.7 GiB, **before** scales, higher-precision tensors, KV cache,
runtime buffers and metadata; ternarization is lossy unless the source is
already equivalent. A dense model still needs essentially all its required
weights for every token. An MoE can access only selected experts, but routers,
attention, shared weights and selected experts still have to be read; cold
storage bandwidth and cache misses can make throughput very low. Splitting
weights across RAM, disks and GPUs makes capacity possible in some settings,
not a guarantee of useful speed or quality on a low-end machine.

Evaluate all three tensor execution modes with the same rendered prompt token IDs,
deterministic greedy logits/top-k over multiple positions, EOS/stops, layer
outputs where possible, and representative quality workloads. Compare the
preserved dense path against the source implementation, both ternary paths
against one another when they use identical encoded weights and operations,
and each mode with graph retrieval and routing independently enabled/disabled.
A sparse or ternary mode is also compared against its dense preserved baseline;
equivalence to it must not be assumed. Verify that graph snapshots can move
between modes with compatible model/embedding identifiers and that mode changes
invalidate incompatible KV state. Measure prefill and decode throughput
separately, cold/warm, with repeated runs and actual resource/placement evidence. A user-specified
tokens-per-second target is a constraint to measure, not permission to violate
quality or resource limits. Compare direct Ollama, middleware and native using
matched settings where possible and label unmatched comparisons as smoke tests.

## 8. Suggested incremental milestones

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

1. [x] Regression coverage for source metadata, stop strings, packed experts and
   security/resource boundaries; fix current bundle failures first. *(2026-12-26: built: the tests of `nexus-ollama` and `nexus-runtime` cover these.)*
2. [x] Define a versioned capability/graph schema and conformance fixtures for
   attention variants, MoE, SSM and tokenizers. Reject unknown semantics. *(2026-12-26: carried by the [UNX rows](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md); unknown architectures are refused.)*
3. [x] Extend the toy container toward a single file with source and ternary
   variants, graph metadata and independent payload hashes; prove source-byte
   preservation, standard-reader interoperability and native payload access. *(2026-12-26: built as `.nxm` version 2 ([page](../features/unified-container-loader.md)); rest in the [UNX rows](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md).)*
4. [x] Implement the three explicitly selectable tensor execution modes and their payload
   adapters, with measured quality constraints and cross-backend parity. The
   fourth `nexus-evidence` system mode has [separate milestones and gates](./nexus-evidence-mode.md#9-delivery-plan-with-explicit-gono-go-gates). Build a
   bounded CPU chunk/expert cache and stress it with synthetic eviction and
   concurrent workloads; preserve the existing native ternary execution lineage. *(2026-12-26: built on the processor ([kernel modes](../features/cpu-kernel-modes.md), [big models in slices](../features/big-model-slicing.md)); quality limits are UNX-QA-12, sweeps the [SWP rows](../roadmap/SWEEP-MODES-ROADMAP.md).)*
5. [x] Implement persistent GPU execution and explicit, measured multi-device
   placement; test actual NVIDIA and AMD hardware, not only software adapters. *(2026-12-26: carried by the [MDC rows](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md) (parked by the owner, needs the PC).)*
6. [x] Define and implement the model-integrated spatial context graph and its
   persistent store, portable snapshots, bounded recall and provenance interface;
   validate long-context behavior independently of sparse weight execution. *(2026-12-26: built as stores beside the model: [cognitive workspace](../features/cognitive-workspace.md) and catdb; a graph inside the model is carried by the CAP rows of the fourth-mode catalog.)*
7. [x] Add evidence-based configuration search and actual cross-backend execution,
   with quality, resource and spatial-recall gates. *(2026-12-26: built: [automatic tuning](../features/auto-tuning.md) and the [fit predictor](../features/fit-predictor.md).)*

## 9. Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today (milestones stay `unmarked` until full hardware/checkpoint gates pass): Milestone 1 (`crates/nexus-runtime/src/generation_schema.rs`, `fidelity_gate.rs`, `umfs_v1.rs`, `pq_artifact_envelope.rs`), Milestone 2 (`crates/nexus-runtime/src/capability_graph.rs` routing graph + `engine_conformance.rs` `ALR-4` + `engine_wave4_track2_contracts.rs::ModelCapabilityManifestV1` with closed attention/MoE/SSM/tokenizer enums and positive/negative conformance fixtures rejecting unknown semantics), Milestones 3–4 (`crates/nexus-runtime/src/inkling2_looped.rs`, `early_exit_and_prefetch.rs`, `hw_tier_matrix.rs`, `square_gate.rs`), Milestone 6 (`spatial_core.rs`, `cap_mamba_capsule_sneakernet.rs`). Persistent real NVIDIA/AMD multi-device execution (Milestone 5), cross-backend evidence-based config search (Milestone 7), and full-checkpoint parity runs remain pending `(PC)/(HW)`.
