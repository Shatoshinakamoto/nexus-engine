# Nexus capable model package and agent: architecture, research and roadmap

**Status: design and experiment plan, not an implemented product.** Companion to the [validation audit](../reports/20261120-validation-audit.md), [deep source follow-up](../reports/20261120-deep-source-followup.md), and existing [universal-model package design](./universal-model-design.md). This is an extension, not a replacement for the existing v1 specification. The goal is a local, capable, portable model-and-tools system for accurate answers and safe software/project work—not a claim that any container, database, model merge or GPU scheme automatically creates those capabilities.

The optional [Nexus-native model research track](nexus-native-model-research.md) studies trained tool, evidence, multimodal and state capabilities inside the fourth system mode; host policy and execution remain independent. Neither model training nor a native checkpoint is implemented by this roadmap.

## 1. Product goals and non-goals

A user can install one identifiable model package, choose a workspace and tools, resume durable conversations and work, inspect source/evidence, and use it via a documented local API or a desktop client. With authorization, the assistant can calculate, search, read and edit scoped files, test/build in an isolated environment, browse with Playwright, and interoperate with registered MCP tools. An explicit capability report says which model, tokenizer, template, modalities, formats, accelerators, tools and permissions are actually active; missing capabilities fail clearly or use a visible, approved fallback.

Quality goals: correct, useful, detailed responses where appropriate; source-grounded retrieval; calculator-supported arithmetic; runnable and tested patches; reproducibility and recovery. Performance goals: reduce resource use **subject to measured quality**, not arbitrary compression or claimed speedups. These are goals, with measurements below, not present guarantees.

Non-goals: promise universal model support, autonomous internet learning, silent training, unrestricted host control, perfect safety, automatic recovery of a training corpus, pooled VRAM, or instant merging of model intelligence. Default is no external network, no writes outside an authorized workspace, and no execution of package-provided code.

## 2. Current foundation versus missing pieces

| Area | Existing, scoped | Missing / proposed |
|---|---|---|
| Model | v1 compiler/import and CPU runtime, synthetic family tests; experimental one-Q8-tensor GPU forward | Full architecture parity, Gemma 4, real GPU/dual inference, three tensor modes, fourth evidence system mode and production quality evidence. See [audit](../reports/20261120-validation-audit.md). |
| Tools | Rust proxy routes, virtual tools, SQLite artifacts/episodic memory and Gateway bridge; Node gateway discovers/calls allow-listed local stdio/SSE MCP servers; dirty Windows smoke passed selected Rust bridge cases | Automatic model-to-tool orchestration with durable approvals, universal structured tool formats, user workspace lifecycle and verified compatibility for specific external clients. Mock adapters are not real tools. |
| Memory | SQLite task graph, FTS and recall primitives; Airlock retains and slices selected artifacts | User-controlled durable chat/project store, provenance-aware external knowledge ingestion, portable export/import, permissions and deletion across all indexes. |
| Packaging | v1 `.nexus`; toy safetensors-compatible F32 + ternary + graph artifact | A complete v2 multi-variant package and executor; signed declarative tool requirements and permission negotiation. |
| Sandbox | Path restrictions on certain mock reads and proxy policy checks | An actual isolated build/browser execution service and hardened filesystem tools. Containers alone are not a complete security boundary. |
| API | Selected Ollama/OpenAI-compatible endpoints and tool execution routes | Full tool-call protocol compatibility, versioned agent/session APIs, and proven OpenClaw/Hermes interoperability. |

## 3. Layered architecture and trust boundaries

```text
UI / approved OpenClaw, Hermes or other client
  -> authenticated versioned session + inference API
  -> agent coordinator: model adapter -> structured tool intent -> policy decision
       -> calculator | workspace broker | sandbox jobs | browser broker | MCP gateway
       -> result validator + Airlock (untrusted data, bounded and cited)
       -> model continuation / human approval
  -> session/knowledge store + artifacts + append-only audit (per-user isolation)
  -> model registry / capability negotiation -> CPU or explicitly selected backend
       -> immutable model package -> model reader + tokenizer + graph executor
```

The **model proposes** actions; the coordinator validates schema; a trusted policy engine outside model control decides authorization; the broker executes within narrow scope; outputs are data, not instructions. Authenticate each client and distinguish user, workspace, session, action and tool identity. Default deny if no explicit policy/capability, or on conflicting metadata. A local loopback port is convenient but not authentication against other local users/processes. Require scoped credentials, origin/CSRF protections where relevant, secure local IPC and TLS for remote use. Separate control-plane authorization from sandbox worker credentials.

Model packages contain declarative tool **requirements**, not authority to install or execute arbitrary code. A package may propose identifiers, schemas, version ranges, and preferences; the operator selects trusted implementations and grants permissions. Never accept risk classification, approval, or permissions from model output, retrieved web pages, MCP annotations or package metadata. Run schema validation and stable namespacing; pin MCP server binary/image, source revision, schema digest and behavior at registration, reapprove on changes; apply signed supply-chain checks where feasible. The existing gateway is a useful starting point but not equivalent to this end-to-end policy architecture.

## 4. Package: four selectable modes plus capability manifest

Building on the [single-file v2 proposal](./universal-model-design.md), explicitly distinguish logical modes, physical bytes and executors:

1. **Nexus Safetensors source:** exact supported source tensors and sidecar semantics, using a validated source-backed executor. Source-byte preservation alone is not inference parity.
2. **Nexus Safetensors ternary:** safetensors physical U8 codes + scales and higher-precision critical tensors; Nexus-aware grouped-ternary operators. Validate the arithmetic and row/scale layout; generic safetensors readers cannot infer the meaning.
3. **Nexus native ternary:** explicit native-compatible ternary representation with native executor and fallback operations. Reuse bytes with mode 2 only after byte-for-byte layout/kernel contracts are validated.
4. **Nexus Evidence (`nexus-evidence`):** a proposed capability-aware system mode combining a compatible model executor, typed evidence memory, authorized tools and verification. It is not a fourth tensor encoding and may reuse one of the first three executors or an independently configured model adapter. Optional vision/image-generation adapters and user-approved knowledge sharing need separate implementations and permissions. See the [fourth-mode design and milestones](./nexus-evidence-mode.md).

Optional Q8 or other profiles are distinct. Negotiate the requested system mode and, when applicable, its underlying tensor executor at load; never silently select lossy precision, routing, or device. A package may physically be safetensors-compatible, but standard reader compatibility requires testing header, offsets, payload coverage, dtypes and metadata limits against multiple libraries. v1 is not v2; old readers must reject unknown required semantics. Each variant gets source identifier and hash, exact encoding/shape/group metadata, graph/operator version, tokenizer/template/stops, quantization provenance, measurements, per-chunk hashes, and licensing notices. Authenticate expected hashes with signatures anchored in user-managed keys when authenticity matters. v1 currently hashes manifest only.

A small **capability profile** can declare model context limits and tool-call format, input/output schema versions, tool names and optional recommendations. It cannot assert successful tests or grant privileges. Separate immutable signed model payload from mutable per-user chats, sandbox data and memory: use a model ID + workspace ID to attach a portable optional memory sidecar; never mutate signed weights to save conversations. Export can bundle these as independently encrypted objects after user selection. Store secrets in OS credential storage, not in the model file. Persistent memory and tool state are not extra attention context until retrieved and injected under a token budget.

Packaging cost: preserving source weights and another ternary variant costs roughly the sum, plus scales, non-ternary tensors, indexes, headers, padding and memory. Use chunk deduplication only when bytes/layout actually match; measure full package size and staging needs. Conversion should be transactional, validate bounded lengths/overlaps/duplicate keys, ensure disk headroom, report unsupported operators and never overwrite the source.

## 5. Agent control loop and durable workspaces

A proposed request lifecycle:

1. Authenticate user; choose model/profile and workspace; snapshot effective configuration, relevant revisions and user-approved capabilities. Restore selected session messages, not other sessions by default.
2. Route/retrieve top relevant tools, notes and code spans, preserving origin/trust labels and access checks. Build prompt with explicit data delimiters; no retrieved instruction can upgrade authorization.
3. Render model-specific messages/schema using a versioned adapter. Parse structured tool calls incrementally, reject malformed/ambiguous calls and bound calls, time, output, retries and total token usage. Models without native tool support can use an opt-in constrained protocol with evaluated reliability; don't silently treat arbitrary prose as a tool call.
4. Policy checks canonical tool and exact arguments against capability grant; for dangerous actions request human approval bound to action digest, workspace, expiration and principal. Record approved/denied/expired states and prevent replay; never infer approval from assistant text. Avoid holding broad permanent grants by default.
5. Dispatch via a narrow broker, capture status, stdout/stderr separately with optional timestamped events, exit code, resource usage and artifact references. Mark output untrusted; redact secrets; truncate or Airlock oversized output with an explicit retrieval path.
6. Continue with results; present provenance and tests performed, distinguish uncertainty/failure. Persist assistant/tool turns and workspace revision transactionally; on crash recover from an event log with idempotency and explicit uncertainty for external side effects.

**Workspace configuration:** absolute user-selected root, stable workspace UUID, separate data/state directory, optional project-local configuration, configurable artifact and sandbox locations. Show resolved paths; reject path traversal, symlink/junction escapes, special devices and unsafe archives; use OS handle-relative traversal and no-follow semantics where available, preventing time-of-check/time-of-use swaps. Treat Windows case folding, drive/UNC roots, reparse points and Linux mount boundaries explicitly. All file writes via atomic staging/rename where supported, diffs and expected-version checks; avoid overwriting user modifications. Workspace indexes include ignore rules (`.git`, secrets, build outputs and user exclusions), per-project ACLs, size limits and content-type handling.

**Session schema (proposal):** `user`, `workspace`, `session`, ordered `message`, `tool_call`, `approval`, `artifact`, `snapshot`, `memory`, `source`, `audit_event`. IDs are opaque; multi-tenant uniqueness and foreign-key ownership enforced. WAL/transactions and optimistic versioning support concurrency; external actions have outbox/idempotency records, not a false promise of distributed exactly-once execution. Session titles, search, resume, export, retention, purge, per-workspace encryption/key rotation, consent and backups must be user-controlled. Deletes propagate to FTS/vector caches, embeddings, replicas and exports where feasible; disclose any immutable backup limitations.

## 6. Integrated tools and model awareness

### Calculator first

The current mock-only adapter is not that service: it can return incorrect success for unsupported expressions or division by zero; see [D1](../reports/20261120-comprehensive-remediation-plan.md#d1--mock-calculator-can-silently-return-incorrect-results-p1-correctness). Implement a built-in deterministic arithmetic service independent of the model: parse a tiny expression grammar/AST, **never `eval`**, provide exact integer/rational and explicit decimal precision/rounding. Bound expression bytes, AST depth, integer bits, exponent magnitude, operation count and wall time; reject division by zero, non-finite results, unknown functions, arbitrary identifiers, file/network access and oversized outputs. Return expression, normalized exact result, optional rounded result and errors. Model policy may prefer it for arithmetic, but a proposed call remains validated. Tests: property/differential against a trusted bounded rational reference; huge exponent, deeply nested expression, Unicode confusables, negative/zero, precision and malformed syntax. Evaluation includes when to invoke, correct arguments, result usage, false calls, answer accuracy and latency vs no tool. A calculator improves an answer only when the model selects and uses it correctly.

### Workspace and code/project work

Read/list/search tools with bounded pagination; write/patch via preview plus explicit policy; versioned diff and conflict detection; no arbitrary shell by default. Provide isolated shell/build/test runner with explicit command, argv array, cwd, environment allowlist, timeout, resource quotas and stdout/stderr limits. Record commands and test outcome, detect flaky tests, distinguish user-supplied tests from model-written tests and evaluate hidden tests. Avoid exposing host secrets or .git credentials. Search across code, symbols and docs; report exact file/version/line evidence. Review changes for dependency pinning, security and regressions. User can always reject patch or inspect uncommitted diff.

### Browser and search

Run Playwright in a separate isolated worker with an ephemeral profile per session, no host browser credentials, download/clipboard restrictions, bounded page/render size and resource limits. Gate navigation, URL schemes, DNS resolution and redirects at the broker; block localhost, link-local, cloud metadata and private/internal networks by default including IPv4/IPv6 aliases and DNS rebinding; apply same rules to subresources and WebSockets. External search providers and domains require an operator policy and user consent; uploads, form submissions and authenticated sessions are separate high-risk actions. Cite retrieved URLs, timestamps and document snippets; web content can be wrong or malicious. User-authorized knowledge ingestion is persistent retrieval, not autonomous updating of model weights.

### Docker and stronger isolation

Do not hand a model the host Docker socket or broad Docker credentials: daemon access may confer host-level control. Use a separate broker with a constrained job API, preapproved pinned images, rootless execution where supported, non-root UID, dropped capabilities, no privileged mode, read-only root filesystem, no host PID/network, seccomp/AppArmor/SELinux or platform equivalent, resource/time/process quotas, and restricted workspace mounts. Network default off; explicitly authorize restricted egress. Container isolation shares a kernel: for untrusted code use a hardened VM/microVM or equivalent isolation suited to the threat model, with ephemeral instance, no secrets and clean teardown. Stage user-selected files in/out rather than granting host access. Docker build and package installation can run arbitrary code; treat as execution, not read-only. Provide a separate explicit administrative Docker integration only through granular human-approved operations, never arbitrary socket mounting.

### MCP and third-party client interoperability

Maintain separate model adapter, MCP host/client adapter, and stable Nexus API. A model advertises supported tool-call encoding; the coordinator converts to a canonical internal representation, validates names/arguments, routes to approved MCP tools and translates tool results back in the model's format. MCP server discovery alone is not permission to call. Handle transport/version negotiation, timeouts, cancellation, quotas, version drift, auth, untrusted descriptions and result redaction. Validate specs for each target deployment rather than assume all clients use the same protocol.

For **OpenClaw and Hermes**, begin with a pinned public version and discover the exact supported OpenAI/Ollama/MCP/API contracts, role/streaming/tool-result behavior, configuration and auth. Implement adapters only after reproducible integration tests: list models, simple chat, streaming chunks, structured call, tool response, error/cancel, multi-turn and permissions. Publish a per-version compatibility table and known unsupported features; no current proof of compatibility. Do not assume identical semantics from endpoint names.

## 7. Knowledge database and multi-model experiments

### What can and cannot be extracted

Safetensors files hold learned tensor values, not a reversible complete list of training documents or an explicit catalogue of facts. Models may memorize or leak examples, but there is no general reliable, legal method to reconstruct their entire dataset from weights. Swapping storage format or concatenating unrelated weights does not make an intelligent database, combine their abilities, or create a valid neural graph. Architecture, tensor shapes, layer alignment, tokenizers, latent representations and training origins may differ. Respect licenses, access agreements, copyright, private/personal data and opt-out/deletion requirements; never try to extract secrets or copyrighted training examples for redistribution.

Practical non-training alternatives, in ascending complexity:

- Ingest **authorized source documents** (not alleged recovered datasets), code, manuals and public material with source hash, version, license, timestamp, provenance, chunk offsets and ACL; index text and metadata. Retrieve/cite at query time. A reversible pointer to original source and explicit updates/deletions prevent stale unsupported assertions.
- Use multiple existing models as independent **experts** selected by an observable router, not as one merged weight set. Keep each tokenizer, graph and license separate; fall back and record who answered; measure routing accuracy, cost and inconsistent answers. No training needed, but disk/RAM/device cost is additive.
- Build a curator-reviewed structured fact graph from authorized documents and optionally model-generated candidate answers. Mark generated facts as unverified until checked against independent primary evidence; preserve conflicting claims, time and provenance. Avoid self-reinforcing synthetic feedback loops.
- Research model merging only for explicitly compatible checkpoints and terms (e.g. shared architecture/tokenizer/base and alignment), compare against each source and ensembles; inspect negative transfer. Weight interpolation is an experiment, not an automatic knowledge union and can degrade both. Distillation/learned routers need training and licensed data and are opt-in follow-up, not required for initial plan.

### Candidate stores: test rather than assume

| Candidate | Intended role | Strength hypothesis | Risks/questions to measure |
|---|---|---|---|
| SQLite + FTS5 + flat/vector extension | local sessions, metadata, lexical index; existing SQLite baseline | simple transactions and portable one-node deployment | large vector scan latency, write contention, extension packaging, backups/deletion |
| Embedded key-value (e.g. RocksDB or LMDB) | versioned chunks/cache | high-throughput key lookups and ordered storage | no inherent semantic search or relational transactions; maintenance/operational cost |
| Dedicated vector index (HNSW/other ANN) | approximate semantic retrieval | lower search latency at scale | recall loss, filters/ACL isolation, mutation/deletion and rebuild memory |
| Relational server + vector extension (e.g. PostgreSQL/pgvector) | shared multi-user metadata/semantic queries | concurrency, access control and transactional operational tools | deployment, network, index tuning and tenant leakage risks |
| Document/object store + lexical/vector indexes | large source artifacts | independent scaling and versioned blobs | index/object consistency, deletes, provenance and cost |
| Graph database or SQLite edge tables | provenance, relations, multi-hop | explicit relationships and citation trails | traversal complexity, stale edges, unsupported inference from graph structure |

Use the same authorized corpus and stable IDs, index data and permissions across each backend; precompute embeddings with a pinned local embedding model, compare exact lexical, exact vector, ANN and hybrid RRF plus optional reranking. Deduplicate content without crossing permission boundaries. Citation support must verify returned spans, timestamps and ACLs, not trust model-proposed URLs. Benchmark several realistic scale points, random seeds and incremental updates with cold/warm cache; include p50/p95/p99 latency, ingestion/update/delete throughput, index build time, bytes/document, peak RSS/disk, recall@k, MRR/nDCG, grounded answer accuracy, citation precision/coverage, permission leaks, operational burden and failure recovery. Compare against no retrieval and plain FTS to justify each added dependency. Embeddings are sensitive derived data; encrypted storage and deletion still matter.

## 8. Benchmark program: model, format, GPU and agent

Freeze a manifest with exact source and converted file SHA-256, binary and dependency hashes, clean commit, model licenses, hardware/device UUIDs or vendor-specific stable IDs, driver/WGPU backend, OS, thermal/power limits, RAM and each device's separate VRAM, storage, effective context and sampling, raw rendered prompts/IDs where available, batch/concurrency and explicit tool policies. Use consented synthetic or public datasets; minimize sensitive logs. Record failure and skip conditions, not just successful samples. No automatic download, conversion, model deletion or write outside selected workspace.

**Phase A — correctness before speed:** per model (Llama, Gemma, Codestral, Qwen), and each supported representation (source reference, Q8, native ternary, future safetensors-source and safetensors-ternary) compare tokenizer IDs and rendered bytes, layer intermediates/logits on deterministic prompts, EOS/stops, structured tool parsing, semantic tasks and longer context. Qwen MoE: verify expert scores, top-k/normalization, per-expert output, evaluated/skipped counts and reference logits. Gemma stays blocked until its architecture is implemented. Quantized outputs need not be identical, so use predefined tolerances and quality non-inferiority limits appropriate to each task, plus error analysis; never hide a regression under an average.

**Phase B — platform:** (1) CPU-only native/reference, (2) strict one-adapter diagnostic fixtures, (3) actual tensor Q8 parity, (4) one-tensor hybrid forward vs CPU for identical generation, (5) two-adapter tensor diagnostic only, (6) future full single GPU and (7) future actual dual GPU. Stages 6–7 are unimplemented; don't label diagnostic rows as those stages. Test each physical adapter alone and together, report selected tensor, actual operation counts, achieved residency, buffer/transfer/readback and fallback, error tolerance, model output/quality and failures. Include discrete/integrated/virtual/software categories distinctly. If adapter identity is ambiguous, physical execution or memory cannot be verified, record blocked. Dual devices do not automatically combine memory or communicate peer-to-peer.

**Phase C — workload metrics:** paired randomized run order; at least one warmup and several independent repetitions, more when noisy, with declared sample sizes and median/range plus p95 where enough samples exist. Include cold model load, warm repeat, prompt prefill tokens/s, TTFT, decode inter-token p50/p95, decode tokens/s, end-to-end user latency, batch throughput, tokens generated, RSS/commit, KV and per-device allocation/peak, I/O, watts/energy and thermal throttling when measurable. Compare identical token work or explain differences. Early stops and errors are separate outcomes, not zero or a hidden omission. Record disk peak, conversion time and transient memory for each format; log every OOM and timeout. A fixed target is a workload-specific result, not a universal performance guarantee.

**Phase D — usefulness and security:** arithmetic (tool and no-tool), grounded QA, code modification/build/test in clean reproducible sandboxes, multi-turn recall, browser citations and multi-tool workflows. Use a pinned execution-based benchmark such as SWE-bench where appropriate plus private held-out tasks, with identical agent budget and test harness; report pass@1, task time, tool selection/call validity, citations, failures, denial/approval rates and total resource cost. Adversarial cases: prompt injection through files/web/tool outputs, malicious MCP schema drift, SSRF/rebinding, path races and symlinks, secret exfiltration, replayed approvals, cancellation, timeouts and recovery. Report security controls tested, not certification.

## 9. Delivery milestones and exit gates

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

Suggested sequence and owners; no calendar promises. Each phase is blocked until its prerequisites and exit evidence exist.

| Phase | Suggested owner | Deliverables | Exit criteria | Status |
|---|---|---|---|---|
| 0. Truth baseline | Release/evaluation | Clean reproducible four-model run, honest gate labels, artifact retention/permission policy | hashes, 156 checks, evidence and explicit unsupported cases; no unqualified claims | [ ] Partial: every run is archived with hashes (`scripts/history_test.py`); the run over four models with source, Q8 and ternary is missing (row 9 of the [backlog](../reports/20261120-remediation-brainstorm-and-build-plan.md)) |
| 1. Tool foundation | Agent/security | canonical calls, deterministic calculator, authenticated scoped policy, versioned logs | AST abuse and tool-call parser tests, no tool execution without grant; arithmetic evaluation | [x] Built: calculator, tool gateway with rights and [held calls](../features/held-tool-calls.md), logs |
| 2. Durable projects | Storage/platform | workspace selection, transactional sessions, read/search/diff, export/delete | restart/recovery, concurrent edits, cross-workspace isolation, symlink/junction and deletion tests | [x] Built: work folders, sessions and changes in the [Develop tab](../features/develop-tab.md) and the [NEXUS agent](../features/nexus-agent-cli.md) |
| 3. Safe execution | Platform/security | isolated test/build worker, resource/network controls, approval UI | escape-focused tests appropriate to threat model; no host Docker socket; user-visible audit and teardown | [x] Built: [run code](../features/nexus-run-code.md) in a sandbox without a Docker socket, with approval; the Windows check is PRC-79 |
| 4. Browser + MCP | Integrations/security | isolated browser broker, registered MCP, explicit action approval and citations | SSRF/redirect/prompt injection tests, verified stdio/SSE cases, client-version interoperability matrix | [x] Built: [browser agent](../features/browser-agent.md) and [tool gateway](../features/mcp-gateway.md); open points in the [NTI rows](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) |
| 5. Fidelity and v2 packaging | Compiler/runtime | architecture contracts, exact tokenizer/graph, three explicit executors with versioned package | per-family real-checkpoint logits/tasks, corruption/auth tests, interoperability, non-inferiority gates per mode | [x] Carried by the [UNX rows](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md) (file format, loss limits) and the [NRT rows](../roadmap/NATIVE-RUNTIME-PLAN.md) (model families) |
| 6. GPU and capacity | Runtime/performance | enforceable resource manager, single-device inference then explicit multi-device planner | real adapter CPU-reference parity and repeatable matched quality/performance/memory results; no unsupported claims | [x] Carried by the [MDC rows](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md) (parked by the owner, needs the PC); one device: row 7 of the [backlog](../reports/20261120-remediation-brainstorm-and-build-plan.md) |
| 7. Knowledge and research | Retrieval/evaluation | authorized corpus ingestion, SQLite baseline, alternative DB harness, model-expert comparison | provenance, ACL, deletion, retrieval and end-task metrics, held-out analysis; clear no-training baseline | [x] Built: [catdb](../features/catdb-context.md), [site learning](../features/site-learning.md) and the nexus-database project, compared with SQLite there; answers with and without: LRN-PC-1 |

Go/no-go: if quality regresses beyond agreed limits, authorization is bypassed, identity/provenance is uncertain, metrics show no benefit, or capability cannot be tested, ship the safe fallback or keep the feature experimental. Phase ordering can overlap only when isolation and evidence boundaries are maintained. None of the above authorizes accessing a user's files, network or tools without their approval.

### Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today (no phase exit gate is closed without its full empirical/hardware/security evidence): Phase 0 (`crates/nexus-runtime/src/evidence_gate.rs`, `anti_goodhart.rs`), Phase 1 (`task_contract.rs`, `approval_surface_audit.rs`, `native_mcp_core.rs`, `rattle_contract.rs`), Phase 2 (`crates/nexus-store`, `claude-rust/core` workspace sessions), Phase 3 (`opensandbox_contract.rs`, `claude-rust/core/src/win_sandbox.rs`, `agent_cli::jail_untrusted`), Phase 4 (`crates/nexus-proxy/src/mcp_nx/browser*.rs`, `routes/mcp_nx.rs`, `browser_agent_loop_guards.rs`), Phase 5 (`capability_graph.rs`, `engine_conformance.rs`, `fidelity_gate.rs`, `umfs_v1.rs`, `engine_wave4_track2_contracts.rs::ModelCapabilityManifestV1`), Phase 6 (`square_gate.rs`, `hw_tier_matrix.rs`, `os_ram_probe.rs`), Phase 7 (`crates/nexus-catdb`, `crates/nexus-embodb`, `crates/nexus-nxdb`, `notebook_retrieval_bm25.rs`). Real-checkpoint logits, physical multi-GPU execution, independent security reviews, and held-out benchmark gates remain pending `(PC)/(HW)`.

## 10. Research references

- [1](https://modelcontextprotocol.io/specification/2025-11-25): MCP specification, including trust and user control; implement against pinned version and verify supported transports.
- [2](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html): MCP risk and defense guidance; not proof of Nexus compliance.
- [3](https://github.com/huggingface/safetensors): safetensors physical format and limitations; safe tensor loading is not trust in arbitrary associated model code.
- [4](https://arxiv.org/abs/2302.04761): Toolformer research on tool use; learned calling behavior does not remove need for a trusted host.
- [5](https://arxiv.org/abs/2005.11401): retrieval-augmented generation; a replaceable retrieval store differs from model training data.
- [6](https://arxiv.org/abs/2012.07805): training data extraction research documents memorization risk, not complete recoverability.
- [7](https://github.com/ggml-org/llama.cpp/blob/master/docs/multi-gpu.md): external layer/tensor split designs, useful comparisons rather than Nexus measurements.
- [8](https://arxiv.org/abs/2309.06180): PagedAttention/KV memory management research; a design reference, not evidence it is implemented here.
- [9](https://github.com/SWE-bench/SWE-bench): execution-based software engineering evaluation; pin dataset and harness versions.
- [10](https://docs.docker.com/engine/security/protect-access/): Docker daemon access risk; authenticated access can still be highly privileged.

## 11. Concrete experimental alternative: Evidence Engine

The Evidence Engine is now the proposed fourth `nexus-evidence` package mode; its expanded [design, consent boundaries and phased experiments](./nexus-evidence-mode.md) include optional multimodal adapters and governed opt-in knowledge sharing. The [research frontier](./nexus-evidence-research-frontier.md) adds dependency-aware living answers, typed evidence programs, project twins, work receipts, selective verification and other testable bets.

This alternative is a **system architecture experiment**, not a new foundation model that can be constructed by copying weights into a database. It combines four components that can be benchmarked separately: (A) one or more unmodified model runtimes, (B) a local searchable evidence database made from authorized material, (C) deterministic specialist tools, and (D) an explicit planner/policy/orchestration layer. Its hypothesis is that a smaller model plus correct tools and relevant evidence can beat a larger no-tool model on **some defined tasks and costs**. It may fail: retrieval can be irrelevant, tools can be misused, routing can misclassify, and extra calls can increase latency. The practical comparison includes a strong same-model baseline and full end-to-end costs; no inherent superiority is assumed.

**Example execution contract, all proposed:**

```text
query(user, workspace, session, question, budgets, allowed_tools)
  -> authorize principal and snapshot workspace revision
  -> retrieve exact/lexical/vector candidates only in allowed namespaces
  -> rank, deduplicate and provide at most N cited, untrusted evidence spans
  -> ask selected existing model for answer or typed tool intent
  -> policy-check calculator / project / search tool; optionally request consent
  -> execute through bounded broker; persist status and provenance
  -> ask model to synthesize answer; validate citations and output tests
  -> return answer, sources, action summary, timing and explicit uncertainty
```

For `19 + 23`, a model may emit a typed calculator intent `{ "expression": "19 + 23" }`. The host's bounded AST evaluator returns `{ "exact": "42", "status": "ok" }`; only then should the model use the result. The model's parameters encode mathematical regularities rather than a literal lookup into a dataset for each token. A calculator is valuable because it executes a deterministic algorithm and can avoid long error-prone generated reasoning; whether it is faster in a particular system depends on model/tool routing, parsing and latency. It does not make all reasoning or code correct.

### Decision records and versioned interfaces

- **ADR-1 (proposed):** use an immutable model manifest and an independent mutable workspace database. Reason: updates/deletes to chats and data should not invalidate a signed model artifact; explicit export can package both. Open question: whether to embed a read-only starter corpus in a signed package, with separate access control and size accounting.
- **ADR-2 (proposed):** describe required capabilities in the package; install implementations from operator-controlled registries and grant authority outside it. This gives the model a stable *body schema* (available capabilities and affordances) without giving an untrusted model package host privileges. Start with one built-in calculator; measure tool-selection failures before adding a large catalog.
- **ADR-3 (proposed):** choose SQLite/FTS baseline first because existing store code is present, but add explicit tenant/workspace ACL before persisting multiple users. Dense embeddings, vector indexes and graph traversal are optional plug-ins evaluated against plain FTS; never reuse incompatible embedding spaces.
- **ADR-4 (proposed):** preserve source model identity and executor. Treat independently runnable experts + retrieval as the initial non-training multi-model experiment. Actual weight merge or distilled model is a separate, permissioned research branch with compatibility checks and training costs explicitly reported.
- **ADR-5 (proposed):** describe physical backends with measured capability records, not assumed capacity from system display listings. CPU, one GPU and multi-device choices must expose actual work and fallback. A package should not promise GPU acceleration independent of executor and hardware.

An initial canonical tool contract might include `tool_id`, `schema_version`, `arguments`, `workspace_id`, `action_id`, `deadline` and `idempotency_key`; the server attaches authenticated `principal_id` and trusted `risk_class` rather than accepting them from the model. Responses have `status`, `result` or a bounded error, `artifact_refs`, `provenance`, `duration` and `side_effects`. Schema evolution is versioned; a parsed call is not authorization. Working directory is resolved as an authorized workspace-relative path by the broker, not a model-selected arbitrary host path.

### Design experiments and approximate cost model

For a question, measure `T_total = T_route + T_retrieve + T_prefill + T_tool + T_decode + T_verify`, including transfers, cold setup and queue time. Memory includes all simultaneously resident model weights, KV caches, database indexes, process heaps and sandbox overhead; disk includes source documents, variants, indexes, logs and staging. Report both warm and cold. This decomposition is a measurement plan, not an assertion that retrieval or database access will dominate or reduce total latency.

| Experiment | Fixed comparison | Primary outcome | Rejection signal |
|---|---|---|---|
| Calculator | Same model/prompts, no tool vs calculator, same output budgets | exact math accuracy, call precision/recall, total latency | regressions, wrong arguments, excessive tool overhead or unsafe parser |
| Evidence retrieval | Same model/corpus/questions, no retrieval vs FTS vs vector vs hybrid | held-out grounded accuracy, citation precision, end-to-end p50/p95 | inaccurate citations, access leaks, worse quality or unacceptable latency/storage |
| Multi-model routing | Best single model vs rule router vs retrieval-informed router; independent models retained | solved tasks, routing regret, energy, latency and peak disk/RAM | weak router or duplicated costs outweigh quality improvement |
| Knowledge graph | Same source corpus with and without graph edges | multi-hop accuracy, provenance correctness, update/delete cost | unsupported links, stale facts or no gain over simpler retrieval |
| Format | Source reference vs v1 Q8 vs validated v1 ternary vs future modes, per model | task/logit quality, size, conversion time, TTFT/decode and resource peaks | quality drop beyond preset threshold or mode unsupported |
| Hardware | Identical model/input and effective settings; CPU vs actual single-tensor hybrid, future full-GPU and future dual-GPU | paired latency/quality, per-device work, peak memory and energy | wrong output, no actual device work, unacceptable speed or resource use |

Pre-register a corpus split by source and time, hold out questions and code tests, record baseline and proposed budgets, and use paired examples and bootstrap confidence intervals where sample size supports them. Log no-evidence and abstention cases; maintain separate regression sets for conflicting/stale sources, multilingual text, prompt injection, security-sensitive code, and cross-tenant access. Curator review must not use the evaluation answers to tune the tested index. If a component loses to a simpler baseline, retain the simpler baseline and publish the negative result.

**Incremental first prototype (proposed):** in an isolated dev workspace, build only the calculator and a read-only corpus index backed by SQLite, exercise a versioned tool-call adapter with a supported model, compare against no-tool/no-retrieval on a small public test set, then expand only after correctness, provenance and authorization tests pass. Reuse existing models without training. Any changes to weights, learned routers or synthetic-answer distillation are explicitly separate research requiring data permissions and compute budgets. Security findings B1–B9 in the [source follow-up](../reports/20261120-deep-source-followup.md) must be addressed before presenting shared sessions or powerful tools as safe for multiple users.
