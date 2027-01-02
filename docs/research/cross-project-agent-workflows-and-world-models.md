# Cross-Project Agent Workflows, World Models, and Research Directions

**Status:** architecture proposal and implementation backlog, not a claim that all proposed subsystems exist.  
**Owner:** NEXUS Engine architecture.  
**Scope:** Nexus Engine, P2P Network, TandemForge, 9router adapters, ARTEX boundaries, and optional research modules. Kairos-IDE is explicitly excluded from direct changes; Nexus Engine may publish stable interfaces for future consumption.

## 1. Executive direction

NEXUS should become the shared, secure orchestration and compute substrate for agentic applications. Applications should not independently invent incompatible task graphs, worker lifecycles, model routing, policy enforcement, and evidence models.

The common workflow contract should provide deterministic orchestration, dependency DAGs, untrusted agent workers, provider-neutral model selection, authenticated P2P execution, policy outside prompts, durable events/artifacts/checkpoints, cancellation, resource accounting, and independent verification before completion.

Existing middleware/workflow functionality is not evidence that the complete multi-agent scheduler described here is implemented. Every capability must be checked against code and tests before being marked shipped.

## 2. Research inputs

### 2.1 RSCode and native editor performance

References: [RSCode](https://github.com/rokartur/rscode), [video](https://youtu.be/6qOvjcLRq38).

The lesson is performance measurement across realistic workspaces, not a blanket recommendation to replace our editor architecture. A native shell can still lose if file watching, indexing, or extension initialization blocks the first usable editor.

Adopt this benchmark methodology in editor-facing projects:
1. Record process start, first usable editor, workspace discovery, watcher readiness, extension readiness, and idle CPU/memory separately.
2. Benchmark fresh clones and large dirty workspaces with nested repositories, symlinks, generated output, dependency trees, and ignored folders.
3. Respect ignore rules before registering watchers; use lazy traversal, bounded concurrency, cancellation, and backpressure.
4. Report p50/p95 and peak resource use across repeated cold and warm runs.
5. Preserve existing VS Code extension compatibility unless measured evidence supports a deliberate migration.

This is a performance research track only. No editor replacement or IDE repository migration is authorized.

### 2.2 Dynamic multi-agent workflows

Reference: [Claude Code dynamic workflows](https://claude.com/resources/articles/introducing-dynamic-workflows-in-claude-code).

Adopt dynamic decomposition, bounded fan-out, independent review, and deterministic synthesis. Do not assume parallel agents automatically improve quality. The orchestrator must be conventional, auditable code. Models may propose plans and work products; trusted code controls scheduling, permissions, retries, budgets, cancellation, and acceptance.

### 2.3 Connectome-inspired research

References: [Male CNS connectome](https://male-cns.janelia.org/), [Google Research overview](https://research.google/blog/a-connectomics-milestone-mapping-the-complete-male-fruit-fly-brain/), [video](https://youtu.be/KOwsVDogscY).

A connectome is a structural connectivity dataset, not a ready-to-run biological brain. Simulation requires explicit assumptions for neuron dynamics, synaptic weights, time steps, sensory input, and action decoding.

Keep this as a separate optional Nexus Connectome Lab. Initial scope: dataset provenance/licensing review, graph import, circuit queries, visualization, and small-circuit simulation. Do not make it a Nexus Engine dependency or claim biological fidelity without validation.

Potential applications include sparse graph benchmarks, experimental recurrent agent architectures, controlled game/simulation environments, and reproducible comparisons against conventional policies.

### 2.4 JEPA and world models

References: [V-JEPA 2 paper](https://arxiv.org/abs/2506.09985), [Meta overview](https://ai.meta.com/blog/v-jepa-2-world-model-benchmarks/), [V-JEPA 2 / 2.1 official code](https://github.com/facebookresearch/vjepa2), [original V-JEPA code](https://github.com/facebookresearch/jepa), [video](https://youtu.be/Kk25mhGvTsU).

JEPA predicts representations in latent space rather than reconstructing every input pixel. V-JEPA 2 extends this toward video understanding, future-state prediction, and action-conditioned planning; V-JEPA 2.1 further targets dense, temporally consistent visual features. Evaluate the current model family rather than assuming one checkpoint is the final target. Learned predictions are not deterministic truth or a substitute for safety controllers.

NEXUS opportunities: optional video/image embedding and temporal retrieval, latent-state prediction for simulation/game agents, predictive monitoring, and multimodal context compression. Evaluate uncertainty and calibration.

Never place a JEPA model in the trusted policy path. It must not authorize tool execution, infer consent, or directly control physical actuators. Any action loop needs a separate deterministic safety envelope, bounded action space, watchdog, emergency stop, and independent observation/verification.

## 3. Shared workflow architecture

| Component | Responsibility | Trust |
|---|---|---|
| Workflow API | Typed task intake and job IDs | Trusted boundary |
| Policy engine | Identity, scope, capabilities, budgets, approvals | Trusted; fail closed |
| Orchestrator | DAG scheduling, leases, retries, checkpoints, cancellation | Deterministic trusted code |
| Model router | Select model/provider | Adapter trusted; output untrusted |
| Worker runtime | Execute scoped task locally or over P2P | Least privilege |
| Artifact store | Inputs, outputs, diffs, evidence, provenance | Tenant-isolated storage |
| Verifier | Deterministic checks and independent review | Acceptance gate |
| Event stream | Ordered, replayable state transitions | Audit record |
| UI adapters | Progress, diffs, approvals, results | Presentation only |

Workflow lifecycle: QUEUED → VALIDATING → PLANNING → READY → RUNNING → VERIFYING → SUCCEEDED. Other terminal states: REJECTED, FAILED, CANCELLED, EXPIRED. Protected side effects may enter WAITING_FOR_APPROVAL. Retries create attempt records and never erase prior failures.

Required invariants:
- Immutable owner/tenant, scope, policy snapshot, and correlation ID per job.
- Stable task IDs, typed inputs/outputs, capabilities, deadlines, and resource budgets.
- Server-validated state transitions; clients cannot set terminal states.
- Bounded worker leases and expiry.
- Idempotency keys and authorization for side effects.
- Cancellation prevents new work but cannot promise rollback of completed external effects.
- Integrity-checked artifacts with provenance.
- Verifier distinguishes passed, failed, skipped, and not-run.

Versioned event envelope: event ID, schema version, job/task/attempt IDs, tenant/actor/worker IDs, event type, timestamp, monotonic per-job sequence, correlation/causation IDs, typed payload, provenance, and artifact references. Never put credentials or unbounded tool output in events.

## 4. Security architecture

1. Authenticate gateway/worker traffic with the existing mTLS or equivalent signed identity design; use short-lived scoped credentials and revocation.
2. Enforce authorization server-side, bound to tenant, project, job, task, path, operation, and expiry. Model output is never authorization.
3. Use explicit tool registries and allowlists; no arbitrary shell or model-controlled executable paths by default.
4. Canonicalize paths, reject traversal/unsafe symlinks, enforce workspace roots after resolution, use atomic writes, and defend TOCTOU.
5. Deny network egress by default; validate DNS/IP destinations and block metadata/private ranges unless explicitly permitted.
6. Inject secrets only into the adapter that needs them; redact logs and never expose provider credentials to models.
7. Treat files, web pages, tool output, agent reports, and multimodal input as untrusted data and prompt-injection sources.
8. Isolate workers with separate processes/containers and OS identities; enforce resource quotas.
9. Keep append-only audit events with integrity protection; record policy decisions and artifact hashes, not secret contents.
10. Pin dependencies, verify artifacts, scan lockfiles/images, and record model/data licenses.
11. Bind approvals to exact operation, arguments, target, diff, and expiry; material changes invalidate approval.
12. Missing policy, identity, budget, schema, verifier, or audit persistence must reject or pause the operation.

## 5. Performance and cost

Use bounded queues and per-tenant fairness. Schedule by model availability, VRAM/RAM, CPU, queue depth, throughput, latency, network cost, and privacy constraints. Prefer eligible local workers; never silently fall back to cloud. Stream coarse progress but batch high-frequency telemetry. Store large outputs as artifacts. Cache only deterministic read-only results with tenant-scoped keys and TTL. Never blindly retry non-idempotent operations. Meter tokens, compute, storage, and network; enforce budgets before dispatch. Benchmark p50/p95 latency, queue delay, throughput, memory, GPU utilization, and cost per verified task.

## 6. JEPA adapter boundary

An optional WorldModelProvider may expose encode_observation, predict_latent, and score_candidate after model-specific evaluation. Candidate loop: capture consented observation; encode; generate bounded candidate actions; predict outcomes; rank against explicit goal and uncertainty threshold; pass through deterministic safety controller; obtain required approval; execute through authorized environment adapter; observe actual outcome and compare prediction to reality.

Reject unsafe or out-of-distribution actions. Record model version, preprocessing, observation hash, confidence/calibration, selected action, policy decision, and observed result. Do not interpret latent similarity as calibrated probability without validation.

## 7. Connectome Lab boundaries

Keep ingestion and simulation in an optional research package. Preserve source, version, license, attribution, and transformation history. Begin with graph analytics and selected circuits. Separate biological observations from simulator assumptions. Compare against simple baselines and publish reproducible configs/seeds. Production agents must not depend on this module until it demonstrates measurable benefit and passes review.

## 8. Repository ownership

| Repository | Ownership and first adoption |
|---|---|
| nexus-engine | Shared contracts, policy, orchestration, events, artifacts, verifier, model interfaces; audit existing workflow code before duplication |
| nexus-p2p-network | Authenticated worker execution, telemetry, leases, dispatch, cancellation; map existing Go APIs to shared contract |
| nexus-database | Optional durable storage/retrieval adapter; do not make mandatory before transactional parity tests |
| TandemForge | Developer workflow UI, project isolation, patch review, verification UX; retain local approvals |
| claude-9router | Model/provider delegation and bounded fan-out; add capability and budget metadata |
| ARTEX | Security-testing workflow/evidence adapter; ARTEX target scope and egress policy remain authoritative |
| nexus-p2p-ide | Existing P2P client may consume stable Nexus contracts; no additional authority in the IDE |
| Kairos-IDE | Explicitly excluded from direct changes; Nexus Engine may expose stable APIs for future use |

[Hermes LanceDB](https://github.com/Shatoshinakamoto/hermes-lancedb) is optional retrieval-pattern context, not a Nexus dependency. [Hermes Ollama PM Autopilot](https://github.com/Shatoshinakamoto/hermes-ollama-pm-autopilot) is an optional design reference for planning/automation, not a runtime dependency. [9router-nexus](https://github.com/Shatoshinakamoto/9router-nexus) is a separate fork/reference; do not silently alter upstream-compatible behavior.

## 9. Staged backlog

> **Reviewed 2026-12-26.** `[x]` means built, or carried by the newer rows that the note names; what is open there is counted there.

### Stage A — contracts and evidence
- [~] Audit existing NEXUS task graph, workflow routes, proxy, and local job registry against this document. The current source-level findings and remaining boundaries are recorded in [the 2026-12-23 runtime audit](cross-project-workflow-runtime-audit-2026-12-23.md); a full route/policy inventory remains open.
- [x] Define the initial versioned schemas for job, task, worker lease, event, artifact, approval, and verification result in [workflow-v1.schema.json](../../registry/schemas/workflow-v1.schema.json).
- [~] Add compatibility fixtures and negative/adversarial schema tests. The read-only fixture and Ajv 2020 test suite are committed; the latest CI run is pending, so test execution is not yet verified.
- [ ] Label routes production, experimental, mock-only, or planned.
- [x] Review threat model and resource budgets. *(2026-12-26: the threats are on the [feature page](../features/workflow-v1-runtime.md#3-how-it-is-secure); enforcing the budgets is carried by [WFR-6](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*

### Stage B — deterministic execution
- [x] Durable job/event persistence and replay. *(2026-12-26: carried by [WFR-2 and WFR-3](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [x] Lease-based worker claims, heartbeat, expiry, duplicate-attempt handling. *(2026-12-26: carried by [WFR-5](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [x] Cancellation/deadline propagation. *(2026-12-26: carried by [WFR-6](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [x] Per-tenant quotas and fair scheduling. *(2026-12-26: carried by [WFR-6](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [x] Artifact integrity/provenance and retention. *(2026-12-26: carried by [WFR-7](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [x] Verification gates with skipped/not-run semantics. *(2026-12-26: carried by [WFR-9](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*

### Stage C — integrations
- [x] P2P Go gateway/node adapter. *(2026-12-26: carried by [WFR-8](../roadmap/WORKFLOW-V1-RUNTIME-PLAN.md).)*
- [ ] 9router provider adapter with capability and cost metadata.
- [ ] TandemForge UI adapter with diff-bound approval.
- [ ] ARTEX evidence adapter with strict target-scope boundaries.
- [ ] Optional Nexus Database adapter after contract tests.

### Stage D — research
- [ ] RSCode-inspired workspace watcher/indexer benchmarks.
- [x] JEPA feasibility benchmark on available hardware. *(2026-12-26: carried by [CWM-03](../roadmap/CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md).)*
- [x] Connectome Lab graph import and selected-circuit prototype. *(2026-12-26: carried by [CWM-04](../roadmap/CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md).)*
- [x] Publish negative results and resource requirements. *(2026-12-26: part of every CWM row and of the test records, no task of its own.)*

## 10. Acceptance gates

A feature is complete only when implementation, automated tests, and recorded run evidence exist. Mock providers, schema fixtures, estimates, and design docs are not live integrations. Require tenant-isolation tests, prompt-injection tests, no secret leakage, idempotent side effects, cancellation/lease expiry tests, enforced budgets, event replay, artifact integrity, measured p50/p95, and contract tests against actual external adapters.

## 11. Primary references

- [RSCode](https://github.com/rokartur/rscode) and [video](https://youtu.be/6qOvjcLRq38)
- [Claude Code dynamic workflows](https://claude.com/resources/articles/introducing-dynamic-workflows-in-claude-code)
- [Male CNS connectome](https://male-cns.janelia.org/) and [Google Research](https://research.google/blog/a-connectomics-milestone-mapping-the-complete-male-fruit-fly-brain/)
- [I-JEPA paper](https://arxiv.org/abs/2301.08243)
- [V-JEPA 2 paper](https://arxiv.org/abs/2506.09985), [V-JEPA 2.1 paper](https://arxiv.org/abs/2603.14482), [V-JEPA 2 / 2.1 code](https://github.com/facebookresearch/vjepa2), and [original V-JEPA code](https://github.com/facebookresearch/jepa)
