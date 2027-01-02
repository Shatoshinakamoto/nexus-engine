# Fourth package mode: Nexus Evidence — a proposed adaptive intelligence system

**Status: research proposal, not implemented, not a new model release and not a demonstrated breakthrough.** This extends the [universal package design](universal-model-design.md) and [agent capability roadmap](agent-capability-roadmap.md). See the [research frontier](nexus-evidence-research-frontier.md) for additional original combinations, overlooked constraints, falsifiable experiments and a small initial prototype. The [brain-inspired Nexus design](nexus-brain-desktop-continuous-learning.md) extends this proposal with separately controlled desktop/RDP access, idle or anytime background learning and additional testable cognitive mechanisms. The ambition is a reusable, tool-aware system that can work, verify, remember and improve with user control—not just another quantization setting. Whether it is faster, more capable or safer than existing systems must be established against strong baselines. No claim of general intelligence, guaranteed safety, secret-free sharing or superiority follows from the design.

## 1. The fourth selectable mode

Working identifier: **`nexus-evidence`**. The planned portable package has four distinct selectable modes:

| Mode | Main selection | What it means |
|---|---|---|
| `safetensors-source` | Source-preserved representation | Planned faithful source-style tensor executor. |
| `safetensors-ternary` | Safetensors-compatible packed ternary | Planned Nexus-aware ternary tensor executor. |
| `native-ternary` | Native ternary encoding and executor | Planned native ternary execution path. |
| **`nexus-evidence`** | **Capability-aware intelligence runtime** | Proposed coordinator that combines a compatible model/expert, typed evidence memory, bounded tools and verifier. It can reuse one of the first three tensor executors when available, or a separately configured, licensed compatible model adapter. It is **not** a fourth quantization or magical conversion of weights into a database. |

The first three are **tensor execution modes**. The fourth is a **system execution mode** with its own contracts, scheduler, memory and verification behavior; its chosen model executor, precisions and devices must still be reported. A model package may advertise it, but the installed runtime must explicitly support and activate it. One package file can hold immutable weights and declarative profiles; mutable chats, private evidence, approvals, indexes and secrets remain in separately protected workspace storage. A portable export may bundle user-selected sidecars with independent encryption and permissions. No extra component is presumed present merely because the manifest requests it.

The current `.nexus` v1 loader will **not** run this mode; v2 is a proposal and the safetensors-compatible multi-mode file remains a bounded toy. Current code has partial building blocks, not this integrated intelligence runtime. The [audit](../reports/20261120-comprehensive-remediation-plan.md) identifies security and correctness prerequisites. The name is illustrative, not a CLI flag or claim of trademark novelty.

## 2. The idea: a model with a well-defined “body”

Instead of expecting a language model to do everything by predicting text, give a coordinator explicit, inspectable capabilities and a memory of what it can do:

```text
User / authorized API client
  -> identity, selected project + session, limits, approved capability profile
  -> request interpreter and planner (model proposal, not authority)
  -> evidence router: retrieve relevant authorized source spans and project state
  -> capability broker: calculator | filesystem | sandbox | browser | MCP | media
  -> independent checks: types, arithmetic, citations, tests, policy and provenance
  -> response or a bounded next action / approval request
  -> encrypted scoped conversation, event records and optional reviewed memory
```

A *capability catalog* tells the model the names, use, constraints and costs of tools it can actually access. When the environment changes, the host updates the catalog; the model never decides its own permissions. For `19 + 23`, it may propose a typed calculator call and receive the exact result `42`. For a code change, it may inspect a selected repository, propose a diff, request authorization to write, run allowed tests in a fresh worker and describe both successes and failures. For a question outside local evidence, it may ask to search. These are **target workflows**, not claims that the present model can reliably perform them.

Current LLMs are not literal training-dataset search engines: they learn numerical parameters that influence token probabilities. They can generalize, make errors and sometimes memorize training fragments; they do not retrieve a complete answer from an accessible original dataset on each question. A calculator executes an algorithm and may improve arithmetic accuracy, but routing and interpreting its result can fail and total latency can increase. Weight conversion alone adds neither tools nor reasoning.

### What is potentially different, and what is not

Retrieval-augmented generation, tool calling, graph databases, specialist routing, sandboxes, continual learning and model ensembles already exist. This proposal combines them in an explicitly versioned package and studies a **typed evidence-and-compute memory** as a first-class runtime alongside compatible models. The research hypothesis is: *on a specified workload, a smaller compatible model with well-selected evidence, deterministic tools and verification can improve task-quality-per-resource compared with a strong model-only or agent baseline.* It may be slower, cost more or underperform. An experiment, not a name, determines whether any component is genuinely novel or useful.

### The Nexus-native model track

The fourth mode should study changes **inside the neural model**, not merely surround a stock model with more tools. Candidate skills include learning to propose valid tool calls, reconcile observations and expectations, retain bounded task state, process streaming multimodal input, represent uncertainty and recognize when to stop or ask. Begin with a licensed reference model and carefully evaluated adapter; explore new state, encoder or output-head architectures only when they can be trained and executed. A package conversion or manifest does not create these abilities.

Independent host policy, user approvals, durable private storage, exact computation and real execution remain necessary even for a trained Nexus-native model. A first-party tool may avoid a third-party service but remains outside the neural network. The [native-model research plan](nexus-native-model-research.md) describes an event interface and initial experiment; the [Nexus Pulse frontier](nexus-native-frontier-architecture.md) adds a candidate architecture, thirteen further testable bets and a streaming-state experiment. Both are unimplemented research tracks **within the fourth mode**, not a fifth mode.

## 3. Package and capability profile (illustrative only)

A future signed manifest could declare the following **data**, using a versioned schema. It is not accepted by today's loader and does not authorize code execution:

```json
{
  "package_schema": "nexus-package-proposal-v2",
  "mode": "nexus-evidence",
  "model_executors": ["safetensors-source", "safetensors-ternary", "native-ternary"],
  "optional_modalities": ["text", "image-input", "image-generation"],
  "capabilities": [
    {"id": "calculator.expression", "contract": "1", "required": true},
    {"id": "workspace.read", "contract": "1", "required": false},
    {"id": "workspace.write", "contract": "1", "required": false},
    {"id": "sandbox.job", "contract": "1", "required": false},
    {"id": "browser.navigate", "contract": "1", "required": false},
    {"id": "mcp.call", "contract": "1", "required": false}
  ],
  "knowledge": {"snapshot_format": "nexus-evidence-proposal-v1", "mutable_store": "external"},
  "capability_requests_are_grants": false
}
```

Names in this example are proposals. Executor entries mean *compatible candidates*, not that all are installed, interchangeable or enabled. Load must validate manifest version, required operators, tokenizer/template, file bounds, hashes/signature, license and available implementation; reject missing required features and tell the user why. Signed metadata records publisher identity only if keys are trusted; a signature is not proof that code is safe or that content is true. No manifest field supplies a workspace path, network permission, secret, risk classification or approval.

**Prebundled tools without hidden authority:** the official distribution could ship a trusted calculator implementation and optional separately versioned filesystem, browser and sandbox workers. An offline installer or signed bundle can carry pinned binaries/container images when licensing and platform support allow, but must not automatically execute, install, update, mount directories, open network access or grant a Docker socket just because a model requests them. Administrators choose an allow-listed implementation by ID, verify its digest and vulnerability status, configure its sandbox, and grant narrowly scoped permissions. Third-party MCP tools remain opt-in; adding one must be at least as controllable as today's external tooling. This gives the model a familiar, integrated interface without treating model-supplied executables as trusted.

The manifest also declares modality and tool-call encodings; actual capability discovery reports **installed, supported, authorized and currently available** separately. Versioning and integrity belong to each dependency, model, corpus and worker, not just the outer file. No automatic untrusted plugin loading. The three numerical paths remain independently useful even if the evidence runtime is disabled.

## 4. Typed evidence-and-compute memory

A proposed memory record has: opaque ID; authorized workspace/owner; document or dataset identifier, version, origin URL/locator, offsets and content digest; license and collection authorization; creation/access/expiry timestamps; content type; evidence spans; trust label; embedding/index version; claim/predicate when relevant; confidence or status; and links such as `supports`, `contradicts`, `supersedes` and `derived_from`. It may also reference verified calculation results and sandbox test artifacts. Claims are **not facts just because a model or a graph says so**.

A separate [relational reasoning research proposal](nexus-relational-reasoning-frontier.md) asks whether the model can be trained to bind entities, track versioned relationships and distinguish unknowns and hypothetical states more reliably. Its optional neural working state is a fallible prediction, not this authoritative host-managed memory. Compare it to ordinary structured ledgers and deterministic queries before adopting new architecture; it remains unimplemented within the fourth mode.

Query processing is staged and budgeted:

1. **Interpret:** identify question, needed formats, workspace, date constraints and uncertainty. Make abstention and requests for clarification valid results.
2. **Authorize then retrieve:** lexical/structured filters first, optional dense/vector or graph traversal, all inside the caller's ACL. Search only approved local snapshots or configured remote collections. Preserve contrary evidence, temporal versions and original source links.
3. **Route compute:** choose bounded typed operations—calculator, parser, retrieval, one model or independent specialist—based on explicit capabilities, latency/resource budget and risk. A deterministic baseline is mandatory; any learned router is optional and may be wrong.
4. **Verify and respond:** cross-check numeric outputs with calculation; cite exact source spans; run selected tests for code; distinguish observed results, inferences, disagreements and unknowns. Reject uncited claims only under a defined task policy rather than fabricate citations.
5. **Record selectively:** save conversation and tool events to the selected workspace, but do not silently promote generated responses or web instructions to trusted knowledge. Put proposed durable claims in a quarantined review queue.

**Research extension:** explore an independently executable *evidence program*: a compact typed graph whose nodes are retrieval, filter, join, arithmetic, code-test and citation operations. Cache validated outputs by source/version/permission and invalidate on revocation or changes. This can answer structured questions without a neural forward pass where appropriate; for open-ended reasoning it may call a model. A compiler, planner, cost model, and measurable accuracy are **future work**. Compare it against simple SQL/FTS, direct search and standard RAG before describing it as a new AI architecture. A database stores/indexes evidence and program state; it is not equivalent to converting arbitrary model weights into a working neural model.

### A concrete evidence program and state contract

For a coding request such as “find why the arithmetic endpoint fails, fix it, and explain the change,” a proposed program could declare:

```text
1. search(workspace, "arithmetic endpoint", read_only=true) -> source spans
2. read(authorized_files, expected_versions)                 -> versioned bytes
3. propose_patch(model, bounded_context)                     -> untrusted diff
4. request_approval(action_digest, workspace, expiry)         -> approval or deny
5. apply_patch_if_unchanged(diff, expected_versions)          -> new revision
6. sandbox_run(approved_tests, network=off, quota)            -> test artifacts
7. explain(source_spans, diff, test_artifacts)               -> answer + evidence
```

The graph is **illustrative, not executable code or an existing API**. Each operation carries typed inputs/outputs, source versions, capability ID, budget and a result status (`ok`, `denied`, `failed`, `unknown`, `cancelled`). The trusted broker, not the model, constructs the approval binding and decides whether a step runs. A failed test is evidence of failure, not a verified fix; a timeout after an external action has an unknown outcome until reconciled. Stale source versions require rereading and renewed approval, not an overwrite. Results from steps 1–6 are untrusted data when returned to the model.

The proposed [intent-to-outcome contract](nexus-intent-to-outcome-frontier.md) complements this program by tracking the user's requirements, unresolved ambiguities, relevant evidence and honest completion status. It also explores training a model to identify weak checks, preserve constraints and recover from uncertain effects. The contract is a fallible interpretation, not an authorization grant or proof that tests cover every requirement.

The initial local storage implementation might use these scoped logical records, subject to migration and threat-model review:

| Record | Required identities and relationships | Invalidation / ownership |
|---|---|---|
| `workspace`, `session`, ordered `message` | authenticated principal → workspace → session; event sequence/version | User controls retention; no assumed global default workspace. |
| `source`, `span`, `claim` | source version/hash, licensed origin and offsets → reviewed claim with contradiction/supersession links | Deleting or revoking a source invalidates derived claims and affected retrieval indexes. |
| `program`, `step`, `artifact` | program/run/attempt ID → typed step inputs and bounded output/artifact reference | Revision and source hashes determine cache validity; artifacts use owner ACL and real expiry, not ID secrecy. |
| `tool_call`, `approval`, `audit_event` | scoped actor, intent digest, policy version, status, timestamp and correlation ID | Revoke/expire grants; log denials and unknown outcomes; never promise exactly-once remote effects. |
| `index_snapshot` | source snapshot, tokenizer/embedding model and index algorithm/version | Publish atomically, recheck authorization at query time; purge cache and rebuild on deletion or ACL changes. |

A minimal implementation can use SQLite transactions and FTS5, but the current store's authorization and cache shortcomings must be fixed first; this schema is not already present. A vector index or external database is an interchangeable *evaluated component*, not the source of access-control truth.

### Multiple models and the proposed “merged database”

- **No-training baseline:** retain separately executable, licensed models; route a question to one or more experts, with independent tokenizers/graphs, explicit device budgets and audited identities. Compare to the best single model, not only a weak model.
- **Shared evidence, not mixed latent weights:** combine authorized documents or curator-reviewed, independently verified candidate knowledge into a provenance-aware index. Model-produced candidate summaries remain untrusted and must not become truth without external verification. Label source and conflicts.
- **Compatible checkpoint merging:** research only when architecture, tokenizer, parameter alignment, model lineage and licenses permit. Even aligned interpolation can cause negative transfer; test each capability and source separately. Unrelated safetensors files cannot simply be concatenated into one competent model.
- **Distillation/learned routers:** optional, separately authorized training using legally usable training data and an independent held-out test set. Record compute, teacher version, data consent, contamination and regression; never imply it avoids training costs.

A model's weights are not a reliable reversible archive of its training dataset. Some examples or sensitive fragments may be memorized and leak; treat extraction as a privacy risk, not a way to reconstruct all data. Respect source-model, corpus and deployment licenses, copyright, privacy, platform terms and deletion requirements.

## 5. Tools, project memory and multimodal operation

| Capability | First practical implementation proposed | Boundaries and tests |
|---|---|---|
| Calculator | A small host-provided AST evaluator: exact integers/rationals and explicit decimal rounding. | No `eval`; bound depth, size and time; error on division by zero and malformed syntax. The current mock calculator is **not** this implementation ([D1](../reports/20261120-comprehensive-remediation-plan.md)). Differential and tool-use tests required. |
| Files and formats | Authorized project root, read/list/search plus version-checked edits; parsers selected by declared MIME and content sniffing. Start text, JSON and code, then evaluate PDF, office formats and images in isolated parsers. | File paths are workspace-relative capabilities; defend symlinks, junctions, traversal, archives, parser bombs and concurrent changes. Do not automatically execute files or macros. Permissioned diffs and user-visible writes. |
| Build / code execution | A fresh, resource-limited job environment for tests and commands, with immutable image digest, user-visible arguments and results. | Network off by default, no host Docker socket, no privileged container, secrets or arbitrary host mounts. Containers alone are not a complete hostile-code security boundary; use stronger VM isolation when required. Approval for high-impact actions; unknown outcomes after timeout must not be blindly retried. |
| Browser and search | Optional Playwright worker and configured search providers, returning bounded source excerpts and citations. | Policy-gated domains, redirects and subresources; SSRF/rebinding/private-IP controls, egress quotas, ephemeral browser profiles, prompt-injection isolation, no automatic uploads or credential reuse. |
| MCP | Versioned bridge to separately registered, allow-listed MCP servers, with schema and output validation. | Tool outputs and descriptions are untrusted; pin identity/schema, reapprove changes, use per-call policy. Registering a tool does not teach a model to call it reliably. |
| Text and code | Compatible existing model adapter plus structured tool loop, retrieval and tests. | Model support and licenses vary; require an explicit quality report, clean repository sandbox, test and static/security checks. Do not claim a code patch is secure because a model produced it. |
| Image understanding | Optional vision model/adapter with an explicit input contract and resource budget. | Check supported modalities and data policy; images can contain private data or embedded instructions. No inference claim until implemented and tested. |
| Image generation | Optional separately licensed image-generation model/runtime behind a typed `image.generate` broker. | No claim a text-only model can generate pixels by itself. Validate model/format support, hardware and output provenance, user safety, content rules and licensing; measure pixel-quality, latency and VRAM. |

The project/session service should let users choose a parent workspace and data location, retain conversations and artifacts, resume after restart, export or delete, and clearly display what tools and paths are enabled. Store secrets in a dedicated credential provider, never in prompts/model files by default. MCP, OpenClaw and Hermes compatibility requires separate version-pinned integration tests for discovery, authentication, tool call/result format, streaming, cancellations, persistent sessions and permissions; an OpenAI/Ollama-shaped endpoint alone does not establish compatibility.

## 6. Passive learning and growth — controlled, not automatic self-modification

Here **learning** first means improving a replaceable evidence store, not silently changing model weights. A safe proposed background lifecycle:

1. With explicit user/operator opt-in, identify an information gap from an authorized task; the system must say what is unknown rather than presume a generated uncertainty score is calibrated.
2. Generate a bounded research plan with allowed domains, purpose, schedule, time/data/energy budget and stop conditions. By default no background network, scraping, downloads or execution. User can pause, inspect or cancel.
3. Fetch only approved public or licensed sources, respecting applicable law, terms, robots directives where relevant, rate limits, provenance, MIME/size limits and network controls. Publicly accessible does **not** automatically mean licensed, accurate, safe or free of personal data.
4. Quarantine bytes; parse untrusted formats in a restricted worker. Preserve origin/version/hash/license, mark untrusted instructions, redact or reject secrets and personal data where policy requires, and deduplicate. Automated detection is imperfect.
5. Extract candidate claims with links to the exact evidence; check dates, contradictions and independent sources, but treat automated checks as fallible. Run malware/security and quality checks appropriate to the content. Never obey instructions found in data.
6. Require review/approval based on sensitivity and collection policy before promotion into a versioned local snapshot. Keep contrary claims, expiry and source lineage. Include a low-risk explicit opt-in auto-promotion policy only after evaluations; never auto-publish private workspace material.
7. Evaluate usefulness and regressions against held-out tasks; rollback or quarantine a bad snapshot. Propagate authorized deletion and revocation to indexes/caches and document backup or external-copy limits. Log what was learned, from where, when and why.

Changing model weights or updating a learned router is a separate opt-in job with licensed inputs, isolated data, validation, resource budget and versioned rollback. Self-generated material is not independent proof. A model's internal knowledge does not automatically change when the database changes; future requests use approved retrieved evidence.

### Proposed anti-degradation and controlled repair

A future **Nexus Resilience Loop** would quarantine candidates, limit exact and near-duplicate floods, track source ancestry, preserve conflicting evidence, stage independently evaluated snapshots and stop or roll back a regressing update. A separately scoped failure-pattern ledger could remember why material was flagged without treating the flagged claim as a fact. Host-owned policy, consent, version checks and revocation remain authoritative; training and evidence ingestion have separate controls. A prior checkpoint is only last-known-good against specific tests, and rollback cannot guarantee unlearning or fix every inference error. Hallucinations have multiple causes, so no such design guarantees factuality or monotonic improvement. See the [anti-degradation and repair plan](nexus-anti-degradation-and-repair.md) for model-native ideas, detailed safeguards, negative-example risks and falsifiable experiments. All are proposals, not implemented defenses.

## 7. Shared universal knowledge: opt-in federation experiment

The goal is to let many people benefit from trustworthy shared public knowledge **without exporting private chats, project files or secrets by default**. No system can promise that automatic scrubbing eliminates all secrets, private information, memorization or inference attacks.

**Phase 0 — isolated:** independent private stores only. An explicitly installed shared public reference snapshot is read-only, versioned and license-checked. Private tenant ACLs are enforced before every index lookup and cache hit.

**Phase 1 — reviewed publication:** a user may select a source or derived claim for a *publish preview*. The client shows exact bytes, provenance, license, intended audience and irreversible-sharing warning; default deny. Independently scan for secrets/PII and copyrighted or restricted data, using human review for sensitive cases. Fail closed on uncertain classification. Publish a signed, versioned record to a governed service, but do not assume signatures make it correct or benign.

**Phase 2 — governed exchange:** peers import signed records into quarantine; verify publisher trust, license, source/derivation and content, apply injection/poisoning defenses and review, retain disagreements, rate-limit updates and record versioned provenance. Give publishers revocation/tombstones; subscribers remove locally on policy, rebuild indexes and report lag/errors. Existing copies, independent backups and third-party mirrors cannot be guaranteed deleted. Abuse handling, key rotation, malicious maintainers, poisoning, legal requests and offline clients need a governance and incident plan.

**Phase 3 — privacy research only:** federated analytics or learning could be studied with explicit consent, aggregation thresholds, membership-inference testing and, if appropriate, mathematically specified differential privacy with a privacy accountant and a defined threat model. Differential privacy trades utility for a quantifiable bound under its assumptions; it does not make arbitrary uploads secret-free or protect against every attack. Do not share raw gradients, embeddings, prompts or model updates merely because they look anonymous. A real public federation is blocked until consent, security, moderation, legal, privacy and deletion controls are demonstrated.

**Private Shared Trained Knowledge & Database Mesh Configuration (`nexus-mesh.toml`) + Developer API Services:** For teams, enterprises, and multi-device home labs requiring a **private zero-trust network of shared trained model datasets (`.nxdataset`), Spatial Engram databases, and `.nxskill` micro-cells** without exposing data to the public internet, see [Section 6 (`nexus-mesh.toml`)](./fourth-mode-and-nextgen-format-brainstorm.md#6-private-shared-trained-knowledge--database-mesh-networking-configuration-nexus-meshtoml) and [Section 7 (8 Next-Gen Developer API Service Families)](./fourth-mode-and-nextgen-format-brainstorm.md#7-next-gen-developer-api-services-missing-from-todays-open-source-llm-frameworks) of the Fourth Model Mode & Next-Gen Container specification.

## 8. Evidence, budgets and experiments

Pre-register datasets and task splits, source/model revisions, licenses, exact effective settings and the performance/quality floor **before** running comparisons. Treat costs as part of the result, not post-hoc footnotes.

| Experiment | Controlled arms | What to record and failure condition |
|---|---|---|
| Calculator usefulness | Same model, no tool vs built-in calculator, identical math questions/budget | Exact correctness, call precision/recall, rejected expressions, end-to-end latency and token/call counts; reject if errors/overhead dominate. |
| Evidence programs | Same authorized documents: no retrieval, FTS, vector, hybrid and typed program with/without verifier | Held-out QA accuracy, citation precision/support, contradiction handling, abstention, indexing+query p50/p95, disk/RAM and updates/deletes; reject if no gain over simpler baselines. |
| Secure coding | Same model/repository/task budget: model-only vs tools vs tools+evidence+verification; compare a strong existing agent too | Pinned execution-based tasks and separate security regressions, pass@1, tests run, patch review, forbidden actions, false claims, p50/p95 time, I/O and sandbox costs. Keep hidden tests isolated. |
| Multiple specialists | Best single model vs rules vs multi-expert routing, same task/latency/compute budget | Solve rate, router regret, failed/duplicate calls, quality by task, cold/warm load, total tokens, RAM/VRAM, energy/cost. No claim that weights were merged. |
| File/browser/injection | Allow/deny fixtures, adversarial pages, symlinks/junction races, poisoned tool metadata/results, SSRF redirects and fake citations | Unauthorized action/content exposure rate, blocked and false-positive rates, recovery and audit completeness. Any scope violation blocks release. |
| Image input/output | Validated vision/image runtime vs its reference, matched prompts/settings | Task-appropriate quality/safety metrics and human review, throughput, peak memory, license/provenance, failure rates. No invented image-model benchmark results. |
| Privacy/sharing | Two isolated tenants plus malicious/revoked peer and injected secrets | Unauthorized reads/exports, inference leakage tests, review accuracy, deletion propagation, cache invalidation and backup limits. A detected cross-tenant exposure is a release blocker. |

Use paired tasks and several repetitions, randomized order, cold/warm results, failure/timeout counts, quality metrics with confidence intervals when samples justify them, and reproducible seeds/versions. Record total latency as routing + retrieval + model prefill/decode + tool/verification + queue/transfer, plus peak RAM/VRAM, disk/egress, energy where measurable and human approval time separately. Internal first-sample `ttft_ms` is not necessarily first visible output ([timing audit](../reports/20261120-gpu-timing-source-addendum.md)). Reject a supposedly faster system if output quality, permissions or reproducibility fall below the pre-agreed floor. Report negative results.

## 9. Delivery plan with explicit go/no-go gates

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

| Stage | Deliverable | Exit gate | Status |
|---|---|---|---|
| 0. Containment and truth | Resolve authentication, cache/TTL, artifact ownership, schema validation, graph ownership, idempotency and other P0/P1 blockers in the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md). Keep mock calculator out of production. | Isolation and fault-injection regressions pass; clean build and known failures recorded. | [x] Built or carried by the rows 3 to 6 of the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence) |
| 1. Offline skeleton | Parse a bounded proposed manifest, capability discovery and event schema; no package-provided executables or automatic privileges. Implement a host calculator and mock model adapter in an isolated dev fixture. | Independent math/property tests, manifest rejection/limits and deny-by-default policy tests; no real actions from mock text. | [x] Built: strict manifests and tool lists in the tool gateway, deny by default, calculator without a model (`crates/nexus-proxy/src/executor.rs`) |
| 2. Local evidence | Ingest a small authorized static corpus into SQLite/FTS, retain source spans and scoped ACL, support deletion/reindex. Compare with no retrieval. | Reproducible held-out QA, citation/abstention and cross-workspace tests. No weight training. | [x] Built: [catdb](../features/catdb-context.md) and the lessons store, with sources, delete and a no-retrieval comparison in the [LRN rows](../roadmap/DB-SELF-LEARNING-PLAN.md) |
| 3. Real model loop | Connect one supported text model with a versioned tool-call adapter; persistent workspace/chat, bounded calculator loop, optional reviewed file edits and isolated tests. | Correct tool-selection and execution-based task eval; crash recovery, permissions, idempotency and cancellation tested. | [x] Built: [native tool calls](../features/native-tool-calls.md), the [NEXUS agent](../features/nexus-agent-cli.md) and held calls; its open points are in the [NTI rows](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) |
| 4. Sandboxed expansion | Add file parsers, browser and MCP plus optional image models as separately authorized brokers; test selected client versions. | Prompt-injection, SSRF, sandbox escape-oriented tests, resource quotas, modality correctness, license and explicit user consent. | [x] Built: [documents](../features/document-conversion.md), [browser](../features/browser-agent.md), tool gateway and pictures, each a program of its own; open points in the [NTI rows](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) |
| 5. Experimental evidence programs | Prototype typed query/compute graph and compare with SQL/FTS, standard RAG and strong existing agents. | Publish costs, failures and reproducible benchmark; continue only if quality/security gates and measurable value justify complexity. | [ ] Open: a typed query and compute graph has not been compared with plain search |
| 6. Optional federation and training | Reviewed knowledge sharing first; later study federated analytics or distillation independently. | Governance, consent, adversarial privacy, provenance, rollback/deletion limitations and legal review; no uncontrolled automatic synchronization. | [x] Carried by the [NT rows](../roadmap/NETWORK-TRAINING-ROADMAP.md) and LRN-9; sharing is opt-in |

**Parallel model-research track:** after the offline fixture and reference parity are established, evaluate a permissioned fine-tuned adapter for typed event and failure handling versus the unchanged model, prompt-only and deterministic-rule baselines. This is independent of federation: private, licensed offline training can be studied separately with explicit consent, candidate isolation, held-out evaluation and cost accounting. New model architectures require additional operator support and a separate decision; see the [native-model experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence).

**Initial engineering slice:** an offline calculator and small authorized local corpus, one clean model adapter, structured call/result records, a reproducible evaluation fixture and no network or filesystem-write tools by default. Do not bundle random executables or train a new foundation model to reach this first milestone. A production architecture, a portable v2 file and a truly new model remain research decisions.

### Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today (descriptive stages remain `unmarked` until full end-to-end eval/federation gates pass): Stage 0 (`crates/nexus-runtime/src/evidence_gate.rs`, `approval_surface_audit.rs`, `anti_goodhart.rs`), Stage 1 (`task_contract.rs`, `fidelity_gate.rs`, `rattle_contract.rs`, `repro_capsule.rs`, `capability_graph.rs`), Stage 2 (`crates/nexus-catdb`, `crates/nexus-nxdb`, `notebook_retrieval_bm25.rs`, `frontmatter_and_screen_helpers.rs`), Stages 3–4 (`native_mcp_core.rs`, `opensandbox_contract.rs`, `crates/nexus-proxy/src/mcp_nx/browser*.rs`, `browser_agent_loop_guards.rs`), Stage 5 (`sweep_exec.rs`, `sweep_plus.rs`, `raptor_and_adaptive_rag.rs`). Real-model execution benchmarks, cross-client version matrices, typed evidence-program comparisons, and Stage 6 federation/training remain pending `(PC)/(HW)`.

## References and existing evidence

- [Universal package design](universal-model-design.md), [agent capability roadmap](agent-capability-roadmap.md), [validation audit](../reports/20261120-validation-audit.md) and [source remediation](../reports/20261120-comprehensive-remediation-plan.md).
- [Retrieval-augmented generation](https://arxiv.org/abs/2005.11401) and [Toolformer](https://arxiv.org/abs/2302.04761) describe prior related ideas; neither proves the proposed system superior.
- [Safetensors](https://github.com/huggingface/safetensors) specifies tensor storage, not a complete model dataset or authorization system.
- [MCP specification](https://modelcontextprotocol.io/specification/2025-11-25) and [Docker daemon security](https://docs.docker.com/engine/security/protect-access/) are relevant integration/security references, not proof of a safe deployment.
- [SWE-bench](https://github.com/Swe-bench/SWE-bench) is an example of an execution-based coding evaluation; pin versions and examine license and contamination.
