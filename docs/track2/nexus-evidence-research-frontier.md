# Nexus Evidence: research frontier and overlooked design opportunities

**Status: proposed research, not implemented capabilities or proven inventions.** This is a companion to the [fourth-mode design](nexus-evidence-mode.md), [universal package](universal-model-design.md) and [agent roadmap](agent-capability-roadmap.md). The [brain-inspired Nexus companion](nexus-brain-desktop-continuous-learning.md) adds optional desktop/RDP interaction, active or idle background learning and further research bets. This document expands the vision with concrete mechanisms, tests and reasons each might fail. Retrieval, agents, provenance, incremental databases and verification have substantial prior art; combining them does not by itself establish novelty, a breakthrough or intellectual-property rights. A real advance must beat strong existing alternatives on a defined workload, with quality, safety and full cost measured.

## Starting point: intelligence as a closed, inspectable loop

A promising direction is to treat the fourth `nexus-evidence` mode as **a policy-governed operating system for model-assisted reasoning**, not as a magical replacement for all neural inference:

```text
intent -> scoped evidence -> proposed plan -> least-privilege actions
       -> observable results -> independent checks -> answer / abstain
       -> reviewed state updates -> invalidate affected future knowledge
```

The model proposes; tools execute deterministic or bounded operations; evidence records what occurred; the host enforces permissions; a human retains control. It can reuse licensed models as independent experts without claiming to recover their training datasets or fuse incompatible weights. A searchable database made from authorized documents is not a model's original training corpus; storage conversion does not create new skills. The goal is a system that *may* improve quality per unit cost, not a guarantee of general intelligence or a replacement for every other approach.

## 1. Ten research bets worth exploring

Each idea is **proposed**, not a current feature. Priorities are a suggested order, not a promise.

### R1 — Dependency-aware “living answers” (high-value first experiment)

**Idea:** An answer is associated with a small *claim dependency graph*: source version and exact span, tool/test result, derivation rule and policy scope. When a source is edited, expired, revoked or deleted, walk reverse dependencies and mark affected claims, cached answers, indexes and summaries stale. On the next request, recompute only affected authorized parts rather than trusting an old summary. Mark uncertainty when a dependency was implicit or a retrieval may have omitted evidence; complete dependency tracking is not guaranteed.

**Example:** a verified statement “the test passes on revision A” references test command, environment image digest, revision A and output. When the project changes to revision B, the system displays “test evidence is for A” rather than presenting it as current. A denied or deleted source cannot remain available via a cached answer.

**Test:** compare a frozen-answer cache, full reindex/recompute, and dependency-based invalidation on an authorized synthetic corpus and repository with edits, deletions, access revocations, contradicted sources and missed dependencies. Measure stale-answer rate, unauthorized hits, recomputation time, storage and useful work. **Reject** if invalidation misses revoked material or tracking overhead costs more than rechecking at the target scale. Cache keys need principal, workspace, policy and source version; existing cache and artifact issues must be fixed first.

### R2 — A compiled evidence program, with neural fallback

**Idea:** Translate eligible questions into a bounded, typed *evidence program* over a real database: filters, joins, time constraints, calculator operations, provenance projection and explicit unknowns. Where this is insufficient, return evidence to a compatible model; never treat model-generated code as trusted executable SQL or shell. A fixed operator interpreter type-checks and runs an allow-listed program under query, memory, row and timeout budgets. This builds on [existing typed-program proposal](nexus-evidence-mode.md#a-concrete-evidence-program-and-state-contract), not a claim that database queries replace language models.

**Example:** “Which supported releases after date X fixed issue Y?” compiles to an authorized, parameterized query over versioned sources with date semantics, returning source-linked rows. A model explains the rows but cannot add unsupported facts. Missing structured information leads to a cited search or an explicit unknown.

**Test:** evaluate model-only, ordinary SQL/FTS+model, RAG and typed-program+model on held-out structured and unstructured tasks, with partial and conflicting data. Record semantic-parse validity, answer/citation accuracy, security denials, full latency and index construction/maintenance. **Reject** the complexity if no better quality/cost or if generated plans conceal missing evidence. Incremental view maintenance is existing computer science, not a Nexus invention; [2](https://arxiv.org/html/1812.02639v1) is a related research reference.

### R3 — A project twin with versioned reality, not a fictional world model

**Idea:** Maintain a compact project-specific index of files, symbols, dependency edges, build targets, tests, issues and observed environment, each linked to a workspace revision and source. A planner retrieves the smallest relevant subgraph and can ask “what is unknown or stale?” Static-analysis output, logs and user statements are separate evidence types. Model-generated assumptions never overwrite observed repository state. Updates are incremental where sound, with a full rebuild fallback.

**Test:** across real permissioned repository snapshots, compare plain file search and existing code-index agents against the twin on bug localization, patch pass rate, relevant-context recall, staleness and index cost. Include renames, generated code, conditional imports, monorepos and hostile files. **Reject** claims of complete understanding if dependency edges are missing or stale; fall back to read/search. Indexing a private repository never implies permission to publish its content.

### R4 — Proof-carrying work products and verification receipts

**Idea:** Produce an optional **work receipt** alongside an answer or patch: source revision/digests, requested and actual operations, tests and exit statuses, tool versions, sandbox image, unresolved assumptions and explicit skipped/failed checks. Allow an authorized reviewer to rerun a bounded verification plan, with secrets removed and permissions renegotiated. Explore existing attestation formats such as [1](https://github.com/in-toto/attestation) rather than inventing a security standard.

A receipt attests what a trusted recorder reports; signatures authenticate a signer and tamper evidence, **not correctness, completeness or safety**. A malicious tool, compromised recorder or inadequate tests can yield a misleading receipt. Hashes and logs may reveal private information and must follow retention/access policy.

**Test:** compare review time, reproducibility and false-confidence rates for patch-only vs patch+receipt; inject changed dependencies, missing tests, fake logs and compromised signers. **Release gate:** altered revisions or missing attestations must not be labeled verified. Receipts may be partial when environments or licenses cannot be reproduced.

### R5 — Calibrated “should I ask, search, calculate, test or stop?”

**Idea:** A resource-bounded decision layer estimates the *value of an additional action* from observable features: incomplete evidence, conflicting results, model/tool track record and risk. It can ask the user, fetch an authorized source, run a check or stop. High-risk actions require permission regardless of score. Start with transparent rules; compare learned policies only after an offline dataset and safety review. Model confidence, agreement among similar models and smooth prose are not calibrated truth.

**Test:** compare no follow-up, always retrieve/test, and rule-based selective action under identical budgets. Measure correct answers per dollar/second, false-confidence and abstention rates, unnecessary calls and user interruptions; test distribution shift. Statistical coverage guarantees, where explored, apply only under their stated assumptions and a defined prediction task—never automatically to all open-ended claims. Research already explores adaptive retrieval [1](https://arxiv.org/html/2312.10997v5) and notes that retrieval can violate assumptions behind some uncertainty guarantees [1](https://arxiv.org/html/2605.05244v1). **Reject** selective routing if it suppresses useful evidence or fails on high-risk slices.

### R6 — Verified skill capsules instead of giant, always-mounted tool lists

**Idea:** Package a *declarative* skill: versioned goal, expected input/output types, required tool contracts, resource budget, failure modes, tests, known hazards and optional few-shot demonstrations. Example: `inspect-python-project` describes a safe sequence of reads, not authority to run arbitrary commands. The host resolves implementations from trusted registries, exposes only skills whose prerequisites are installed and authorized, and approves each action at the proper scope. Capsules cannot self-install code or grant permissions.

**Test:** compare a flat catalog and capability-selected capsules on tool selection, hallucinated calls, task completion, token overhead and injection/schema-drift attacks. Record setup cost and failed dependencies. **Reject** if the capsule becomes a prompt-injection carrier, increases wrong-tool use or hides meaningful permission requests. Version and revoke capsules independently of model weights.

### R7 — Speculative planning without speculative side effects

**Idea:** Explore multiple draft plans, evidence queries or sandboxed candidate patches in parallel, while keeping all external writes, network posts and privileged calls **behind a single policy-controlled commit point**. Use disposable read-only or copy-on-write workspaces with no secrets; select only after checks. Never simulate a production side effect and assume it predicts production behavior.

**Test:** compare serial vs parallel candidates at equal quality/compute budget, measure critical-path latency, CPU/GPU peak, task success and attempted unauthorized effects. Fault-inject cancellation and concurrent workspace edits. **Reject** if resource contention or correlated mistakes erase the benefit; no side effect is allowed to escape an unapproved candidate branch.

### R8 — Experience memory with expiration and independent challenge

**Idea:** Record an approved, minimal *experience* such as “test command T failed in environment E at revision A; error signature S.” Attach observed logs, provenance, date, scope and outcome—not a model-generated conclusion alone. Candidate lessons go through a challenge step: can a deterministic check or independent primary source support them? On changed versions or contradictory observations, mark the lesson stale and request revalidation. Prevent self-generated answers from being endlessly reingested as independent corroboration.

**Test:** hold out tasks and change environment versions; compare no experience, naive summaries and scoped/expiring experience for task success, stale advice, privacy leakage, memory overhead and update latency. **Reject** automatic promotion if poisoning, hallucinated causal links or private-data retention persists. Do not mistake improved retrieval for changed model weights or human-like learning.

### R9 — A cost-aware multimodal evidence ledger

**Idea:** Maintain explicit links among an original authorized image/PDF/audio/video, transformations (OCR, transcriptions, crop/frame selection), source page/frame/time coordinates and generated descriptions. Route only needed regions to an appropriate vision/audio model; maintain the original for inspection, permission and retention. An optional image-generation worker is a separate licensed model/runtime and reports its own provenance. A PDF/OCR result is an interpretation, not proof of what the page says.

**Test:** benchmark against full-document multimodal baselines on layout tables, diagrams, difficult OCR and cross-modal grounding, measuring accuracy, citations, compute, transfer, latency, peak VRAM and privacy failures. Include forged text/instructions inside media, EXIF metadata, malicious files and inaccessible content. **Reject** a region selection scheme that drops crucial context or leaks private metadata. No image-generation or speech performance is currently demonstrated.

### R10 — Composable local-to-shared knowledge, with revocation as a first-class feature

**Idea:** Split a user's view into isolated private, workspace and explicitly imported public snapshots. A shared *claim packet* includes source rights, evidence and provenance, not private chat transcripts or weights. Imported claims begin untrusted; preserve conflicting statements and independent publishers. A user can preview/approve publication. Signed identities, provenance and a visible moderation/appeal process help accountability, but cannot guarantee truth or absence of hidden secrets. No autonomous internet crawler or sharing by default.

**Test:** two isolated tenants plus malicious publishers; attempt injected instructions, hidden secrets, model memorization, poisoned evidence, copyright-restricted uploads, ACL revocation, duplicate sources and deletion. Measure accepted-poison rate, false rejections, unauthorized retrieval, deletion lag and review load. **Do not ship** shared write access until threat model, legal basis, moderation, consent and incident response are demonstrated. A tombstone cannot erase third-party copies, backups, already viewed material or learned weights.

## 2. Additional missed product and engineering considerations

| Area | Idea to investigate | Constraint / acceptance evidence |
|---|---|---|
| Human control | Task-level budget and a “why this action?” preview; pause/resume, undo where possible, and explain actual tool outputs. | Approval covers exact action, target, principal and expiry; a user can deny without hidden fallback. External actions may be irreversible. |
| Concurrent work | Separate workspaces and branches/snapshots; optimistic version checks and merge conflict handling for multiple agents. | Never push branches or overwrite concurrent user edits without authorization; clear unknown/recovery states. |
| Offline-first | Small offline-capable profile with deterministic tools and local evidence; optional online capabilities explicitly activated. | Clearly distinguish unavailable, stale and denied sources; updates and signatures validated when reconnecting. |
| Real-time audio | Separate optional ASR, text reasoning and TTS engines with turn-taking, transcripts and captions. | Consent for microphones and retention; cancellation, interruption, latency and accessibility testing. Current speech/audio support is not implied. |
| Accessibility and trust | Screen-reader friendly approvals, captions, localization, actionable provenance and readable permission summaries. | Test actual clients and assistive technology; do not substitute a dense technical log for meaningful informed consent. |
| Dependency/package safety | Reproducible builds, signed model/tool assets, SBOM, provenance, pinned sandbox images and revocation. | Signatures and CVE scans are evidence, not guarantees; no package auto-executes downloaded tooling. |
| Recovery and migrations | Versioned event schema and stores; snapshots, corruption detection, restore drill, data export, rollback and key rotation. | Test power loss at every write, incompatible versions and backup policies; avoid silently dropping private data. |
| Cost controls | Per-workspace and per-call budgets for inference, tokens, disk, network, image generation, jobs and background research. | Show estimated vs actual resources; quotas are enforced externally; no hidden model-driven spending or endless retries. |
| Hardware scheduling | Broker explicitly chooses among CPU, one-GPU hybrid and future multi-GPU based on verified kernels, memory and queue budgets. | Current implementation has only experimental single-Q8-tensor offload; two-adapter diagnostics are not dual-model inference. Measure actual work and fallback. |
| Evaluation integrity | Pin model/data/tool versions, split by source and time, use sealed held-out tests and leakage checks. | Test contamination, evaluator reliability and hard negatives; publish failed/blocked cases and total cost. A leaderboard score alone is not proof of security. |
| Licensing | Machine-readable license and permitted-use metadata on models, tools and corpus sources. | Metadata is a cue, not a legal determination; human/legal review for derivative training, publication and jurisdiction-specific requirements. |
| Privacy and side channels | Treat identifiers, prompts, embeddings, hashes, timing, traces, images and learned representations as potentially sensitive. | Tenant-specific keys/ACLs, access audits, consent and retention; DP or encryption does not prevent every leak. Test real threat models. |

## 3. One practical prototype to test the concept

**Objective:** Determine whether a small model plus typed local evidence and calculation can answer changing questions more accurately and usefully than simpler alternatives at an acceptable end-to-end cost. No claim of training a new model.

1. **Fixture:** a small explicitly authorized corpus of public or synthetic release notes and three local project files. Tag versions, source spans and access groups; create held-out questions, including arithmetic, missing facts, changed/retracted claims and contradictions. Use synthetic sensitive strings, not real secrets.
2. **Baseline A:** same compatible model with no retrieval; **B:** same model with conventional SQLite FTS retrieval; **C:** same model, FTS and bounded calculator; **D:** C plus R1 dependency invalidation and R2 typed evidence programs. Add an existing agent baseline when feasible. Keep model, prompt budget and test harness fixed; report extra tools and indexing cost.
3. **Implementation boundary:** local-only read-only SQLite/FTS, deterministic calculator, bounded typed program interpreter, generated-result review screen and structured logs. No autonomous web, package-provided executable code, external writes, Docker socket, federation or fine-tuning. Implement real authentication/scoping before multi-user data; until then use synthetic isolated stores only. Existing P0/P1 issues listed in the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md) are prerequisites for sensitive or shared use.
4. **Measurements:** per-question correctness and citation support, stale/unauthorized results after changes, abstention, exact math/tool accuracy, latency to first visible output and total answer, index build/update time, peak RAM/disk and failure counts. Capture model version, prompt/response policy and source snapshot; maintain a separate blind test set. If sample size is small, report raw paired outcomes, not misleading precision.
5. **Initial go/no-go:** agree task-specific quality floor and cost ceiling **before** running; reject any unauthorized retrieval, stale response after a tested revocation, fabricated success receipt, unintended action, or regression beyond the agreed floor. If D does not improve on C when complexity and maintenance are counted, keep C and document the negative result. No illustrative threshold here is a measured outcome.

### Example trace (proposal)

For a synthetic question “How many issues remained after 12 were fixed from 37, and is the release note current?” the system retrieves an authorized versioned release note, calculates `37 - 12 = 25` using the exact calculator, cites the source for the counts, checks the snapshot's expiry, and distinguishes **25 as calculated from the note** from whether the current status is known. If the note is revoked, the next query must not reuse its cached answer. This is an example of desired behavior—not a captured Nexus run.

## 4. What would count as a genuine advance?

A compelling result would be a **reproducible quality–cost frontier improvement**: for example, better held-out, evidence-supported coding/QA success at equal total time and resource budget than the best same-model retrieval/tool configuration and a strong existing agent, while maintaining the same or stricter authorization and privacy guarantees. Alternatively, achieving equal quality with demonstrably lower total costs would be valuable. Claims must include a precise task, environment, confidence/error range, baselines, licensing, failures and independent reproduction. Self-reported confidence, synthetic speedups, raw benchmark wins on contaminated data, mathematical analogies to brains or arbitrary claims of surpassing intelligence do not establish such an advance.

Longer-term research may explore new neural architectures, learned graph planners, compatible-checkpoint merging, federated learning or distillation, but these need separate training/data permissions, calibrated evaluation and independent safety work. Privacy-preserving collaboration is a research goal, not a guarantee that all secrets or inferred private details can never leak.
