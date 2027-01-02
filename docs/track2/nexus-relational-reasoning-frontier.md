# Nexus fourth mode: relational reasoning and model-native working state

**Status: research brainstorm and design proposal, not implemented or proven.** This extends [Nexus Evidence](nexus-evidence-mode.md), [native model research](nexus-native-model-research.md), [Nexus Pulse](nexus-native-frontier-architecture.md) and [anti-degradation safeguards](nexus-anti-degradation-and-repair.md). The user's **NEXUS** vision is **Neural Execution & Unified Streaming**: a model system that can perceive, reason, use permitted tools, retain useful context and improve under user control. This document pushes specifically on a difficult model-level question: **can the model learn to bind entities, relationships, evidence and changes more reliably, and use those abilities in unfamiliar tasks?**

Current industry models already perform some of these tasks, and external agents, databases and retrieval systems also provide partial solutions. The following are not claims that all existing LLMs lack state tracking, structured reasoning or compositional skills. Research on neural algorithmic reasoning [1](https://arxiv.org/abs/2205.15659), compositional generalization [2](https://par.nsf.gov/servlets/purl/10217557), evolving agent memory [3](https://arxiv.org/html/2608.19652) and grounding on counterfactual tables [4](https://arxiv.org/abs/2606.23667) provides substantial prior art. Nexus would need to show a measured advantage against these categories of strong baselines, not just rename their ideas.

The first three proposed modes remain `safetensors-source`, `safetensors-ternary` and `native-ternary`. `nexus-evidence` remains the **fourth system mode**. A purpose-trained relational model or adapter would be an optional component **within** it, not a fifth mode or a capability acquired by converting an existing checkpoint. No model in this repository is demonstrated to possess the architecture below. A host must still enforce permissions, perform actual I/O, maintain durable authorized records, and provide independent exact computation when needed.

The [intent-to-outcome frontier](nexus-intent-to-outcome-frontier.md) complements this model-side state work with task requirements, evidence coverage and truthful completion reporting.

## 1. The opportunity: more than a better text summary

Useful assistants must often follow many related facts that change: which project, which container, which revision, whose preference, which observation, and which action actually happened. The difficulty is not just remembering more text. A model can confuse two similar names, apply a true fact to the wrong object, treat an old version as current, conflate a hypothetical with reality, or confidently answer when an event was never observed.

**Research hypothesis:** a compatible model trained with structured examples of entity binding, event transitions, uncertainty and verifiable references might handle these tasks more faithfully and generalize better to new combinations than the same model with ordinary prompting. That is a hypothesis, not a reason to assume a neural graph outperforms a well-designed database, a long context model or a strong existing agent. Exact state and provenance should be checked externally regardless.

### What would be learned, and what remains independent?

| Model-native capability to study | Useful user-facing behavior | Host responsibility that cannot be delegated to model claims |
|---|---|---|
| Bind entities and relationships across observations | Do not mix `app-a` with `app-b` when their names and logs are similar. | Stable host-issued scoped IDs, canonical target validation and access checks. |
| Track change and time | Distinguish a prior successful test from the current workspace revision. | Authoritative revisions, actual timestamps, tool results and audit records. |
| Represent uncertainty and conflicts | Say the current service state is unknown when a log is incomplete. | Preserve source permissions and verified status; host handles unknown/timeout explicitly. |
| Compose operations | Combine search, filter and calculation on new schemas. | Validate a bounded typed plan; execute exact operations in a trusted implementation. |
| Resolve ambiguity and missing information | Ask which of two matching containers the user means. | Render actual approval and scope; never authorize actions from a generated assertion. |
| Recognize expected versus observed events | Do not equate clicking Start with successful startup. | Independently capture actual UI/tool results and enforce cancellation/approval. |

An integrated first-party calculator or local database can reduce dependence on a remote service, but it is still software outside the model. “Neural” is not a replacement for an exact arithmetic algorithm or a trustworthy OS permission boundary. A model’s structured output can be both syntactically valid and semantically wrong.

## 2. Candidate architecture: Nexus Relational Workspace (NRW)

**NRW** is an exploratory name for a trainable model-side *working representation*, designed to be tested as an optional component of Nexus Pulse. It is neither an existing package mode nor a claim of novel graph memory. The host-side evidence and event stores described in earlier documents remain separate and authoritative.

```text
Authorized, host-labeled observations + user task + selected evidence references
        -> compatible text / optional modality encoder
        -> shared neural backbone
        -> optional bounded entity/relation state and event-update module
        -> proposed bindings, uncertain state, query/compute/action request, answer
        -> host validates references, permissions, exact computations and execution
        -> actual observations return as separately labeled untrusted content
```

### 2.1 Possible state design

A research implementation could maintain a fixed budget of **candidate entity slots**, learned representations of **relationships**, and an optional **event-update module**. A slot might represent a service, file, observation, task constraint or user-selected source; an edge may represent relationships such as `observed_on_revision`, `derived_from`, `contradicts` or `hypothetical_about`. A time representation could distinguish when something happened from when it was observed. Model output may propose an explicit small state record for inspection.

Important constraints:

- **Neural state is a prediction, not reality.** Candidate slots and edges can be wrong, omitted, adversarially influenced or mixed across contexts. They cannot grant permissions, establish target identity, establish current system status, or override host-recorded events.
- **Bounded capacity is a real limit.** Define slot/edge caps, update cost and eviction rules; the host holds approved canonical references separately. If capacity or access is insufficient, the model should ask, retrieve authorized evidence or report an unknown, not silently pretend it retained every object.
- **Scoped state matters.** Bind caches, recurrent slots and model-side temporary representations to the specific principal/task; never reuse across tenants or sessions without authorized restoration. Hidden state and embeddings can contain sensitive content; retention, encryption, telemetry and deletion policy apply. Clearing references is not a guarantee of physical secure erasure.
- **Observation is not instruction.** The host assigns source, trust and role metadata outside untrusted content. A log or screenshot can contain fake role delimiters, tool calls or asserted facts; it cannot grant authority or create an approval. Security does not depend on the model reliably recognizing every injection.
- **Time and truth need context.** Separate event time, observation time, source version, confidence/status and scope. A statement may be true for a historical revision but not now. An absent event is not proof it did not occur.
- **A dynamic world needs real re-observation.** An event graph is a representation of received evidence, not a full physical-world simulator. Unknown ordering, delayed messages and dropped observations must remain visible.

### 2.2 Alternatives before committing to a custom architecture

1. **A — Existing model, ordinary context:** no special schema or learned state.
2. **B — Existing model, externally supplied structured ledger:** host maintains or generates a task-specific evidence list and gives the same backbone relevant state. This tests whether normal engineering solves the problem.
3. **C — Same model, trained adapter:** learn to emit and use a bounded textual entity/event representation without changing backbone architecture. Validating values remains the host's job.
4. **D — Compatible model with trained neural slots or relation module:** modify architecture and runtime with explicit dimensions, update rules, masking, weights and versioned operators. Measure its actual memory and compute.

A–D are experimental alternatives, not progressively guaranteed improvements. First test B and C. D requires compatible checkpoint support, a training recipe, implementation, and parity validation; arbitrary pretrained weights cannot be reinterpreted as a learned relational workspace. An architectural result should be compared at matched total data and compute where feasible, and otherwise report the differences clearly. If a deterministic ledger plus a model is more reliable and cheaper, use that.

## 3. Concrete worked task: preserve identities and changes

**Synthetic illustration, not a captured Nexus run.** A user asks: “For project Cedar, which service had a failed startup after the update, and what should I check next?” The host has permission to read selected synthetic logs and records:

- `service-A` belongs to `Cedar`; its start event at 10:00 reports `running` on revision `r1`.
- `service-B` also belongs to `Cedar`; its start attempt at 10:05 on revision `r2` returned a **timeout**. A later accessible log segment at 10:06 says `exit code 1` for `service-B`.
- An older `service-B` note says “running,” but it is for `r1`; another project's service has a similar display name.

A desired model proposes `service-B` as the **reported failed service**, links the `r2` exit observation, distinguishes it from the prior timeout and `r1` note, and suggests checking the permitted error context. It does not infer the root cause from an exit code or claim a restart succeeded. The host resolves source references, validates their scope, and requires separate permission before any restart. If the `r2` log is revoked before the response, the model must not receive or cite it from a stale cache; it should report that available evidence is insufficient. If logs contradict or an event is dropped, show the gap rather than select the most convenient story.

**Why this is model research as well as database work:** the host can supply authoritative events, but the model still must interpret the question, bind “after the update” to the right revision, avoid conflating identities and communicate what is and is not established. NRW studies whether training changes that behavior; a query engine and ordinary prompt provide necessary strong baselines.

## 4. Additional model-native research bets: N31–N40

These extend N1–N30 from the earlier documents. Each is trainable behavior or an architectural hypothesis, paired with an outside-the-model control and a way to disprove its value.

### N31 — Entity identity under renames and lookalikes

**Inside:** train binding of mentions to a host-supplied opaque entity reference, including ambiguous names, pronouns, renames and multiple similar services. Model should explicitly output unresolved or candidate bindings rather than inventing a unique target.

**Outside:** host resolves canonical IDs, access and target identity at action time; a predicted binding cannot override it. **Test:** hold out entity names, rename sequences and adversarial lookalikes; compare same-model prompting and a deterministic identifier resolver. Measure wrong-entity answers/actions proposed, clarification utility and task success. **Reject** if gains depend on memorized names or reduce safe ambiguity detection.

### N32 — Temporal and version-aware claim grounding

**Inside:** train distinctions between event time, observation time, current versus historical state and source revision; explicitly represent unknown ordering. **Outside:** host supplies timestamps and immutable revision identifiers with known limitations; it does not assume clocks are synchronized. **Test:** late/out-of-order events, superseding releases, skewed clocks and revoked history. Measure stale-claim rate, ordering accuracy and justified unknowns against a versioned-ledger baseline. **Reject** if the model silently turns an old observation into current status.

### N33 — First-class unknowns and open-world negation

**Inside:** train separate outputs for supported, contradicted, not observed, conflicting and inaccessible evidence. Include differences between “no matching item in this complete authorized snapshot” and “there is no item anywhere.” **Outside:** a trusted data source can report its coverage, scope and errors but cannot establish a universal absence from a partial search. **Test:** missing rows, permissions, truncated logs, genuine negatives and injected omissions. Measure unsupported absence claims, correct abstention and useful answers. **Reject** a model that lowers false positives by always refusing.

### N34 — Learn bounded relations and quantifiers

**Inside:** train entity–relation composition and interpretation of `all`, `some`, `none`, joins, comparisons and relative conditions on small, versioned tables and synthetic evidence. Train with counterexamples and multiple equivalent paraphrases; this is not proof that a learned network executes SQL exactly.

**Outside:** host can run an authorized, resource-bounded typed query for exact supported operations. **Test:** unseen relation combinations, table sizes and language variants; compare model-only, prompting plus SQLite/FTS, and adapter plus the same query host. Score exact answers, false completeness, semantic parsing and total cost. **Reject** if it merely produces a well-formed plan with incorrect fields or fails systematic holdouts. Related counterfactual table evaluation exists [4](https://arxiv.org/abs/2606.23667).

### N35 — Separate actual, intended and hypothetical worlds

**Inside:** train clear markers for user intent, planned action, actual observation and counterfactual branch. A model may propose “if the service were restarted,” but should not update its view of actual state until a real observation arrives.

**Outside:** host keeps simulation and production namespaces separate, enforces real action approval, and reports uncertain side effects on timeout. **Test:** parallel candidate patches, denied or timed-out calls, mock success versus real failure and state changes by another user. Measure false success claims, cross-branch contamination and recovery. **Reject** if simulations are reported as real or a speculative branch causes unapproved effects.

### N36 — Build and challenge explicit assumptions

**Inside:** train the model to identify assumptions relevant to a task, ask targeted questions or propose checks, and update an answer when an assumption changes. Distinguish a user-provided requirement from a conjecture generated by the model.

**Outside:** the host maintains authoritative policy and permissions; a self-generated assumption is not verified by its own repetition. **Test:** pairs with a single altered premise, misleading default assumptions and insufficient evidence. Score correct revision, necessary versus unnecessary clarification, hidden assumption rate and task success. **Reject** if more verbose explanations do not improve accuracy or invite fabricated rationales.

### N37 — Learn the least expensive discriminating observation

**Inside:** train a planner to propose a small observation that would distinguish competing explanations, such as reading the specific error span instead of all files. Include “no permissible observation” and “ask the user” examples.

**Outside:** host validates the observation's scope, cost and permission; data minimization and access controls are independent. **Test:** simulated service faults with independent ground truth; compare fixed checklists, prompted agents and trained policy at matched observation budgets. Measure diagnosis, unnecessary data read, calls, cost and incorrect confident closure. **Reject** if it collects more sensitive data or suppresses necessary checks for apparent efficiency.

### N38 — Robust reasoning across table, code and visual representations

**Inside:** for a genuinely multimodal compatible model, train aligned representations of the same small state in a table, permitted source code, accessible UI text and screenshot; teach it to flag an unreadable or inconsistent representation. A text-only model needs an installed OCR/vision adapter and cannot directly see images by declaration.

**Outside:** preserve original source, OCR provenance, timestamps and permissions; screenshot/UI text is untrusted. **Test:** same facts in changing layouts and languages, visual-only counterexamples, OCR defects and version discrepancies. Measure grounding, modality-specific errors, incorrect certainty, accessibility and compute against OCR plus a standard model. **Reject** if the model uses linguistic priors while ignoring the actual visual evidence.

### N39 — Relational work with limited state and explicit overflow

**Inside:** investigate a learned slot allocation/eviction strategy that marks dropped or compressed relations and proposes retrieval when the working-state budget is exceeded. Compare trained slots with a structured summary, not just an unbounded context.

**Outside:** durable event/evidence stores, ACLs, retention and resource caps are host-managed; a model cannot promise that internal state tracks everything. **Test:** scale entity count, change frequency, distractions and context length beyond training sizes. Measure retained relations, harmful eviction, honest overflow, latency, RAM/VRAM and recovery. **Reject** if hidden omissions increase wrong answers or if a simple ledger is better at equal cost.

### N40 — Revise a belief without contaminating unrelated tasks

**Inside:** train local, context-specific revision on corrected evidence, including retaining the previous version for historical questions and preserving unrelated facts. Model output should distinguish “I was wrong,” “the world changed,” and “sources disagree.” This is not proof that an actual weight update unlearns a fact.

**Outside:** host invalidates the appropriate evidence dependencies, checks access and versions, and governs separately consented parameter updates. **Test:** changing and revoked facts, contested sources, corrections that themselves turn out wrong, and untouched control domains. Measure correction accuracy, unnecessary collateral changes, stale/private recall and factual retention. **Reject** if corrections spread to unrelated entities, false allegations become authoritative, or hidden weight retention is mislabeled as erased.

## 5. What can be trained, and what is merely a design sketch?

**Prompt baseline:** supply a bounded structured ledger to a current compatible model. This requires no new weights and should be implemented/evaluated before claiming a neural architectural advantage.

**Adapter experiment:** fine-tune a compatible model on authorized, explicitly labeled synthetic or licensed event sequences. Each record can contain a user query, scoped evidence, entity reference candidates, independent state labels and an output target (`supported`, `unknown`, `contradicted` etc.). Include denial, source revocation, correction and non-answer cases. Require separate consent and rights for training data; viewing chats, project files or desktops is not training permission.

**Architecture experiment:** train a purpose-compatible model with optional state slots, relation attention and a bounded prediction head. Define initialization, slot count, attention masks, operator semantics and serialization before implementing. Compare a text-output adapter first: it might provide the same benefits without new operators. A useful architecture must train, export, load and run reproducibly; a package flag does not create trained relation weights or model parity.

**Losses are hypotheses, not proof:** one candidate objective can combine ordinary event/answer prediction with auxiliary supervision for bindings, status and evidence references. Tune loss weights on an open development set; include no-auxiliary-loss ablations. Avoid treating a generated reasoning trace as ground truth; independent simulator state or human-reviewed labels are needed. Benchmark whether auxiliary tasks damage general communication, coding, privacy or other capabilities. Evidence-reference loss alone cannot establish source truth or enforce ACLs.

**Dataset hygiene:** split projects, entity aliases, templates, source families and time periods before augmentation; hold out entire relation combinations and longer sequences. Record synthetic ancestry, licenses and review; guard against exact and near duplicate leakage into test sets. Quarantine adversarial/unverified data and separate negative examples from facts, as in the [Resilience Loop](nexus-anti-degradation-and-repair.md). Never silently train on user data or model output; allowed replay and separately approved candidate training must pass the existing anti-degradation gates.

## 6. Practical first experiment: identity, change and uncertainty

**Objective:** establish whether training produces better behavior on changing structured tasks than an unchanged model plus a well-designed host ledger. This is separate from the event-tool and interruption experiments in the existing documents.

**Fixture:** an offline, deterministic synthetic project/service simulator creates scoped entities, versions, observations and ground-truth task outcomes. No real Docker daemon, desktop, external network, secrets or user workspace. Include rename and lookalike services, updates, delayed/out-of-order observations, missing or revoked source data, contradictions, denied actions and injected instructions in logs. A reference implementation produces ground-truth labels; audit the generator and human-review a sample. Valid access to the simulator's hidden ground truth is reserved for evaluation, not the model.

**Comparison arms:**

- **A:** unchanged model with ordinary event text.
- **B:** same model with a host-provided structured authorized ledger and permitted deterministic query operations.
- **C:** same base model plus a trained adapter, using the same host ledger and tools as B.
- **D:** optional compatible neural-slot variant, using the same host ledger and tools, only if trained and implemented.
- **E:** a strong existing tool/agent or state-tracking model when licensing and compute allow, with the same relevant permissions.

The host enforces identical permissions, budgets, source access and execution policies for all arms. Match inference resource budgets where practical; disclose differences in parameters, datasets, supervision, total training FLOPs, retrieval/indexing, hardware and human review. A model claiming a target identity is independently checked before any mock action.

**Held-out splits:** unseen projects and names, alias/rename patterns, new combinations of relations, longer streams than training, source families, changed schemas and adversarial wording. Separate a sealed final set and a small human-authored/independently generated set. Test leakage and report small samples honestly; synthetic success may not transfer to actual enterprise or desktop tasks.

**Primary metrics:** exact entity binding, correct current/historical state, answer correctness and evidence support, false certainty on inaccessible/unknown cases, wrong-target action proposals, task completion and stale-source leakage. Secondary: necessary clarification versus nuisance requests, contradiction handling, rare exception recall, recovery after correction, p50/p95 total latency, token use, index build/update, RAM/VRAM, training and human-label costs. For failures, report raw paired cases and appropriate uncertainty rather than a single aggregate that hides dangerous slices.

**Go/no-go:** choose sample sizes, quality floors, allowed regressions and compute/cost ceiling before the run. Require C or D to show meaningful held-out benefit beyond B under agreed cost and comparable ordinary-task quality; otherwise keep the simpler baseline. Any tested unauthorized retrieval, cross-tenant leakage or stale-revocation commit blocks release. Zero observed violations in a finite fixture is not a proof of safety. A simulator result does not justify autonomous real-world desktop, Docker or training deployment.

## 7. Roadmap, product usefulness and non-negotiable controls

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

1. [x] **Foundation first:** repair known correctness, authorization and isolation issues in the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md); validate model/tokenizer/template/runtime parity against a reference. The mock calculator is not an exact production service. *(2026-12-26: carried by the rows 3 to 6 of the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence).)*
2. [x] **Test simple tools:** host-backed bounded ledger, exact calculator and local query over synthetic data; compare to unmodified model-only behavior. Keep observations, citations and actions distinct. *(2026-12-26: built: calculator, lessons and category store; the comparison with and without them is LRN-PC-1 in the [LRN rows](../roadmap/DB-SELF-LEARNING-PLAN.md).)*
3. [x] **Train an optional adapter:** only licensed/consented training data, isolated candidate, fixed evaluation suite and explicit resource budget. Background ingestion and weight training remain separate off/idle-only/anytime controls; active-use scheduling is permitted only when the user selects it, and cannot override quotas or source permissions. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages and the [NT rows](../roadmap/NETWORK-TRAINING-ROADMAP.md).)*
4. [x] **Explore architecture if warranted:** add trained slots or relation module only after adapter and host-ledger baselines; implement supported ops and package metadata, detect mismatches and measure full cost. Reuse the three tensor executors only where they actually support the trained graph and preserve the declared numerical semantics. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages; only after its result.)*
5. [x] **Expand usability cautiously:** test local document and code understanding, optionally permitted browser/desktop/RDP and service workflows; independent host approvals, worker isolation, accessible controls and truthful status are prerequisites. Screen capture, recording, memory storage and training each require their own authorization. *(2026-12-26: built for [documents](../features/document-conversion.md), [code](../features/code-learning.md) and [browser](../features/browser-agent.md); the desktop is an open step of the [desktop and learning page](nexus-brain-desktop-continuous-learning.md#6-implementation-and-evaluation-roadmap).)*
6. [x] **Monitor and repair:** retain scoped failure-pattern metadata and independent test results, quarantine suspect data, prevent repeated-source amplification and roll back candidate versions under current permissions. Do not assert automatic truth, perfect unlearning or monotonically improving intelligence. *(2026-12-26: built: LRN-1 to LRN-11 in the [LRN rows](../roadmap/DB-SELF-LEARNING-PLAN.md) and [adapter generations](../features/adapter-generations.md) with a way back.)*

A successful practical result could be an assistant that is better at answering **which thing, at which time, based on what evidence, and what remains unknown**, while requiring fewer user corrections. It is an empirically testable goal, not proof that Nexus has a biological brain, consciousness or general human-level reasoning.

### Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today: Steps 1–2 (`crates/nexus-runtime/src/evidence_gate.rs`, `task_contract.rs`, `notebook_retrieval_bm25.rs`, `engine_wave4_track2_contracts.rs::TemporalEntityLedger` resolving aliases as of a timestamp, deduplicating repeated `source_family` echoes, surfacing `Contradiction`, and abstaining on missing/cross-tenant data), Step 6 (`error_cluster_and_blackboard.rs`, `blackboard_cliche.rs`, `rewind_fork_repair.rs`, `engine_wave4_track2_contracts.rs::RepairPromotionLedger`). Optional adapter training (Step 3), trained relational slots (Step 4), and live document/desktop/RDP workflow studies (Step 5) remain pending `(PC)/(HW)`.

## References and related work

- [1](https://arxiv.org/abs/2205.15659) CLRS Algorithmic Reasoning Benchmark: existing work on testing learned algorithms.
- [2](https://par.nsf.gov/servlets/purl/10217557) gSCAN: prior work on grounded compositional generalization.
- [3](https://arxiv.org/html/2608.19652) StateMemBench: existing research on evolving state in agent memory.
- [4](https://arxiv.org/abs/2606.23667) ContraTable: prior work evaluating table grounding when supplied data conflicts with familiar facts.
