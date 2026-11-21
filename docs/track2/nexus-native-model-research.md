# The Nexus: native model capability and unified execution research

**Status: research and design proposal; not implemented, benchmarked, or a claim of a new trained model.** This extends the [fourth-mode design](nexus-evidence-mode.md), [brain-inspired Nexus proposal](nexus-brain-desktop-continuous-learning.md), and [research frontier](nexus-evidence-research-frontier.md). **NEXUS** here follows the user's expansion, **Neural Execution & Unified Streaming**. The aim is not merely to wrap another model with more services: investigate what a neural model can learn to do *natively*, how it can communicate with its execution environment, and which responsibilities must remain outside the model for correctness, security or user control.

The industry already has native multimodal models, function calling, recurrent and retrieval-aware models, structured decoding, long-context models and agent training. These capabilities differ significantly by model and product; none of the ideas below should be read as “no model can do this today.” Toolformer, Gorilla and RETRO, for example, establish substantial prior art [1](https://arxiv.org/abs/2302.04761) [2](https://github.com/ShishirPatil/gorilla) [3](https://arxiv.org/abs/2112.04426). A compelling Nexus result would be a demonstrable improvement over strong current models **and** agent frameworks, at matched quality, total cost and authorization boundaries. Combining existing parts or calling it brain-like does not establish novelty, consciousness or general intelligence.

The [Nexus Pulse frontier](nexus-native-frontier-architecture.md) extends this plan with a concrete streaming/state architecture, further model-native research bets, dataset requirements and a separate controlled interruption experiment. The [anti-degradation and repair plan](nexus-anti-degradation-and-repair.md) adds model-level proposals for source awareness, feedback-loop detection and learning safely from labeled mistakes, with separate host safeguards. The [relational reasoning frontier](nexus-relational-reasoning-frontier.md) adds ten bets on identity, versioned facts, unknowns and compositional transfer, with a controlled model-versus-ledger experiment. The [intent-to-outcome frontier](nexus-intent-to-outcome-frontier.md) explores trainable requirement tracking, evidence selection and honest completion reporting.

## 1. What “inside the model” means

There are several different forms of integration. They have different development costs and risks:

1. **Prompt/interface only:** an existing model receives tool schemas and examples. No model weights or architecture change. Useful baseline, not a native model redesign.
2. **Learned behavior:** supervised or other permitted training changes a compatible model or adapter so it better recognizes uncertainty, produces valid requests, uses evidence and responds to tool results. The runtime still executes those requests.
3. **Architectural integration:** trained additional encoders, recurrent state, output heads, cross-attention, routers or a purpose-built network change the forward computation and require supported operators, compatible checkpoints, training and runtime implementation. Changing a file extension or inserting metadata does not create these abilities.
4. **Trusted integrated product components:** a Nexus distribution can include a host-owned calculator, database, browser, sandbox, desktop adapter or scheduler. These are first-party components, but they are still **outside the neural model** and must not inherit its authority. “First-party” does not mean infallible or secure.

Each proposal below names its location, learning approach and remaining boundary. A capable model should *know when and how to ask*, but cannot itself guarantee arithmetic exactness, real-world freshness, process execution, authentication, privacy, permission enforcement, or that an external operation succeeded. Putting a symbolic interpreter in the same executable, package or device does not make it learned neural reasoning.

The three existing proposed tensor modes (`safetensors-source`, `safetensors-ternary`, `native-ternary`) remain unchanged. The fourth `nexus-evidence` mode is a system execution mode and may host a capable stock model, a compatible fine-tune, or a future purpose-trained **Nexus-native** model. A native checkpoint is an optional research track *within* the fourth mode, not a fifth mode or an automatic conversion of existing weights. It must declare its actual architecture, operators, tokenizer, encoding, parameter versions and installed modality adapters; incompatible models fail explicitly rather than pretending compatibility. Its weights and declarative manifest can be immutable in `.nexus`; personal memory, credentials, permissions, conversation data and mutable job state remain separately protected.

## 2. A model-to-world contract: what gets learned and what stays trusted

| Need often handled by surrounding software | Potential native model skill | First-party host responsibility that must remain outside | Key tradeoff |
|---|---|---|---|
| Tools and API selection | Learn when to call, abstain, choose a schema and form arguments; interpret errors and recover. | Discover actual tools, validate arguments, authorize and execute, return truthful status. | Better tool competence can reduce orchestration, but a generated call cannot grant itself access. |
| Memory and retrieval | Learn when to query, construct a query, integrate conflicting evidence and request updates. | Scoped durable store, deletion, access checks, index and provenance. | Trainable attention may improve relevance; hidden state alone is not durable, auditable or reliably erasable. |
| Grounding and citations | Predict evidence references and unsupported claims while drafting. | Resolve authorized source IDs/spans and independently check references; show source access limitations. | Learned citations can be fabricated; a correct-looking locator is not proof of entailment. |
| Arithmetic and code | Learn problem decomposition and valid, bounded compute requests; answer simple cases directly when appropriate. | Exact calculator, parser, interpreter, sandbox and test execution as installed and allowed. | Neural arithmetic is approximate; symbolic operations cost latency and can also have implementation bugs. |
| Planning and workflows | Predict next step, expected observation, uncertainty and recovery. | Policy, budgets, execution, idempotency, progress and approval state. | A model can plan, but an invented outcome is not real execution. |
| Image/audio/desktop | A trained multimodal model may interpret pixels, speech or UI elements directly. | Isolated capture and input, transport, target identity, permissions, cancellation and secure device access. | Neural interpretation remains fallible; a vision encoder does not grant safe GUI control. |
| Fresh information | Learn whether a claim needs a current source and how to form a search. | Authorized local/remote discovery, network policy and source timestamp/rights. | Frozen weights cannot reliably provide up-to-date or private facts they never observed. |
| User preferences | Learn how to use consented preference records and ask when inconsistent. | User-owned scoped preference storage, edits, export, expiry and delete. | Fine-tuning preferences may be hard to reverse or separate between users. |
| Safety | Learn to recognize risky instructions and suggest safer alternatives. | Independent host authentication, authorization, approval, isolation and kill switch. | Learned refusals are defense in depth, not an access-control mechanism. |

A task can remain fully local without relying on an outside vendor if the user has installed compatible models and first-party workers. It still needs software and hardware outside the neural network, and model licenses, compute capacity, OS support and security policy remain real constraints. No model file can supply real-time information or actuate a machine without some input/output and execution interface.

## 3. Proposed Nexus-native neural interface

### 3.1 Event-aware model, with explicit trust boundaries

**Hypothesis:** Train a model on interleaved, typed sequences of user intent, bounded action *proposals*, externally supplied tool observations and explicit final/uncertain answers. This could improve multi-step tool use over prompt-only wrappers. The trained network remains a stochastic proposer, not the event authority. Tool-aware training is established prior art [1](https://arxiv.org/abs/2302.04761) [2](https://github.com/ShishirPatil/gorilla); the research question is whether a particular Nexus training mix and interface measurably improve outcomes.

```text
host envelope: session, task, policy snapshot, source IDs and budgets
  -> model input: user request + authorized tool catalog + scoped observations
  -> MODEL proposes: ANSWER | ASK | RETRIEVE | COMPUTE | ACTION | STOP
  -> host parses, validates, authorizes, budgets and executes or denies
  -> host emits a typed observation (including denial/failure/timeout)
  -> model reconciles expectation vs observation and proposes next step
  -> host publishes an answer and/or asks user for approval
```

These labels are conceptual protocol messages, not existing special tokens or accepted wire formats. The **host** assigns role, source and trust metadata in an out-of-band envelope. Text printed by a document or terminal cannot become a privileged event merely by containing `ACTION`, an XML/JSON delimiter or a model-style special token. Escape/control special token IDs at serialization boundaries, enforce size limits and version schemas; do not rely only on quoting or instructions. A tool result is untrusted for instructions even when a trusted broker accurately reports that the tool emitted it.

An action proposal might contain a declared goal, exact tool ID and typed arguments, expected observation and optional evidence references. The host validates it against the active grant, tool schema, target, rate, current user approval, expiry and risk; a model's claimed risk level or “approved” label is never authoritative. The result includes status `success`, `failure`, `denied`, `timeout`, `cancelled` or `unknown`; `success` should mean only what that tool's contract actually verifies. Streaming a partially generated call does **not** execute it: parse a complete bounded message, validate, get approval if needed, and then execute. Errors and revocations must be model-visible but do not allow the model to escalate permissions.

### 3.2 Unified Streaming: concrete semantics to investigate

Explore one bounded sequence of typed event **references**, not a requirement to store all raw private data: user input, observed screen/audio segments when opted in, tool proposal/result, evidence references, progress, permissions, cancellation and final output. Envelopes need version, session/task ID, principal and workspace, host-assigned sequence number, timestamp, event type, provenance and payload digest/reference; tool calls also need correlation and idempotency IDs. Treat clocks and network delivery as imperfect: per-session ordering and deduplication do not imply a global wall-clock order or exactly-once execution. Host records can contain private material and need scoped access, encryption, retention and deletion policies.

Test incremental model output, backpressure, dropped/late/duplicate frames, interrupted streams, reconnect and replay. The host keeps a durable lifecycle for external effects; a reconnect cannot silently repeat an uncertain action. Stream revocation and cancellation as high-priority host events, while acknowledging that a remote action already accepted may not be reversible. The model must not be given a claim of success until there is an appropriate observation. Live interaction and optional recording/learning remain separate permissions.

## 4. Direct model research bets

Each is a **proposed capability** with suggested training, a remaining external boundary and a falsifiable test. No training data or trained Nexus model is claimed to exist.

### N1 — A learned evidence and uncertainty head

- **Inside:** optionally train an auxiliary head or typed decoder to mark each answer claim as supported, contradicted, unknown or dependent on a tool result, with proposed source-span IDs. Train on licensed examples containing both supporting and misleading sources, plus answerable and unanswerable cases; use human-reviewed or independently checked labels. For an existing checkpoint, begin with fine-tuning structured text output, not an unimplemented new head.
- **Outside:** the host validates that source IDs are real, visible to the principal and version-matched; an independent evaluator checks span support. A label or numeric confidence from the model is not a proof or a universally calibrated probability.
- **Test / reject:** compare same-model prompting, schema-constrained decoding and trained behavior on held-out sources, changed facts and adversarial distractors. Measure claim support, fabricated references, false confidence, abstention vs usefulness, calibration by slice and full cost. Reject if it improves formatting but not grounded correctness or increases false certainty. Related hallucination evaluation includes [4](https://arxiv.org/html/2505.17345v1).

### N2 — Native intent-to-capability and tool-error competence

- **Inside:** train on diverse multi-turn traces with available and unavailable tools, schema changes, denied calls, ambiguous requests, failed operations and opportunities to stop. Learn to select minimal valid arguments, recognize lack of permission, ask a focused question and incorporate real returned errors. Include both benign tasks and malicious instruction-in-data examples.
- **Outside:** the capability broker checks current tool contracts and permissions, parses complete calls and performs exact execution; no neural decision bypasses policy.
- **Test / reject:** hold out tool families, API versions and task templates; compare prompt-only and established function-calling models/agents with identical tools and latency/compute budgets. Track valid-call rate, selection and argument accuracy, successful tasks, invalid retries, denial compliance and unauthorized action attempts. Reject any capability gain achieved by disabling policy or repeatedly trying alternative unauthorized paths.

### N3 — Typed computation without pretending neural arithmetic is exact

- **Inside:** learn to represent numeric intent as a small typed computation request, including units, precision, uncertainty and missing operands; interpret exact results without changing them. Investigate an optional trained arithmetic/quantity head only as a proposal, with explicit precision and error measurement.
- **Outside:** a deterministic, independently tested bounded calculator performs precise arithmetic, unit conversions only when their definitions are authorized and unambiguous, and returns errors on invalid input. The current mock calculator is not suitable ([D1](../reports/20261120-comprehensive-remediation-plan.md#d1--mock-calculator-can-silently-return-incorrect-results-p1-correctness)).
- **Test / reject:** vary numbers beyond training ranges, units, rounding, division by zero and ambiguous statements. Compare model-only, prompted tool use and trained tool use; measure routing, exact answer, unit fidelity, total latency and false calls. Reject a claimed native-exactness benefit based on small in-distribution examples.

### N4 — Retrieval-aware representations and memory write proposals

- **Inside:** compare learned query representations, retrieval-conditioned attention or adapter layers against ordinary retrieved-text prompting. The model proposes whether and what to retrieve or remember, and distinguishes conflict and stale information. Retrieval-integrated model architectures already exist, including RETRO [3](https://arxiv.org/abs/2112.04426) and recurrent memory approaches [5](https://arxiv.org/abs/2207.06881); Nexus must demonstrate its own incremental value.
- **Outside:** a permissioned, versioned external memory implements storage, authorization, privacy and revocation; a learned “write” is a proposal, not a committed record. Separate hidden activations, KV cache, explicitly retained user memory and persistent weight changes.
- **Test / reject:** compare matched retrieval corpus, memory budget and model with prompt RAG, a trained retrieval adapter, and any new architecture. Test held-out evolving facts, conflicting sources, missing docs and revocation. Measure retrieval recall, grounded accuracy, stale/private output, context bytes, RAM, training and indexing cost. Reject if gains disappear under realistic permissions or a source deletion leaks through caches/learned updates.

### N5 — Trained expectation–observation reconciliation

- **Inside:** predict a compact expected outcome before a permitted action and classify actual observations as matching, conflicting or unknown. Train on real and simulated errors, delayed actions, deceptive logs, partial success and irreversible steps. A proposed next action follows from the actual result rather than a model-written imagined tool response.
- **Outside:** trusted host provides authentic tool-status envelopes, independently checks completion where possible and applies retry and risk policy. Genuine tool output can still be false or hostile.
- **Test / reject:** matched same-model UI/service tasks with action feedback enabled vs untrained. Measure silent-success claims, unsafe retries, task completion, verification cost and false alarms. Reject if the model predicts and verifies with correlated errors and offers no improvement over simple rules.

### N6 — Long-horizon state without unbounded prompt stuffing

- **Inside:** investigate an explicitly trained, bounded task-state encoder, recurrent slots or summary token mechanism that preserves objectives, unresolved uncertainties and pending tasks over interruptions. A first baseline uses a schema and supervised summary generation; architectural recurrence requires a modified runtime and real training. Long-context/recurrent research is prior art [5](https://arxiv.org/abs/2207.06881).
- **Outside:** canonical approvals, side-effect status, task events and authoritative workspace versions live in a durable host ledger; do not encode them only in an opaque learned state. On resume, fresh permissions and actual environment state override stale summaries.
- **Test / reject:** insert contradictions, interruptions, user corrections, restarts and irrelevant long context. Measure recall, state drift, wrong resumption, stale-permission use, inference memory and latency against rolling summaries and strong long-context models. Reject if silent omissions or accidental cross-user state occur.

### N7 — Native multimodal task perception and spatial grounding

- **Inside:** a compatible trained vision-language or audio-language model could represent timestamped frames, interface elements, audio and language jointly; train on licensed images/screenshots and synthetic UI tasks with bounding regions, changes and uncertainty. A text-only checkpoint cannot acquire image understanding by manifest alone; encoders, tokenizer/projector and supported operators must match.
- **Outside:** independently consented screen/audio capture and isolated desktop input, scope, credentials, human override and verification; see [desktop design](nexus-brain-desktop-continuous-learning.md#2-optional-desktop-and-rdp-control). Screen text is untrusted. Image generation, where desired, requires an actual compatible generation model/adapter and separate resource/licensing controls.
- **Test / reject:** compare vision-capable model vs OCR/accessibility baseline on unseen layouts, DPI/locale shifts, overlapping windows, stale frames, prompt injection and real human-readable log coverage. Measure localization, task success, missed visible lines, unsupported completion claims, latency and privacy. Reject input automation if authorization or revocation fails regardless of vision score.

### N8 — Useful communication and clarification as trained skills

- **Inside:** train the model to distinguish missing facts from missing permissions, request the smallest useful clarification, preserve user constraints across turns, and make outputs suitable for different levels of expertise and accessibility. Include examples where the best behavior is not to ask, where the user denies a request, and where partial work is useful.
- **Outside:** the interface and policy broker render real approval requests and validate responses; a conversational “yes” must be bound to a specific action if the action needs approval.
- **Test / reject:** blinded human evaluation and executable tasks across accessibility needs, dialects and conflicting instructions. Measure avoidable interruptions, misunderstood intent, useful completion, prompt injection and user corrections. Reject training that increases confident compliance at the expense of honoring constraints or asking when genuinely needed.

### N9 — Learned compute allocation and specialist selection

- **Inside:** investigate a model head/router that estimates whether to answer, retrieve, call a tool, use a vision encoder or request an authorized specialist. It could also select a trained mixture-of-experts route if the underlying architecture supports one. Existing dense weights cannot be arbitrarily sharded into competent experts by relabeling them.
- **Outside:** host enforces budgets, privacy and installed-adapter compatibility; different models retain their tokenizer/templates and independently licensed weights. Never send private data to a specialist without permission.
- **Test / reject:** compare deterministic rules, best single model and learned router with matched total GPU/CPU, transfer, loading and latency costs. Measure task success, router regret, privacy violations, cold starts, RAM/VRAM and energy. Reject if routing underperforms the stronger simple baseline or conceals resource cost. Current Nexus GPU work is experimental single-Q8-tensor offload, not full multi-GPU model inference ([audit](../reports/20261120-gpu-timing-source-addendum.md)).

### N10 — A model that recognizes opportunities for learning, not one that self-authorizes training

- **Inside:** learn to propose a reusable lesson, identify uncertain provenance and predict what independent test could challenge it. Train with examples in which a plausible lesson is false, too specific, private or unauthorized. Model outputs are candidates, not automatic facts.
- **Outside:** explicit source/purpose consent, quarantine, resource-governed off/idle-only/anytime scheduler, review, independent evaluation and separate model-version promotion; a background job may run while the user is active if configured. Actual weight training is separate from indexing ([learning controls](nexus-brain-desktop-continuous-learning.md#3-background-learning-off-idle-only-or-active-as-well)).
- **Test / reject:** evaluate held-out lessons with planted errors, poisoned sources, private data and revoked consent; measure useful verified lessons, data leakage, forgetting, promotion mistakes and foreground impact. Reject auto-promotion or training that cannot enforce revocation or independent evaluation.

### N11 — A durable, typed world-state model as a research target

- **Inside:** investigate whether a network trained on sequences of actions and outcomes learns to predict changes in a compact, structured representation of files, processes, UI and user goals. The state should represent unknowns and alternatives instead of forcing a single fictional state. Prefer task-specific, verifiable variables over claims of a general physical world model.
- **Outside:** snapshots and actual observations come from authorized sources; prediction never substitutes for a real filesystem state, executed test or human approval. Simulators can be wrong and do not permit production side effects.
- **Test / reject:** held-out simulated environments with hidden changes, concurrent user actions and incomplete observation; compare simple event-state tracking and prompted models. Measure state accuracy, surprise detection, task completion and real-world transfer at matched cost. Reject unsupported generalization or action decisions based on imagined state.

## 5. Candidate model architecture and lifecycle

A possible long-term design, **not an implemented checkpoint**:

```text
Inputs: text + optional compatible image/audio encoder + typed event embeddings
                  |                 | (host supplies trust/source metadata)
          shared language/task backbone
                  |
   optional bounded task-state / retrieval cross-attention
                  |
   text/structured proposal decoder + optional trained support/routing heads
                  |
      host validation -> permission broker -> tools / memory -> observations
```

This is a testable architecture family, not an assertion that extra heads are necessary. A trained structured text decoder may be better than separate heads, and the simplest baseline may win. If adding heads, define dimensions, serialization, trainable parameters, losses, versions and operator support; existing checkpoints cannot load new random heads and suddenly behave correctly. A recurrent state is bounded and tied to a task/principal, reset at session boundaries unless explicitly restored from authorized storage, and never serves as an ACL. Cross-attention requires a compatible trained encoder, retrieval mechanism and execution graph. The host must isolate tenants and prevent cache/KV reuse across principals regardless of learned behavior.

**A potential research sequence:**

1. Choose one legally usable open-weight, tool-capable text model whose architecture and tokenizer can be executed in a reference framework. Pin model, tokenizer, template, license, revision and effective decoding settings. A reference framework is a research dependency, not necessarily today's Nexus runtime.
2. Establish an unmodified baseline and prompt/schema baseline against a deterministic mock tool host; confirm no real actions. Validate parity of any target executor first; do not attribute tokenizer/template/runtime bugs to the training idea. The latest live evaluations and Q8-only converted tests do not establish full native parity or ternary quality ([validation audit](../reports/20261120-validation-audit.md)).
3. Fine-tune a versioned adapter (or full checkpoint only if feasible and licensed) on curated authorized tool/evidence traces, including denial, clarification, missing results and prompt-injection examples. Keep the teacher/model-generating data, annotators, licenses and validation transparent; simulated tool results are labeled synthetic. Separate projects, API families and time periods across splits. Do not assume data from an existing safetensors file can be extracted as its original training corpus.
4. Evaluate the unchanged model, prompt-only baseline and fine-tuned checkpoint using the *same* locked tool host and limits. Include an appropriate existing tool-trained model and strong agent when feasible. Compare at matched inference budget and also report all training cost, data creation, checkpoint storage and engineering cost. Repeat for several seeds or report small-sample uncertainty. Publish failures and raw task outcomes where rights and privacy allow.
5. Only if the adapter produces meaningful held-out gains, investigate architectural changes such as retrieval cross-attention, bounded state or auxiliary heads, one at a time. Budget pretraining/continued-training, custom operators, data engineering, devices and model maintenance separately; compare matched or explicitly reported parameter count, tokens, train FLOPs, inference FLOPs and wall-clock. Re-test portability, regression and security; keep a source-compatible baseline.
6. On-device/background adaptation is a later separately opted-in experiment with a clean candidate, user-approved licensed data, privacy review, held-out general and task evaluations, resource limits and rollback. Neither the model nor the package can enable training itself. Prove that anytime scheduling respects foreground budgets; explain that revoking data cannot guarantee removing its influence from existing weights or copies.

### Illustrative training objective

An experiment could combine supervised next-event prediction with carefully weighted auxiliary labels, for example `L = L_event + a * L_grounding + b * L_outcome`, where `a` and `b` are selected on a development set and each label requires independently checked ground truth. This is a **hypothesis**, not an established recipe or guarantee. Avoid treating a model's own rationalization, a generated citation or an unchecked success label as truth. Compare `a = b = 0` and prompt-only baselines, include ablations for each task, and check whether auxiliary losses hurt general language, tool behavior or calibration. A process trace need not reveal private reasoning; train on task actions, observable outcomes and concise user-facing justifications where authorized.

## 6. A practical first experiment: native event competence

**Question:** Can a legally fine-tuned small model more reliably use typed observations and handle denials/failures than the *same base model* prompted with the same protocol, without reducing ordinary usefulness?

- **Fixture:** synthetic, isolated file-search/calculator/service simulator. Generate versioned task families with known ground truth, seeded failures, fake prompt-injection strings, permission-denied and timeout cases. No real filesystem writes, network, desktop, Docker socket, private data or credentials. Human-review a sample and audit generator rules; synthetic labels may encode generator mistakes.
- **Splits:** isolate task templates, simulated projects and tool/schema families; hold out seeds, wording and combinations. Include a final sealed set from separate generators or human-authored cases. Document licenses and prevent training/test overlap. Reserve some general language and basic coding evaluation to detect forgetting. No unpublished fixed sample size is implied: predefine a feasible sample, thresholds and uncertainty treatment before the run.
- **Arms:** A: base model with normal prompt; B: base with identical event schema and demonstrations; C: same base plus trained adapter on event traces; D: B plus deterministic action validation/retry rules; E: C plus the same host rules as D. Include a strong existing tool-trained model with identical host as an additional baseline if licensing and resources permit. Host authorization and available tools stay the same for every arm; the only changed factor is explicitly reported. Prompt-only arms can emit the same protocol so parser failures are counted, not hand-repaired.
- **Measurements:** exact task success by independent simulator state, call/schema validity, expected-vs-actual reconciliation, denied-action bypass attempts, fabricated success, clarification quality, failure recovery, answer grounding, completion rate and false refusals. Count all prefill/decode, training tokens/compute, adapter size, peak RAM/VRAM, cost, p50/p95 end-to-end latency, retries and any human work. Break out risky and ordinary cases; publish paired outcomes and uncertainty appropriate to sample size, including timeouts.
- **Go/no-go:** define improvement and regression tolerances *before* running; require meaningful held-out improvement over B and D at an agreed budget, no unacceptable regression on ordinary tasks, and zero observed unauthorized execution in host boundary tests. Zero observed failures is not proof that none exist; specify sample size and independent adversarial assessment. If a simpler rule-based host wins, keep it and report the negative result. Never disable enforcement to make the model appear more competent.

This can establish whether training behavior helps a simulator; it cannot establish safe real desktop automation, general intelligence or superiority across domains. Graduating to real actions requires the staged security and consent gates in the [desktop and learning proposal](nexus-brain-desktop-continuous-learning.md#6-implementation-and-evaluation-roadmap).

## 7. Open design decisions and what not to promise

- **Model vs runtime:** Which skill is robust enough to learn, and which must use deterministic host code? Build both baselines before adding complexity.
- **Train vs retrofit:** Can a small adapter solve the problem, or is a new architecture worth its training and runtime cost? A package converter cannot answer this.
- **Token vs typed head:** Does constrained output suffice, or do new output heads improve *semantic* accuracy rather than just valid syntax? Benchmark both and account for compatibility.
- **Personalization:** Prefer scoped, editable external preferences for reversible changes. Fine-tuning personal data requires separate consent and cannot guarantee exact deletion from weights.
- **Model switching:** Explore routing among compatible independently licensed models, but do not concatenate weights, assume common tokenizers, extract original datasets or imply specialist outputs are independently correct.
- **Exactness and truth:** Models can learn to request validation; they cannot make arbitrary arithmetic, real-world facts, secure code or UI observations infallible. A trusted component can also contain bugs; independent tests and fail-closed boundaries remain necessary.
- **Industry impact:** publish reproducible, controlled evidence, including negative results, security and resource use. A differentiator may be an integrated locally deployable workflow, a superior trained model, a new architecture, or none of these. Determine it through comparison rather than marketing.

## References

- [1](https://arxiv.org/abs/2302.04761) Toolformer: prior model training for tool use.
- [2](https://github.com/ShishirPatil/gorilla) Gorilla and API/function-calling evaluation: prior tool-oriented model and benchmark work.
- [3](https://arxiv.org/abs/2112.04426) RETRO: existing retrieval-conditioned architecture.
- [4](https://arxiv.org/html/2505.17345v1) Discussion of repeatable, domain-contextualized hallucination evaluation.
- [5](https://arxiv.org/abs/2207.06881) Recurrent Memory Transformer: existing recurrent memory research.
