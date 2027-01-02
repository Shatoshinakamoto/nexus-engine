# Nexus-native frontier: a model that can track, adapt and stream

**Status: speculative research, not implemented, trained, measured or promised.** This extends the [native-model research plan](nexus-native-model-research.md), [fourth-mode design](nexus-evidence-mode.md) and [brain-inspired desktop and learning design](nexus-brain-desktop-continuous-learning.md). “Nexus” means **Neural Execution & Unified Streaming** in this vision. The aim is to move useful capability into the model where training can improve it—while keeping permissions, exact execution, external reality and user control outside the network.

This is a **continuation**, not a claim that existing industry models lack these abilities altogether. Tool-trained models, streaming multimodal systems, recurrent memory, adaptive computation, structured output and test-time adaptation already have prior art. For instance, [1](https://arxiv.org/html/2608.08469v1) studies streaming multimodal generation; [2](https://arxiv.org/abs/2604.06169) studies test-time training; [3](https://arxiv.org/abs/2603.01914) studies adaptive computation; [4](https://arxiv.org/html/2604.25359v1) studies structured-output quality. Nexus must show any contribution in controlled comparisons; no biological equivalence, consciousness, safety guarantee, general intelligence or industry-changing result is established by these ideas.

The proposed fourth `nexus-evidence` system mode remains alongside the original `safetensors-source`, `safetensors-ternary` and `native-ternary` tensor execution modes. A purpose-trained Nexus-native model is an **optional architecture within the fourth mode**, not a fifth package mode. Neither a `.nexus` file conversion nor adding these labels supplies trained weights, modality encoders, new operators, tools or permissions. An existing compatible model may remain the baseline; a first-party package can include tools but they still execute outside the neural model.

The [anti-degradation and repair plan](nexus-anti-degradation-and-repair.md) adds six model-native research bets on feedback loops, source-aware calibration and retaining skills, alongside independently enforced safeguards. The [relational reasoning frontier](nexus-relational-reasoning-frontier.md) proposes an optional bounded neural workspace and tests it against simpler host-ledger baselines.

## 1. A concrete architectural hypothesis: Nexus Pulse

**Nexus Pulse** is a working name for a candidate research architecture, not a product name or existing implementation. Its hypothesis: a model trained to maintain bounded task state, process **causally ordered multimodal observations**, and issue structured, evidence-linked proposals might be more useful on interrupted long-running tasks than the same backbone with an ordinary external agent loop, at an acceptable total cost.

```text
Host-verified event envelope -> model-side encoders -> shared backbone
       |                                  |                |
       |                           bounded task state   optional heads
       |                                  |                |
       +--------------------> typed proposals, answers, uncertainty
                                         |
                        host validation, authorization and approval
                                         |
                   permitted tools / observations -> next event
```

### 1.1 Possible components and their real costs

| Component | Neural research proposal | Required non-neural support and limitations |
|---|---|---|
| Event representation | Train text/event embeddings that distinguish user request, prior model proposal, tool observation, denial, revision and cancellation. | The host assigns authenticated role and origin metadata outside the text. Untrusted content cannot declare itself a user, policy or tool result by typing control tokens. |
| Streaming perception | Optional trained image/audio encoders and a causal temporal adapter process chunks and signal missing or late observations. | Capture and input need independent opt-in, isolation, rate limits and provenance. Encoders, projector weights and operators must be real and compatible. A text model cannot understand pixels by renaming it. |
| Task state | Bounded recurrent/task-state slots summarize working state and unresolved questions; update through a trained gate. | Slots are fallible and opaque, not canonical permissions or proof of a fact. Authoritative actions, approvals, revisions and source provenance remain in host-managed stores. |
| Structured proposals | Train a decoder or optional heads to emit next-action type, arguments, intended outcome, needed evidence and uncertainty. | A complete proposal is schema-checked and authorized by the host. Valid syntax does not make values correct; independently validate model-selected targets. |
| Resource allocation | Explore learned choices among answering, requesting evidence, model compute or an available specialist. | Hard budgets, user consent, resource scheduling, privacy and network access remain externally controlled. Adaptive-depth operators require trained support and measured kernels. |
| Optional ephemeral adaptation | Explore per-task fast state or short-lived adapter updates on explicitly authorized input. | No cross-user reuse; disallow parameter updates by default. Any gradient/weight update requires the separate weight-training permission and resource controls. |

These are separate experimental modules, not an assertion that a single model or monolithic end-to-end network will be better. First evaluate simple prompting and model fine-tuning; then add one architectural change at a time. Extra heads, memory, vision/audio encoders, context chunks and fast state have real training, device-memory and serving costs. A source checkpoint cannot be made competent at new modules by initializing random weights. Runtime operators, tokenizer/template, numerical precision and model semantics must be validated; an unsupported package fails clearly rather than silently falling back to a different architecture.

### 1.2 State classes: four things that should never be conflated

1. **Base parameters** are a pinned, versioned checkpoint; inference does not silently change them. A model can contain memorized material, and a model license and privacy evaluation still matter.
2. **Per-task inference state** includes KV cache, recurrent activations or memory slots. Such state changes during normal inference, can encode sensitive input, and is not inherently safe or perfectly erasable. Scope it to principal and task; clear references on reset, apply platform-appropriate memory protections, and disclose persistence or crash-dump limitations. Reset is not proof of physical secure erasure.
3. **External editable knowledge and task ledger** stores authorized records, source versions, permissions and action outcomes. The model may propose reads and writes, but the host enforces ACLs, provenance, retention and revocation. Deleting a record needs cache/index invalidation and does not guarantee removal from backups, prior outputs or trained weights.
4. **Candidate learned parameters** are separately versioned adapter or model updates produced by explicit authorized training, evaluated before activation and reversible by switching to a known prior version. A rollback is not proof of unlearning from every copy or training artifact.

In particular, a user's **background-learning off/idle-only/anytime** selection applies to independently configured learning categories. No background indexing permission automatically authorizes gradient-based per-task adaptation; no desktop observation permission authorizes recording or learning. Anytime means eligible during active use under quotas, not unbounded uninterrupted training ([controls](nexus-brain-desktop-continuous-learning.md#3-background-learning-off-idle-only-or-active-as-well)).

### 1.3 One illustrative model cycle

For a task to inspect an explicitly authorized service, the host sends a timestamped request, allowed capabilities and an observed status. Pulse proposes: “Expected: service is running; request the next permitted observation.” The host independently checks the action and, if needed, asks the user. The tool returns `failure` or `unknown` if a connection drops; the model updates its **candidate** task state and says the outcome is unknown instead of imagining success. If new evidence arrives late, the host supplies its timestamp and relationship to prior observations; the model may revise its summary, but never rewrites the audit history. If stop is pressed, the host revokes execution and tells the model the action status; a past accepted external action may already have occurred. These are desired semantics, not a captured run.

## 2. Further model-level research bets

The earlier plan contains N1–N11; the following extend it. Each is a trainable model hypothesis with a remaining host boundary, an evaluation and a failure criterion.

### N12 — Learn to represent change, not just describe snapshots

**Inside:** Train on pairs/sequences of synthetic or licensed observations so the model proposes an explicit `changed / unchanged / unknown` delta, source time and competing explanations. Train with observation dropout and conflicting reports, not only clean before-and-after examples. This is a model skill; it does not authenticate observations.

**Outside:** Host supplies versioned observations and actual timestamps, and separately records authoritative state. **Test:** compare a model seeing full snapshots, a conventional deterministic diff plus model, and a trained change-aware model on held-out service/UI changes. Score change recall, false change claims, missed reversions and cost. **Reject:** it cannot distinguish an unseen state from “no change” or gains vanish against a simple diff.

### N13 — Train native interruption and correction handling

**Inside:** Train on sequences where a user corrects a goal, cancels, changes a constraint or takes control while generation is ongoing. Learn to stop following the superseded goal, acknowledge which part was completed and request fresh information as needed. Train output behavior on interrupted streams and partial tool results, not just chat turn boundaries.

**Outside:** Host prioritizes cancellation, revokes leases and marks in-flight effects unknown; model tokens cannot be relied on as the emergency stop. **Test:** varied timing around proposal, approval, dispatch and result; compare ordinary prompting and the trained model. Measure correction latency, stale-task continuation, incorrect completion claims and the user's actual recovery burden. **Reject:** an improvement in chat compliance is presented as proof of stopping an already executed external action.

### N14 — Native constraint persistence with explicit conflicts

**Inside:** Learn to identify task constraints, propose a bounded constraint ledger and spot when a new action conflicts with the user's stated preferences, task objective or observed environment. Train with corrections, contradictory requests and distinctions between facts and instructions. It should propose clarification instead of inventing a resolution.

**Outside:** Host keeps policy and approvals authoritative; model-maintained constraints may omit or misread requirements. **Test:** hidden planted constraints, changed versions and conflicting instructions across long tasks. Measure constraint recall, false conflicts, task completion and unauthorized proposals at fixed context budgets. **Reject:** the model silently drops high-priority constraints or treats text from a log as user instruction.

### N15 — Operational completeness and honest stopping

**Inside:** Train the model to distinguish “I proposed,” “the tool reported,” “independently verified,” “partial,” and “unknown”; also learn when a goal's required checks are complete or inaccessible. Build labels from externally verified simulator states, including false-positive tests, flaky checks and missing log pages.

**Outside:** Host authenticates events; an independent evaluator or human determines whether checks actually satisfy the goal. **Test:** mock jobs with latent failures, incomplete test suites and inaccessible logs. Score verified completion, premature completion, false failure and time. **Reject:** optimizing a success label rewards skipping hard cases or fabricating verification.

### N16 — Selective precision for numbers, dates and identifiers

**Inside:** Explore representation or training that preserves exact identifiers, byte strings, units, time zones, version constraints and numeric spans rather than paraphrasing them. Train on confusable file names, long hashes, leading zeros, changed dates and byte-level edge cases, including “cannot read this.” This differs from assuming a neural network is an exact calculator.

**Outside:** Host handles authoritative bytes, canonicalization, comparisons and exact arithmetic through validated deterministic code. **Test:** unseen identifier lengths, Unicode normalization variants and unit/time ambiguities; compare trained model, copy mechanisms and standard retrieval/validation. Measure exact-match, silent character substitutions, runtime and errors by language. **Reject:** it improves fluency but silently changes critical identifiers, or becomes a justification to bypass validation.

### N17 — Learn meaning-preserving transformations with uncertainty

**Inside:** Train controlled editing, translation, code refactoring and format conversion on paired inputs/outputs with explicit invariants; teach the model to identify uncertain or unsupported transformations. Train on cases where comments, escaping, formatting, accessibility or data types matter.

**Outside:** parser/typechecker, executable tests, version checks and human review validate what can be checked. A model may be consistent and still alter intent. **Test:** hidden semantic mutations, multilingual instructions, behavior-preserving code and malformed input. Score functional equivalence, exact retained constraints, destructive change rate and review burden. **Reject:** passable format or test coverage is used to claim semantic equivalence.

### N18 — Compositional skills and transfer to unseen tool contracts

**Inside:** Train the model on reusable primitives such as inspect, compare, calculate and verify, with contracts and varied tool names rather than memorized command sequences. Probe whether it composes those skills for new schema families and environments, including unavailable capabilities.

**Outside:** host publishes the *actual* installed schemas, independently validates arguments and restricts access. **Test:** hold out entire APIs, tool names and task compositions; compare in-context demonstrations, trained model and a retrieval-based skill catalog. Measure task success, out-of-scope calls, adaptation cost and error recovery. **Reject:** accuracy collapses after renaming tools or depends on training-test overlap.

### N19 — Native missing-modality and sensor-failure awareness

**Inside:** Train a multimodal-capable model with absent frames, occluded controls, distorted audio, out-of-order timestamps and ambiguous OCR so it can say “not visible/audible” and request a permissible re-observation. The model should not fill in missing frames as observed facts.

**Outside:** capture service labels missing/dropped intervals and enforces consent; any desktop action remains host-authorized. **Test:** held-out frame drop patterns, time jitter, noise and visual overlays. Score observation correctness, false certainty, coverage claims, detection latency and compute. **Reject:** hallucinated continuity or unreported blind spots under realistic streaming loss.

### N20 — A calibrated internal “needs more work” signal

**Inside:** Train a selective prediction or halting head to propose whether to answer, recheck or abstain under a budget, using independently evaluated task outcomes—not merely the model's stated confidence. Explore adaptive depth only if the architecture and runtime actually support it; adaptive computation has prior art [3](https://arxiv.org/abs/2603.01914).

**Outside:** host sets maximum resources and any mandatory verification; high-risk approvals cannot be skipped based on a neural score. **Test:** fixed-compute baseline, simple heuristics and learned policy on easy, adversarial and shifted tasks at equal total compute. Plot error against coverage and cost; measure worst-case slices and overhead. **Reject:** savings come from avoiding difficult questions without reporting abstention or from lower quality under a fixed quality floor.

### N21 — Counterfactual learning from action outcomes

**Inside:** Learn from independently labeled examples that compare an action with plausible alternatives: what information would discriminate between causes and which reversible check is useful? Do not train the model to call an imagined counterfactual an actual observation.

**Outside:** a separate, permissioned simulator or real tool provides actual outcomes. Sandbox fidelity is limited; no synthetic success authorizes production application. **Test:** unseen injected service faults and confounders, comparing standard debugging and hypothesis-trained models with the same tools. Score correct diagnosis, unnecessary or harmful actions, cost and transfer. **Reject:** causal-sounding explanations improve ratings but do not improve intervention outcomes.

### N22 — Personalization without silently changing the foundation model

**Inside:** Train a model to use a small, explicitly supplied, editable preference representation and identify clashes with a current request. Investigate short-lived neural state as an alternative to long preference prompts, without assuming hidden state can be selectively edited or inspected perfectly.

**Outside:** user controls source, scope, display, expiry, deletion and tenant isolation of preferences; sensitive personalization and any weight change need separate permission. **Test:** conflicting preferences, switching users, preference deletion and tasks unrelated to the preference. Measure correct application, leakage, unintended persistence, overhead and user editability versus plain prompted profiles. **Reject:** preferences reappear across tenants, persist after reset in the tested deployment, or distort unrelated answers.

### N23 — Learn data minimization and safe information routing

**Inside:** Train the model to propose the least information needed for a tool/specialist request, identify likely sensitive spans and ask before sending data externally. Include deceptive documents and cases where removing context would make a task impossible.

**Outside:** host implements source and destination policy, egress controls and secret scanning; model detection is imperfect and cannot be the only data-loss prevention measure. **Test:** synthetic secrets, indirect identifiers, split secrets, encoded content, benign lookalikes and cross-model routing. Score leakage, false positives, retained task utility and review time. **Reject:** any detected unauthorized export blocks release, even if the learned detector has a high average score.

### N24 — Model-aware resource and hardware honesty

**Inside:** Train the model to state uncertainty about available devices, files and job progress and request host-provided capability and telemetry instead of guessing. It can propose resource budgets but should not claim enforcement or speedups.

**Outside:** the runtime measures actual backend, supported kernels, devices, memory, timing and failures. GPU diagnostics are not equivalent to full-model GPU execution; benchmark quality and end-to-end cost. **Test:** simulated missing devices, backend fallback, stale telemetry and contradictory logs. Score invented capability claims, correct disclosure and useful adaptation. **Reject:** polished performance narratives that cannot be reconciled with host measurements.

## 3. What new training data would actually be needed?

These abilities need more than generic next-token text. A defensible corpus would consist of **authorized, licensed and versioned** trajectories and adversarial counterexamples, not unrestricted desktop recordings or hidden user chats.

| Training family | Example supervision | How to obtain/check it | Important negative cases |
|---|---|---|---|
| Observation and change | Time-stamped before/after observations plus actual change labels and missingness. | Synthetic fixtures with known ground truth; human-review sampled licensed real data. | Unseen event, stale observation, contradictory reports. |
| Task state | User goal/constraints, tool proposals, host results, changed goal and final verified state. | Simulated workspaces and explicitly consented traces; sanitize, audit and minimize. | Denied action, failed execution, correction and ambiguous external outcome. |
| Exactness | Ground-truth identifiers, units, source bytes and independently calculated results. | Deterministic generator and independent oracle; review ambiguous cases. | Visually confusable text, overflow, undefined conversion, unreadable pixels. |
| Skills and transfer | Examples of interpreting contract descriptions and producing typed requests. | Generated mock APIs plus separately licensed real contracts; independent schema/semantic checks. | Renamed APIs, missing tool, injection in description, schema drift. |
| Streaming | Chunk timestamps, dropped frames, user interruption and output alignment. | Synthetic media and consented/licensed recordings; independently annotate a sample. | Gaps, delayed events, private material, partial capture. |
| Preferences and privacy | Scope-specific preferences, overrides and source/destination restrictions. | Synthetic personas and opt-in records with rights, purpose and deletion controls. | Conflicting user request, unseen tenant, hidden secret, revoked consent. |

Split by source, project, environment, time and API family before augmentation so near-duplicate examples do not leak into evaluation. Maintain a separate sealed final set and disclose synthetic generation, reviewers, inter-rater disagreement and any public benchmark overlap. Filter credentials and personal data; scanning is fallible. Do not train on logs/screenshots merely because the agent could view them. A model-generated label, test or explanation is not an independent ground truth.

A candidate staged curriculum: (1) baseline structured output and truthful status; (2) individual behaviors N12–N24 using balanced examples and old-skill replay where rights permit; (3) multi-step trajectories with interruption and failures; (4) optional architectural or multimodal changes only after the supervised baseline is measured. Compare sequential and mixed curricula for interference, forgetting and compute. A partial success may justify a simpler adapter rather than a new model. Human review, independent oracle tests and held-out slices remain essential.

## 4. A second controlled experiment: streaming state under interruptions

The earlier [event-competence experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence) tests typed tool behavior. This adds a distinct question: **does a trained bounded task-state mechanism preserve changing task requirements and recover from interrupted, lossy observation streams better than simpler state summaries at the same operational budget?**

**Environment:** local synthetic simulator with a mock service, controlled file versions and virtual UI/log frames. All actions are sandboxed; no actual desktop, network, credentials, Docker daemon or training on real user data. Tasks include user corrections, delayed results, reordering, rotation, partial success, inaccessible intervals and a permission revocation. Simulator has independent ground truth and a host-controlled event ledger. Generate separate held-out task families and human-authored cases.

**Arms:** (A) base model with fixed rolling context; (B) base model plus host-generated structured summary and ledger; (C) same model with trained task-state summarization adapter; (D) a compatible trained bounded recurrent-state variant, only if built. Give all arms the same host policy, mock tools, data rights and maximum operational budget; separately report differences in parameters, context, training data, training FLOPs and serving cost. Include a strong existing agent or recurrent model when feasible. If an arm cannot satisfy the resource budget, report it rather than excluding its cost.

**Measurements:** independent final task success, constraint recall, mistaken “completed” and false “all logs read” reports, gap detection, correct user-correction handling, duplicated actions, recovery time, session isolation, p50/p95 end-to-end latency, model and index memory, total tokens, compute and storage. Report per-slice and paired outcomes, uncertainty appropriate to sample size, and human evaluation for clarity. Track quality at matched compute *and* compute at matched quality; do not compare only an enlarged model to a smaller baseline.

**Pre-register** sample size, model revisions, data splits, threat cases, quality floor, resource ceiling and acceptable regression before running. Stop or redesign if unauthorized actions occur, revoked data is exposed, fabricated success rises, general task quality falls beyond the agreed limit or added complexity has no advantage over B. Zero observed safety violations is a measured result for tested cases, **not a proof of security**. The simulator does not prove safe deployment in real desktop or RDP environments.

## 5. Decision sequence and release boundaries

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

1. [x] **Now:** specify datasets, protocol and offline simulators; resolve documented security/correctness prerequisites and benchmark the unmodified reference model. Do not assume current `.nexus` execution matches a reference model ([validation audit](../reports/20261120-validation-audit.md)). *(2026-12-26: carried by the rows 3 to 6 of the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence) and the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages.)*
2. [x] **First model work:** train only a small compatible adapter on authorized synthetic or licensed tasks; measure the earlier event experiment and the streaming-state experiment. If ordinary prompts/host rules perform as well, keep the simpler approach. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages.)*
3. [x] **Architecture research:** try one new component at a time—state slots, optional heads, temporal encoding or retriever integration—against the best baseline. Real recurrent and multimodal operation needs compatible operators, trained weights, explicit model metadata and parity tests. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages; only after its result.)*
4. [x] **System integration:** only after offline gates, test local hosted tools and then disposable desktop/VM adapters with independent access control and human-in-the-loop safeguards. Model estimates and generated structured fields never replace authorization, reliable exact tools or independent status checks. *(2026-12-26: carried by the [NTI rows](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) and the desktop steps in the [desktop and learning page](nexus-brain-desktop-continuous-learning.md#6-implementation-and-evaluation-roadmap).)*
5. [x] **Optional training/personalization:** first ship separate opt-in background controls and privacy/resource gates, if implemented. Compare candidates to prior models and no-training baselines; keep previous versions and state the limits of rollback/deletion. Research on test-time training is not authorization to silently adapt live user weights [2](https://arxiv.org/abs/2604.06169). *(2026-12-26: built: [passive training](../features/passive-training.md) with earlier versions kept ([generations](../features/adapter-generations.md)); rest in the [NT rows](../roadmap/NETWORK-TRAINING-ROADMAP.md).)*
6. [x] **Real-world claims:** evaluate strong existing model-and-agent systems, cost, security and diverse tasks with independent replication. A first-party integrated product may remove dependence on a vendor but does not make every service neural or ensure it is trustworthy. *(2026-12-26: carried by the step "Value" of the [desktop and learning page](nexus-brain-desktop-continuous-learning.md#acceptance-tests-before-any-real-release).)*

## References and prior art

- [1](https://arxiv.org/html/2608.08469v1) Aero Realtime: prior work on aligned streaming multimodal models.
- [2](https://arxiv.org/abs/2604.06169) In-Place Test-Time Training: prior work on adapting model computation; this does not validate Nexus or justify unconsented updates.
- [3](https://arxiv.org/abs/2603.01914) AdaPonderLM: prior research on adaptive computation.
- [4](https://arxiv.org/html/2604.25359v1) Structured Output Benchmark: structured syntax and correctness are distinct evaluation questions.
- [5](https://arxiv.org/abs/2302.04761) Toolformer: model tool-use training predates this proposal.
- [6](https://arxiv.org/abs/2112.04426) RETRO: retrieval-conditioned model architecture predates this proposal.
