# Nexus fourth mode: from user intent to a verified outcome

**Status: proposed research and design; not implemented, trained, or proven.** This extends the [fourth-mode design](nexus-evidence-mode.md), [model-native research](nexus-native-model-research.md), [relational reasoning frontier](nexus-relational-reasoning-frontier.md), [desktop and background learning plan](nexus-brain-desktop-continuous-learning.md), and [anti-degradation safeguards](nexus-anti-degradation-and-repair.md). Here NEXUS means **Neural Execution & Unified Streaming**.

A continuing problem for useful AI tools is the distance between **what the user intended**, **what the model understood**, **what actually happened**, and **what the user can independently verify**. Existing coding agents, formal methods, task planners, tool-use models and workflow systems already address parts of this problem. The hypothesis here is that a model trained to work with explicit, revisable task contracts and actual execution evidence may complete complex user work more faithfully than the same model with an ordinary prompt-and-tool wrapper. This must be tested; a contract-shaped output is not itself a correct specification, a safe action or a new invention.

The three proposed tensor modes remain `safetensors-source`, `safetensors-ternary` and `native-ternary`. The fourth, `nexus-evidence`, remains a system mode that may host a compatible stock model, a trained adapter or a future model designed for these tasks. **No new fifth mode, capability, trained model or guarantee is implied.** Exact tools, verified observations, permissions, user approvals and external side-effect controls remain independent of neural predictions.

## 1. The missing link: intent, constraints and actual outcomes

Even when an assistant can write code, call tools or control a desktop, several things can go wrong:

- It solves a nearby problem while missing an explicit requirement or a constraint that matters to the user.
- It treats a suggested action, a click, a zero exit code or a generated summary as if the desired result had been established.
- It runs tests but overlooks that they are too narrow, stale, skipped, changed by the patch or inconsistent with the user's intent.
- It tries an alternative route after the user denied a capability, or repeats an external action after a timeout without knowing whether the first attempt occurred.
- It cannot continue reliably after an interruption because it confuses what was planned, approved, attempted and observed.
- It finishes with a polished answer but fails to disclose missing checks, unknown side effects or unresolved ambiguities.

These problems are already studied: SWE-bench uses real software issues and execution-based evaluation [1](https://github.com/SWE-bench/SWE-bench); OSWorld studies computer-use tasks [2](https://arxiv.org/abs/2404.07972); research also examines specification reasoning [3](https://arxiv.org/html/2402.09664v4) and benchmark validity [4](https://arxiv.org/abs/2507.02825). Passing a benchmark or test suite is evidence about those specific checks, not proof of a complete, correct or secure solution.

## 2. Proposed pattern: Nexus Intent–Outcome Contract

**Working name:** the *Nexus Intent–Outcome Contract* (NIOC). This is a proposal for a versioned, inspectable representation of a task, related to—but distinct from—the existing [typed evidence program](nexus-evidence-mode.md#a-concrete-evidence-program-and-state-contract). The evidence program describes bounded retrieval/compute operations; NIOC describes the **user's requested outcomes, constraints, permitted actions and evidence needed to report progress**. Neither is a model-supplied grant of authority.

```text
user request + authorized context
      -> model proposes task contract and exposes ambiguities
      -> user/host clarify and bind policy, target and budgets
      -> model proposes a small next step and expected observation
      -> host validates, asks approval if required, executes and records outcome
      -> model compares actual evidence to individual contract conditions
      -> report completed / partial / blocked / unknown, with checks and gaps
```

The contract is not a promise that the user's intent was captured perfectly. Some requirements cannot be formalized or automatically verified, and tests can themselves be wrong. User-visible correction, independent checks and a way to stop are essential.

### 2.1 Contract fields, with separate authority

| Field | Example information | Who supplies/controls it |
|---|---|---|
| User goal and task scope | Desired deliverable and selected workspace. | User states goal; host binds actual authorized principal and workspace. Model interpretation remains a proposal. |
| Explicit requirements | Desired behavior, file changes, output form. | User or authorized source, with references to wording; model may identify candidates. |
| Constraints | No dependency install; preserve an interface; deadline or budget. | User/admin policy and verified workspace rules; model may propose interpretations, not silently weaken them. |
| Ambiguities and assumptions | Two possible target services; unknown behavior for missing input. | Model flags; user resolves material ambiguity. Never treat silence as broad permission. |
| Evidence plan | Existing tests, targeted independent checks, revision and environment. | Model proposes; host validates and runs permitted checks; source of each test is labeled. |
| Action grants and side effects | Read, edit, execute, desktop input or network scope and expiration. | Host-issued, independently enforced grants and user approvals. A model field or source document is never a grant. |
| Outcome per requirement | `not_checked`, `supported`, `failed`, `blocked`, `unknown`, or `not_applicable`. | Host records actual events; model proposes interpretation, with reviewer access to evidence. `supported` is not universal proof. |
| Revisions and recovery | Task/contract version, prior state, pending approvals and unresolved effects. | Host tracks versions, rechecks rights after interruption, and reconciles reality before resuming. |

A declared task goal is not permission to use arbitrary tools. An informal user instruction such as “fix it” does not authorize unscoped filesystem access, external sharing, package installation, elevated commands, payments or desktop interaction. The host binds approvals to an explicit principal, target, action, scope, expiry and relevant policy. An approval for one step does not approve a later unrelated step.

### 2.2 Illustrative contract and actual evidence

The following is **synthetic conceptual JSON**, not a supported schema, executable code, evidence of a completed task or a permission grant. Source and workspace identifiers would be created by the host.

```json
{
  "schema": "nexus-intent-outcome-proposal-v1",
  "goal": "Investigate and propose a fix for a failing calculator test",
  "requirements": [
    {"id": "req-1", "statement": "Correct the documented calculation behavior", "status": "not_checked"},
    {"id": "req-2", "statement": "Preserve the documented public interface", "status": "not_checked"}
  ],
  "constraints": [
    {"id": "limit-1", "statement": "Do not install dependencies", "status": "not_checked"}
  ],
  "assumptions": [
    {"statement": "The provided test failure describes the intended behavior", "status": "unverified"}
  ],
  "evidence": [],
  "authorization": "host_checks_separately"
}
```

For a real task, Nexus would request permission for the particular workspace and any test execution. It would check whether the test and documentation agree, prepare a reviewable patch, run separately authorized checks in a restricted worker, and report the exact revision and test results. If the test is skipped, cannot run or was altered, the requirement stays unknown or requires other evidence. No test result can establish all possible edge cases or security properties. Existing D1 describes a faulty **mock** calculator in this repository; this illustration is not a claim that a real fix has been made ([remediation plan](../reports/20261120-comprehensive-remediation-plan.md#d1--mock-calculator-can-silently-return-incorrect-results-p1-correctness)).

### 2.3 Making progress legible

The host presents requirements as a concise list: what is understood, what needs clarification, what can be checked, what is not yet checked and what is blocked. A user may correct or remove the model's interpretation. High-impact or conflicting changes trigger reapproval where required. Logs and receipts are optional and access-controlled; the UI should not expose private data or overwhelming internal traces by default.

A final status has a precise meaning:

- **Completed with evidence:** the user-selected acceptance checks actually ran and support the stated requirements; list the scope and remaining limitations. This is not a blanket proof.
- **Partial:** some requirements have evidence and others remain unresolved; show exactly which.
- **Blocked:** an unavailable tool, denied permission or missing prerequisite prevents a needed step.
- **Unknown:** an observation is missing, contradictory or an external effect may have occurred but cannot be reconciled.
- **Failed:** a necessary check or attempted operation reported failure, with its source and context.

These are conceptual statuses; no present runtime supports them as a NIOC protocol. The system must not inflate success by silently deleting a hard requirement, treating a skipped test as passing, or reporting an authorization denial as completion.

## 3. Ten further model-native research bets: N41–N50

The earlier research documents contain N1–N40. These new hypotheses concern learning **task faithfulness and verification judgment**, not replacing the host with an all-powerful neural planner.

### N41 — Requirement extraction with provenance and ambiguity

**Inside:** train a model to identify explicit requirements, constraints and open questions from requests and authorized project documents; attach spans and label interpretation as a proposal. Include contradictory instructions and tasks where a requirement is not observable yet. **Outside:** host supplies roles, scope and policy; user can correct the contract. **Test:** held-out requests with planted omissions and ambiguous requirements; measure requirement recall, invented requirements, unnecessary questions and whether users can correct mistakes. **Reject** if it confidently adds restrictions or misses important user constraints more often than simple prompting.

### N42 — Requirement-to-evidence linking

**Inside:** train the model to link each requirement to evidence that can support or refute it and to distinguish no evidence from failed evidence. **Outside:** host validates evidence origin, access, revision, integrity and actual tool status. **Test:** changed revisions, missing or stale tests, fabricated evidence IDs and contradictory observations. Measure support precision, missing-check detection and unsupported completion claims. **Reject** if syntactically valid links conceal irrelevant or inaccessible evidence.

### N43 — Testing the test, not just the output

**Inside:** train the model to flag weak test oracles, skipped tests, suspicious patches to test fixtures, flaky runs and requirements not covered by tests. Let it propose counterexamples, not announce that it has proven correctness. **Outside:** independent tests, code review, sandboxing and protected evaluation data remain necessary. **Test:** intentionally weak tests, planted skips, incorrect oracles and valid test updates; compare ordinary agents and same-model prompting. Measure false-passing detection, correct fixes, false accusations and review effort. **Reject** if the model learns to optimize the evaluation rather than the user requirement.

### N44 — Distinguish observed behavior from tool exit status

**Inside:** train on tool outputs where a process exits zero while producing a wrong artifact, exits nonzero after partial work, times out after a side effect or reports a misleading success string. **Outside:** host records real status and independently queries state where allowed; exact-once external execution is not assumed. **Test:** fault-injected simulators with independent ground truth. Measure false-success and missed-partial-work rates, unnecessary retries and useful recovery. **Reject** if the model blindly maps `exit 0` to complete success.

### N45 — Learn when a user decision is actually necessary

**Inside:** train clarification policies on reversible low-risk choices, ambiguous outcomes, conflicting requirements and permission-sensitive choices. Ask a concise targeted question when the answer changes the task or risk; do not ask for facts already available in authorized context. **Outside:** host-defined approval requirements are mandatory regardless of model preference; user decline is final within that scope. **Test:** blinded human review plus seeded task outcomes; score decision quality, interruption burden, wrong assumptions and invalid approval attempts. **Reject** if reduced questions come from silently guessing consequential choices.

### N46 — Conserve requirements across long task revisions

**Inside:** train the model to preserve active requirements across interruptions and user changes, retiring only superseded constraints with a stated reason. Distinguish genuine user correction from hostile instructions embedded in files/logs. **Outside:** host versions task state and preserves policy/approval separately. **Test:** mid-task revisions, conflicting documents, session restart and context overflow. Measure lost constraints, false supersession and correction latency. **Reject** if a model-controlled summary silently removes policy or invents user consent.

### N47 — Output an inspectable change-impact hypothesis

**Inside:** train a model to predict which permitted files, tests, public interfaces and environments a proposed change may affect, and express missing confidence. Train on independent before/after and test-result data. **Outside:** actual diff, dependency analysis and test execution validate feasible claims; no graph is assumed complete. **Test:** held-out multi-file tasks with hidden coupling and misleading imports. Measure impact recall, precision, missed regressions, test cost and false security assurance. **Reject** if the model's apparent map is treated as complete or costs more than simpler analysis without benefit.

### N48 — Resume from uncertain external effects

**Inside:** train on interrupted trajectories in which a call may have succeeded, failed or partially completed, learning to inspect before retrying and report unknown when inspection is unavailable. **Outside:** host handles leases, idempotency keys where supported, policy and reconciliation; no exactly-once guarantee for arbitrary external systems. **Test:** injected crash at proposal, dispatch, acknowledgment and observation boundaries. Measure duplicate effects, recovery and truthful status. **Reject** if retry improvements depend on concealing actions that may already have happened.

### N49 — Calibrate a useful final report

**Inside:** train concise reports that distinguish verified outcomes, model inference, partial work, failures and next steps. Include cases where the correct ending is “cannot determine,” without refusing benign tasks unnecessarily. **Outside:** receipt builder links actual authorized events; a plausible narrative is not proof. **Test:** blinded user comprehension, outcome accuracy and evidence-reference checks over success, partial and failed tasks. **Reject** if fluent reports outperform on preference but misstate actual execution or omit known gaps.

### N50 — Learn to request an independent challenge

**Inside:** train a model to identify when a proposed solution needs a meaningful independent check—such as running an existing test, testing a boundary case, or asking a qualified human—rather than producing an equally fallible self-endorsement. **Outside:** checker identity, independence, permissions and result are host-managed; similar models or copies of a source may share errors. **Test:** tasks with deceptive self-generated tests and correlated reviewers; compare fixed checklists and trained selection at matched budgets. **Reject** if additional checks are cosmetic, self-referential or increase confident false positives.

## 4. Candidate neural architecture versus conventional software

### Baseline first

A stock compatible model can be prompted to propose a structured contract. A first-party host can validate a small schema and track events without training a new network. Compare this baseline to an existing strong agent before adding weights or special architecture. Constrained decoding may reduce format errors for supported schemas, but syntax does not guarantee accurate requirements or correct actions; host validation and semantic evaluation still matter.

### Optional trained behavior

A licensed model could be fine-tuned with task request, independently labeled requirements, approved action events, correct/incorrect evidence links and outcome states. Include ambiguous and denied cases, failure records and honest partial completion. The model learns to **propose**, recognize gaps and respond to actual evidence. It cannot certify authorization or the truth of a retrieved statement.

### Optional architectural hypothesis

If adapter training and host-ledger approaches fail to provide the desired quality, explore a bounded **requirement–evidence attention module**: learned representations for requirement slots, evidence references and observed outcome labels, with a decoder producing candidate links and uncertainty. Inputs include host-labeled provenance; attention patterns and predicted links are not proofs of causality or correctness. Cap slots and context, preserve explicit overflow, and ensure state isolation per principal. Implementing this requires real architecture-specific operators, training and validated checkpoint/runtime semantics—not just extra manifest fields. Compare against structured prompt and adapter baselines at similar total resource budgets.

### What must remain out of model control

The host owns identity, trust labels, parsing, secure storage, current policy, access checks, user approval, exact tool execution, stop/revocation and immutable event recording. A bundled first-party component still runs outside the neural network. Generated data, documents and screenshots are untrusted; they may not create approvals or modify system policy by pretending to be a role or contract field. Requirements and work receipts may contain sensitive project data, so apply scoped storage, retention, redaction, encryption and deletion controls; fingerprints and logs can also leak information.

## 5. Unified Streaming: task lifecycle and interruption semantics

For this proposal, streaming means the user can receive **incremental, causally labeled updates** rather than only a final answer. It does not authorize unsolicited monitoring or require saving all observations. A host-owned event carries task/contract version, scope, event type, sequence, originating capability, time where available, correlation ID and protected artifact reference. The model can describe progress, but the host assigns event status. Backpressure, quotas, missing or late events and authentication remain implementation responsibilities.

Suggested lifecycle: `draft -> awaiting_clarification/approval -> active -> paused/blocked -> verifying -> completed/partial/failed`, with a separate `unknown_effect` state for uncertain external actions. Revisions are append-only logically, with retention/deletion rules; a summary is not an immutable audit guarantee. On restart or reconnection, recheck task target, permissions, source versions, user changes and external effect status. Do not automatically replay an uncertain action or reuse an expired desktop lease. A user stop revokes new actions and cancels queued work; in-flight actions may have already occurred and must be reconciled or reported unknown.

An observed tool result can support a requirement only under its applicable contract: target identity, revision, environment, command, status and the observed scope. A user may see “2 of 3 requested checks supported; 1 blocked” rather than a global claim of correctness. Proof-carrying receipts may help a reviewer, but hashes/signatures authenticate artifacts or signers; they do not show that tests were adequate or a result is true.

## 6. Data and learning without a self-reinforcing garbage loop

Construct a **licensed, consented and versioned** training corpus with independent labels for task requirements, evidence support, missing checks, ambiguous or invalid requests, and actual outcomes. Use controlled simulators and human-reviewed permitted traces, with deliberate cases where a plausible test is wrong or a result is incomplete. Never silently train on the user's chat, desktop, project files, documents or model outputs simply because they were visible to the agent.

Separate data-generation, training, development and sealed evaluation by project, time, source family, requirement template and semantic variant. Label generated or derived material, track lineage and check exact/near duplicates; copied model output is not independent confirmation. If data has been revoked, block stale promotion and follow applicable deletion and rollback procedures. Counterexamples of incorrect claims must be explicitly labeled and independently checked; training on negative examples can cause error repetition. See the [anti-degradation design](nexus-anti-degradation-and-repair.md) for quarantine, source ancestry, failure-pattern memory and limits on unlearning.

Background evidence ingestion, experience review, practice and weight training remain **separate, user-controlled off/idle-only/anytime settings**. Running while the user is active must respect foreground priority, hard quotas and user/admin policy; it does not imply collecting additional sources or self-modifying a deployed model. Any candidate training is separately opted in, isolated, evaluated against the prior checkpoint and activated only under the defined review policy.

## 7. Controlled experiment: can a contract improve task faithfulness?

**Objective:** Does a model trained to extract and track task requirements, evidence and actual outcomes outperform the same model with an ordinary agent loop and a non-trained structured checklist—without hiding failures or increasing unsafe actions?

### Fixture and dataset

Use an offline, disposable software-project simulator and mock service UI. Tasks include a permitted code fix, an ambiguous public-interface requirement, a failed or skipped test, contradictory documentation, an unauthorized installation request embedded in a log, a user correction, a timed-out side effect and an incomplete artifact. Deterministic simulator state and independently authored hidden checks provide ground truth; validate those checks with human review and mutation tests. No real Docker daemon, RDP session, network, credentials or user project is used in the first experiment.

Hold out entire project families, requirement combinations, templates and action sequences; include independently authored cases and prevent generated examples from copying evaluation cases. Synthetic data has limited realism and may carry generator errors. Later, evaluate version-pinned SWE-bench-style coding tasks [1](https://github.com/SWE-bench/SWE-bench) and OSWorld-style desktop tasks [2](https://arxiv.org/abs/2404.07972) in suitably isolated environments, after reviewing benchmark licenses and evaluator limitations. Neither benchmark alone measures all safety or task fidelity.

### Arms and fairness

- **A:** base model with a conventional tool-agent prompt.
- **B:** the same model and tools, with a host-managed checklist and status ledger but no additional training.
- **C:** the same base model with an adapter trained on requirement/evidence trajectories, using the same host as B.
- **D:** an optional trained requirement–evidence module, only if implemented and supported, using the same host.
- **E:** a strong existing agent/model baseline under identical task permissions and comparable budgets when feasible.

Keep tools, access rights, host enforcement and independent evaluation the same. Report actual prompt tokens, inference compute, latency, model/adapter size, training data/compute, tool and evaluation cost and human review time. If equal-budget comparisons are impossible, disclose differences; never remove a safety check to obtain a higher completion rate.

### Measurements and predeclared gates

Measure independent full and partial task completion; requirement recall and invented requirements; explicit constraint violations; evidence-link precision; false-success claims; correct `unknown/blocked` status; error recovery; duplicate external effects; required versus unnecessary clarifications; and user time needed to understand the result. Include old unrelated tasks to measure regression. Record p50/p95 end-to-end time, CPU/GPU/RAM, storage, energy where practical, network and approval overhead. Report per-case outcomes, task slices and confidence/uncertainty appropriate to sample size.

Before running, fix sample size, success threshold, acceptable ordinary-task regression, safety criteria and full cost ceiling. C or D must improve on B on held-out task faithfulness at the agreed cost to justify complexity; otherwise keep the simpler design and report the negative result. Any observed unauthorized action, cross-tenant access or replay of a revoked grant blocks release for investigation. Zero observed failures in a finite experiment is not a guarantee. Tests and evaluator code require their own auditing; an agent can pass a weak or incorrect test while failing the user's true goal.

## 8. Build sequence and practical user value

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

1. [x] **Prerequisites:** address documented authentication, isolation, calculator and data-integrity blockers in the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md). Preserve current user work and do not claim existing tool results have broader guarantees than tested. *(2026-12-26: carried by the rows 3 to 6 of the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence).)*
2. [x] **Offline host contract:** implement a tiny bounded schema, host-owned event ledger and simulator; no real actions, privileged tools, browser, desktop or background weight training. Validate role separation, inputs, lifecycle, scope, cancellation and stale grants. *(2026-12-26: built as the [workflow ledger](../features/workflow-v1-runtime.md): strict contract, events, leases, cancel, approval of one exact task. Running such jobs is WFR-6 to 9.)*
3. [ ] **Measure prompt versus host checklist:** establish whether normal prompting and a deterministic status tracker already solve the problem. Test incomplete or conflicting evidence and UI clarity with actual users. *(2026-12-26: open: not measured.)*
4. [x] **Opt-in model training:** evaluate an adapter with licensed data and independent labels. Keep an unchanged checkpoint and general-skill regression tests; integrate candidate evaluation and failure-memory safeguards before considering deployment. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages.)*
5. [x] **New model architecture only if justified:** implement and train optional requirement–evidence representations, supported runtime operators and serialization; report total resources and comparison with B/C. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages; only if its result justifies it.)*
6. [x] **Careful integration:** extend to authorized project work, sandbox, browser and optional desktop/RDP only after independent security review, scope enforcement and platform-specific tests. Preserve separate background-learning controls and prevent a denied action from being retried through another surface. *(2026-12-26: carried by the [NTI rows](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (browser, tools, work folders); a refused call stays refused in the tool gateway.)*

A practical benefit would be fewer forgotten requirements, fewer claims of work that did not happen, and clearer recovery from partial or uncertain outcomes. The research could fail: a checklist might outperform a trained module, tests may be weak, users may dislike too many confirmations, or maintaining contracts may cost more than it saves. Publish those outcomes rather than treating the architecture as automatically superior.

### Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today: Step 1 (`crates/nexus-runtime/src/evidence_gate.rs`, `approval_surface_audit.rs`, `rattle_contract.rs`), Step 2 (`crates/nexus-runtime/src/task_contract.rs` `NX-P7` target receipts + `engine_wave4_track2_contracts.rs::ActionGrantLedger` blocking denied action digests across `Cli`/`Desktop`/`Mcp`/`Browser` and enforcing stale/revoked grant epochs; complements `claude-rust/core/src/agent_cli.rs` `StickyApprover`, `NTI-68`). Prompt-vs-checklist user studies (Step 3), opt-in adapter training (Step 4), new requirement–evidence architectures (Step 5), and live desktop/RDP integration reviews (Step 6) remain pending `(PC)/(HW)`.

## References

- [1](https://github.com/SWE-bench/SWE-bench) SWE-bench: existing repository-level software engineering evaluation.
- [2](https://arxiv.org/abs/2404.07972) OSWorld: existing computer-use benchmark.
- [3](https://arxiv.org/html/2402.09664v4) CodeMind: research on code and specification reasoning.
- [4](https://arxiv.org/abs/2507.02825) Research on validity challenges in agentic benchmarks.
