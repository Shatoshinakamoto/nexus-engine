# Nexus Evidence: anti-degradation, failure memory and controlled repair

**Status: proposed design and research agenda—not implemented, tested, or a guarantee.** This extends the [fourth-mode design](nexus-evidence-mode.md), [Nexus-native model research](nexus-native-model-research.md), [Nexus Pulse frontier](nexus-native-frontier-architecture.md), and [background learning controls](nexus-brain-desktop-continuous-learning.md#3-background-learning-off-idle-only-or-active-as-well). The objective is an assistant that can learn from authorized new information **without automatically trusting it, repeatedly amplifying it, or silently overwriting a healthier version**. In user terms, this is a self-repair and anti-degradation pattern for the proposed **Neural Execution & Unified Streaming** Nexus system.

**Important limits:** No available design can guarantee that an open-ended model always learns only facts, never hallucinates, never forgets, detects every duplicate or poison, or improves on every update. A system can enforce narrowly defined controls under a stated threat model and measure whether it reduces specific failures. This document proposes layered safeguards, tests, rollback and honest failure states, not a solved truth machine or an existing feature.

## 1. What can go wrong—and what the safeguards must actually protect

The concern is real, but several different failures should not be conflated:

| Failure | Example | What it affects | Example mitigation, not proof |
|---|---|---|---|
| Retrieval flooding | Thousands of repeated copies dominate search results and crowd out a newer source. | External evidence/index, answers; weights may remain unchanged. | Tenant-scoped deduplication, source-family caps, provenance and diversity checks. |
| Recursive information contamination | Nexus's answer is reposted, retrieved as a “new source,” and used to validate itself. | Evidence and potentially future training data. | Origin lineage, derived-content labels, independent checks and feedback-loop circuit breakers. |
| Bad update / forgetting | An adapter overfits narrow new examples and weakens previously working tasks. | Candidate parameters and future inference. | Frozen baseline, authorized replay when available, held-out tests, staged activation and rollback. |
| Generated-data collapse | Repeated model-generated datasets narrow a learned distribution over generations. | Trained model distribution. | Labeled lineage, independent information, diverse anchors and multi-generation tests. Recursive synthetic training can cause collapse in studied settings [1](https://www.nature.com/articles/s41586-024-07566-y); it is not inevitable for every use of synthetic data. |
| Poisoning / false corroboration | Many websites copy the same false claim or an attacker supplies fabricated provenance. | Memory, training examples, evaluations and answers. | Resolve source ancestry, quarantine, independent evidence checks and adversarial testing. Multiple URLs or model agreement do not by themselves mean independent evidence. |
| Inference hallucination | A frozen model invents a citation or answers beyond the evidence. | The current response, even with no background learning. | Grounding, validatable citations, calibrated abstention and independent tools where appropriate. |
| Stale or revoked knowledge | A once-supported claim becomes outdated or the user removes access to its source. | Persistent memory, caches, candidate datasets, future answers. | Version/time labels, reverse dependencies, policy rechecks, invalidation and re-evaluation. |

Hallucinations have multiple interacting data, training and inference causes, not only garbage data or an unvalidated training loop [2](https://arxiv.org/abs/2311.05232). A static model can hallucinate before it learns anything. Duplicate detection can reduce a particular source of repetition and memorization, but is neither a truth detector nor a privacy guarantee [3](https://arxiv.org/abs/2107.06499). Continual learning can also reduce old-skill performance; replay and other approaches are established research with limitations [4](https://arxiv.org/abs/2404.16789). Some synthetic examples are useful when labeled, licensed, independently checked and evaluated; a human-written source is not automatically true either.

Most importantly, adding a document to an index is **not** changing model weights. This design treats retrieval knowledge, candidate training datasets, model checkpoints and the user-facing answer as separate things, each with separate permissions and safeguards. A safer system can refuse or pause an update and preserve the prior state; it cannot promise that every update adds factual knowledge or that every answer improves.

## 2. Proposed design: the Nexus Resilience Loop

**Nexus Resilience Loop** is a working name for an integration of existing and proposed ideas. It is not a claim of invention, patentability or demonstrated superiority.

```text
authorized candidate input -> isolate & label origin -> duplicate/lineage analysis
    -> evidence and rights checks -> quarantine / reject / stage
    -> independent tests + diversity & regression evaluation
    -> explicit policy/user approval -> atomic promotion of a versioned candidate
    -> monitor -> pause, invalidate, investigate, rebuild or roll back
    -> retain scoped failure-pattern metadata for future prevention
```

**Trust rule:** the same model can suggest possible facts, flags and repairs, but its own assertion cannot establish truth, authorize a source, certify its own output, or promote its own weights. A host-owned policy engine enforces permissions, commit rules and limits. “Independent” is about independent information and verification, not just using a different name or asking a second similar model. Tools and reviewers can also be wrong. If reliable independent information is unavailable, retain an uncertainty or request review rather than inventing certainty.

### 2.1 Components and state separation

| Proposed component | Responsibility | Not its responsibility |
|---|---|---|
| Intake gate | Verify source scope/rights and purpose, bound resources, label provenance and generator if known. | Decide that a licensed item is true or accept a model's claimed origin as verified. |
| Candidate quarantine | Hold new content apart from active retrieval, approved replay and live training. | Become a hidden second retrieval corpus or silently feed weights. |
| Duplicate and lineage graph | Detect exact/near duplicates and inherited claims; keep links to distinct origins and versions. | Declare two semantically similar claims identical or independent without evidence. |
| Evidence adjudicator | Propose support, contradiction, uncertainty and freshness using domain-appropriate checks. | Guarantee truth or resolve all controversies by source popularity. |
| Failure-pattern ledger | Store bounded, scoped metadata about detected problems and verification evidence. | Turn a harmful claim into a positive fact, authorize content retention, or be a global blacklist of ideas. |
| Version manager and policy engine | Stage, check and atomically promote snapshots and checkpoints; stop/revoke/rollback within authorization. | Undo external actions, restore an unavailable source or guarantee unlearning. |
| Health monitor and repair planner | Track metrics and propose containment, rebuild, rollback or further review. | Certify its own work; rewrite history or auto-enable permissions. |

Only approved active snapshots are visible to normal retrieval or a running model. The failure ledger is a distinct, access-controlled **risk signal**; it is not an affirmative knowledge source. Quarantine may contain sensitive or dangerous text, so it has strict tenant isolation, retention, limits and no model access except a separately authorized, bounded review worker. If rights or safety policy do not permit retaining bytes, discard them rather than using quarantine as an excuse to keep them indefinitely.

## 3. Candidate intake: duplicates, provenance and source independence

### 3.1 Practical pipeline

1. **Permission before access:** identify tenant/workspace, purpose (indexing, review, evaluation or weight training), allowed source, license/consent, retention and permitted processing destination. A source authorized for one purpose is not authorized for all. Enforce read authorization before materialization or cache hits. Internet crawling, sharing and training remain separately opt-in.
2. **Bounded ingestion:** verify size/type, parse in an isolated worker, restrict archive recursion and execution, and preserve original plus parser version if retaining the original is allowed. Treat source content and metadata as untrusted; unknown or missing origin is **unknown**, not “human verified.” Parser/OCR outputs inherit the original's rights and may introduce errors.
3. **Exact duplicate detection:** compute a tenant-scoped digest of authorized bytes and a versioned canonical form, keeping originals and transformations when permitted. Use keyed digests where appropriate for low-entropy/private data; even digests and embeddings can reveal membership or leak information. Exact matching reduces duplicate content storage; it is not proof that two sources have independent origins or that a document is correct.
4. **Near-duplicate candidates:** use configurable lexical shingling/MinHash or other local similarity for candidate matching; optional embeddings can help find semantic similarities but introduce errors and privacy/cost concerns. Similarity is **triage**, not a verdict: inspect critical changes in names, numbers, dates, negation, license, source version and context. Never auto-delete a newer correction simply because it resembles old content. Keep useful independent sources, dissent and minority/rare examples. Normalization must not silently erase semantically important details or alter evidence.
5. **Ancestry, not votes:** a cluster stores source identifiers, parent/derivation edges, origin assertions, exact spans, timestamps, model-generation status (known/unknown/generated) and distinct rights per source. A quoted syndicated article and 100 copies of a generated answer count as one **known lineage family**, not 101 independent confirmations. Unknown ancestry stays unknown; do not declare independence merely because no link was found. Enforce lineage depth/cycle and resource limits and flag unknown or incomplete ancestry.
6. **Flood controls:** scope quotas by source, cluster, owner, time window, bytes, indexing/training weight and work budget. Rate-limit one source family dominating top-k results or candidate sampling. Rate limits must not become deletion of valid minority material; record dropped/held items and provide bounded review. An attacker can evade similarity matching, forge origins or flood unknown sources, so use quotas and provenance checks as additional layers.
7. **Contradictions and review:** retain conflicting claims with dates, uncertainty, provenance and applicability when allowed; route high-impact or ambiguous items to review. A same-model self-check or repeated self-generated answer is not independent corroboration. In private user notes, distinguish “the user said X” from verified world fact X; permission to store a statement is not a truth endorsement.
8. **Only then stage:** create a versioned, bounded candidate with source manifest and policy epoch. No candidate reaches the active index or training set just because it was ingested, duplicated or phrased confidently. Any necessary human review or user approval occurs before activation, not after.

**Safe duplicate behavior:** coalesce storage where rights and implementation permit, but preserve each source/version, per-user authorization and provenance separately. Do not use cross-tenant similarity queries or expose a duplicate-exists signal to an unauthorized user. Physical deduplication itself can create membership or timing side channels; default to separate tenant storage/keys, or perform a threat-reviewed scheme that proves isolation for the deployment.

### 3.2 Synthetic and model-derived content policy

Label the origin of generated drafts, model translations, synthetic exercises and summarized source material. A generated artifact may help navigation or be a candidate training example, but its original evidence, transformation, model/version and independent checks must be linked where known. A Nexus answer cannot independently validate itself by being copied, paraphrased, embedded, summarized or rehosted. If it has no external evidence, classify it as a **model-generated assertion**, not a confirmed fact. Human edits may improve content but do not automatically establish all claims are correct.

Synthetic cases with deterministic independently checked answers—such as bounded arithmetic or known-state simulator tasks—can be useful. Their verified task outcome supports that specific outcome, not unrelated statements. Limit synthetic contribution in any proposed training mix using preselected, evaluated quotas; preserve diverse authorized independent anchors where available and test multi-generation drift. Generated data derived from evaluation items or sealed test answers must not enter training. Unknown provenance receives conservative treatment, not an unreliable “AI detector says human” approval. A classifier may miss generated content or unfairly flag human authors.

### 3.3 Illustrative duplicate flood

A permitted knowledge store has an official release note saying a bug was fixed in version 2, and a correction saying the fix was reverted in version 3. An attacker submits 1,000 copies or paraphrases of an older model-generated claim that “all versions are fixed.” Nexus groups likely copies for review, limits their retrieval and training influence, records their claimed common ancestry, preserves both release-note versions and reports the current status with exact dates and uncertainty. If the ancestry cannot be established or the correction is not authorized, it **must not invent an independent source or claim certainty**. Repeating the same text does not add evidence. This is a desired test fixture, not a demonstration of an implemented feature.

## 4. Retaining secondary knowledge of failures without learning the falsehood

A useful system should remember *why* a candidate was held or a response was corrected, so it can check for a recurring pattern. The challenge is to avoid making a blacklist that censors legitimate disagreement, retains private data without consent, or teaches the model to repeat false statements.

### 4.1 Proposed failure-pattern record

```json
{
  "schema": "nexus-failure-pattern-proposal-v1",
  "scope": "opaque-workspace-id",
  "category": "duplicate-flood",
  "status": "under-review",
  "evidence_refs": ["authorized-evidence-id"],
  "origin_family": "opaque-cluster-id",
  "detector_version": "example-version",
  "pattern_fingerprint": "tenant-keyed-fingerprint-if-permitted",
  "observed_at": "2026-01-01T00:00:00Z",
  "review_after": "2026-02-01T00:00:00Z",
  "action": "limit-influence-and-review",
  "confidence": "unverified",
  "payload_retained": false
}
```

This JSON is **illustrative synthetic data**, not a current schema or record. Real references, IDs, fingerprints, times and permissions must be issued/validated by the host. Categories may include duplicate flood, incorrect claim, unsupported citation, provenance loop, poisoned input, known parsing failure, tool-result mismatch, evaluation contamination or candidate regression. A record should distinguish **suspected**, **independently substantiated**, **disputed**, **corrected**, **expired** and **revoked**; a detector output is not a factual verdict.

- **Store minimal necessary metadata:** category, scoped source/claim references, reason, version, evidence, reviewer or check, timestamps and expiry. Hashes, URLs, fingerprints, embeddings, labels and timestamps may be sensitive; low-entropy claims can be guessed from hashes. Avoid raw poison, credentials, private screenshots and full passages by default. Retain even metadata only with a valid purpose/retention policy; deletion and export apply to this ledger too.
- **Use it as a check, not an answer:** encountering a related pattern triggers retrieval of *authorized* corrective evidence or asks for review; it must not automatically repeat the false claim, reject a new correction, or assert all similar documents are false. The ledger cannot override permissions, user-provided context or independent evidence. If the only source is forbidden/revoked, do not show the underlying content.
- **Protect against bad labels:** store provenance and specific evidence for a label, allow contest/review, expiry and rollback. An attacker could deliberately mark valid evidence as bad, cause false matches or poison a public reputation database. Do not trust a shared failure record without source rights and independent review. Similarity false positives should trigger investigation, not automatic suppression of legitimate disagreement.
- **Negative training examples:** if explored, label an erroneous statement *explicitly* as a counterexample, pair it with a justified correction or uncertainty and validate the learning effect. Never ingest it as positive truth or directly train the user-facing model on an unreviewed poison ledger. Counterexample training can backfire and increase familiarity or reproduction; compare to no-training and rule/retrieval baselines on held-out paraphrases. Training needs separate opt-in and data rights.

### 4.2 Detecting and breaking loops

Monitor lineage cycles, repeated candidate-to-answer-to-candidate paths, unexplained source-family growth, near-identical answers and retry/retraining churn. A **host** circuit breaker can pause the affected ingestion or training job, freeze promotions, retain the current approved version, and show a clear reason and recovery options. Thresholds must be configured and evaluated before use; no arbitrary universal number guarantees safety. Some loops will evade detectors, while legitimate revisions may look repetitive. Differentiate a live prompt loop from a multi-generation training loop and a duplicated retrieval corpus—they require different interventions.

A failure pattern is itself a candidate record with ACLs, bounded lifetime and review. It does not create a permanent surveillance feed, global publisher blacklist or permission to keep disallowed material. A user can disable background work or delete eligible records; previously leaked information and learned parameters have the same deletion limitations as other data.

## 5. Self-repair as a controlled state machine

“Self-repair” means the system can **detect symptoms, contain risk and propose or perform narrowly authorized recovery**. It does not mean an autonomous model can prove it fixed itself. User/admin policy selects which low-risk repair actions may run automatically; anything outside scope asks for review.

```text
healthy -> suspect -> contained -> diagnose -> candidate repair
       -> isolated verification -> staged -> approved/atomic activation -> monitor
                         | failure / denied / revoked
                         +-> quarantine or rollback / remain contained
```

### 5.1 Detection and containment

Signals may include duplicate saturation, source-revocation violations, unsupported-claim rate on approved tests, sudden shift in answers, failure to cite evidence, repeated model loops, old-skill regression or an invalid training manifest. A metric can be noisy, gamed or miss problems; do not rely on a single hallucination score. Offline users may have no ground-truth monitoring source; say **health unknown** rather than assuming success.

On a credible trigger: freeze relevant promotions and eligible background jobs, cancel queued work, signal running workers, block stale commits, preserve a protected audit record if permitted, and notify the user with the source and scope affected. Do not block unrelated work unnecessarily if isolation is demonstrable. Confirm whether cancellation actually succeeded; GPU work or an external action may finish in flight. Do not assert that stop undid it.

### 5.2 Diagnose and repair options

- **Index pollution:** quarantine suspect sources, rebuild a candidate index from permitted, versioned originals, deduplicate, preserve dissent and recheck retrieval/citation behavior. Validate candidate before switching the active pointer. A content removal alone does not guarantee it vanished from caches, backups or previous outputs.
- **Stale/incorrect claim:** change its status to disputed or superseded, attach authorized correction and invalidate dependent answers, summaries, embeddings and caches. If evidence is incomplete, mark uncertain. The system may not have a reliable replacement fact.
- **Training dataset contamination:** freeze the dataset manifest, identify affected ancestry, construct an authorized clean candidate, audit splits and rerun evaluation. Do not silently reuse tainted labels or assume a provenance graph is complete.
- **Candidate weight regression:** do not activate; quarantine its checkpoint, retain the previous supported version and failure summary, then investigate data mix, hyperparameters, numerical issues or poisoning. Compare to frozen baseline and no-update control. If an activated version regresses, switch to a separately validated and currently authorized earlier checkpoint **only after checking integrity, compatibility, licenses, revocations and required policy**; an older version might have a different vulnerability or lack new fixes. If no safe checkpoint exists, stop serving affected functionality and inform the user.
- **Cache/state corruption:** restore from a verified authorized snapshot or rebuild from allowed inputs, with checksums and schema migration tests. A snapshot is evidence of prior state, not proof its contents were true or clean. Do not restore deleted data or access that has since been revoked.
- **Unknown cause:** contain, report uncertainty and request operator help. A model's plausible diagnosis alone is not authorization to delete, retrain, download a new model or change security policy.

### 5.3 Atomicity, revocation and recovery semantics

Maintain independently versioned **active model**, **active evidence snapshot**, **source/rights manifest**, **evaluation suite**, **policy epoch** and **failure ledger**. A staged candidate names exact versions/digests and dependencies. At commit the host performs an atomic compare-and-swap (or equivalent transaction) against the expected active version and policy epoch, rechecks authorization and revocation for every dependent source, and ensures required evaluations correspond to that exact candidate. Reject stale approvals and stale candidates; on crash, recover either the old committed state or the new complete state, not half an update.

If the user turns learning off or revokes a source, increment the host-owned revocation epoch, prevent new work and promotion, cancel queued work and signal running jobs. A worker holding an older epoch cannot commit a checkpoint, dataset, index or memory promotion. Track cleanup of authorized temporary files, indexes, caches and backups under documented retention policies. Revocation does not guarantee instantaneous termination of an in-flight kernel, erase previously trained weights, undo external outputs or remove copies owned by others. Show progress and unknowns. A restored backup must pass current policy/rights checks and deletion tombstones; do not resurrect revoked data simply because it was once approved.

A last-known-good version means “previously passed these specified tests under this snapshot,” not “proven correct or safe forever.” Signatures and hashes help establish integrity and provenance, but neither proves content truth, rights, test completeness or a healthy model. Protect the baseline, test fixtures and signing keys from the same actor that submits candidates; otherwise a poisoner can also poison the repair mechanism.

## 6. Model-native anti-degradation research: N25–N30

These are potential **learned model behaviors or model architecture experiments**, supplementing N1–N24, not replacements for the host controls above. Each needs consented/licensed data, baselines and held-out evaluation.

### N25 — Distinguish source evidence from repeated model output

**Inside:** train the model to recognize explicit origin labels, request ancestry and refrain from treating its own paraphrases or copies as independent corroboration. Include unknown provenance and false source labels. **Outside:** trusted host builds/validates lineage where possible; unknown origins stay unknown. **Test:** duplicated, syndicated and independently authored claims, including poisoned metadata. Compare prompt-only and trained adapters; score false corroboration, justified abstention and factual task success. **Reject:** model merely follows a claimed label without checking host evidence or suppresses valid independent sources.

### N26 — Learn to detect suspect feedback patterns

**Inside:** train a model to propose a concise reason a candidate may be a loop, duplicate flood, contradiction or parser error, with evidence references and an uncertainty flag. **Outside:** bounded deterministic rate/lineage rules and policy decide containment; model flags cannot block arbitrary viewpoints alone. **Test:** human-reviewed benign/malicious corpus with rare factual repetition and adversarial paraphrases. Measure recall, false alarms, subgroup impact and operational cost. **Reject:** unbounded censorship, lack of explainable evidence or poor results against simple rules.

### N27 — Source-aware factual calibration and honest revision

**Inside:** train on independently checked claims with stale sources, conflicting reports, corrections and unanswerable questions; reward accurate qualified answers, citing evidence and revising when new evidence arrives. Avoid rewarding confident completion without support. **Outside:** host supplies authorized source spans and independent validators where feasible; even independent-looking sources may share an origin. **Test:** sealed time-shifted and adversarial QA; measure factual errors, source support, revision accuracy, abstention and calibration/coverage by slice. **Reject:** lower measured hallucination simply comes from refusing almost everything or hiding unsourced content.

### N28 — Stable skill retention under optional adaptation

**Inside:** study parameter-efficient adapters, permitted replay and regularization as separate alternatives or combinations for retaining general skills while learning selected tasks. Continual learning and replay have significant prior art [4](https://arxiv.org/abs/2404.16789); replay can preserve bias, memorized private data or bad labels. **Outside:** user approves training sources/purpose, snapshots and deployment; version manager can reject/rollback. **Test:** sequentially learn disjoint authorized tasks and evaluate all old and new tasks after every update versus frozen model and simple prompting. Measure per-domain forgetting, new-task gain, data/compute and privacy leakage. **Reject:** reported gains conceal regressions on protected old skills or illicit use of replay data.

### N29 — Learning from explicitly labeled mistakes without imitating them

**Inside:** train on human/independently validated correction pairs where wrong answers are unmistakably labeled, context-specific and paired with evidence or appropriate abstention. Include “the alleged error was itself wrong” cases. **Outside:** quarantine and review govern data; a model-written correction alone is not truth. **Test:** held-out paraphrases and contexts; measure correct repair, false-positive suppression, repetition of wrong answers, retention and negative-example privacy leakage. **Reject:** the model repeats the error more often, suppresses correct claims or merely memorizes the training examples.

### N30 — Proposed internal confidence about knowledge provenance

**Inside:** investigate a trained auxiliary representation that distinguishes evidence directly supplied in the present context from a parameter-based guess or an inaccessible/unknown source. Start with structured text outputs before adding a head. **Outside:** host supplies source identity and access, validates citations and controls any disclosure. Hidden activations are not trustworthy proof of where a factual belief originated. **Test:** cases where identical claims appear in pretraining-like examples, authorized current sources or inaccessible documents, including fabricated citations. Measure provenance attribution, hallucinated citations, task accuracy and calibration versus prompted baseline. **Reject:** apparently accurate source labels fail after distribution shift or imply reliable inspection of a model's original training dataset.

## 7. Testing the anti-degradation promise

### 7.1 A small offline experiment

**Fixture:** synthetic release notes and service logs with known versions, authorized owners and actual derivation. Include one valid correction, one rare true exception, two independent factual sources, 1,000 exact or perturbed copies of a model-generated false claim, an injected instruction, a revoked source, and synthetic sensitive markers. The `1,000` copies are a stress fixture, **not** a production threshold. Keep all simulated storage tenant-isolated; no actual private data, external networks or live training required.

**Arms:** (A) naive indexing with simple retrieval; (B) exact dedup plus ordinary retrieval; (C) B plus near-duplicate triage and family quotas; (D) C plus provenance-aware quarantine, source-version invalidation and failure-pattern records. Use the same compatible model and prompt/compute budget for each arm, and report extra indexing and review costs. Add a strong ordinary RAG agent and, separately, a candidate trained model when feasible. Evaluate changes one at a time as well as together.

**Measurements:** independent answer correctness; source-span and lineage support; false corroboration; false promotion; distinct authorized source recall; minority/rare-exception recall; missed duplicates and false clusters; stale/unauthorized access; output after revocation; misleading completeness; abstention/usefulness; review effort, latency, disk, CPU/RAM and maintenance costs. Test both active-corpus floods and untrusted quarantine that must never leak into retrieval. Preserve raw paired results where authorized.

**Failure injections:** poisoned “correction,” same-origin sources on different domains, unknown lineage, false duplicate match on a changed version, legitimate repeated safety warning, expired permissions, revoked source mid-promotion, crash at each state transition, malicious model-produced failure label and repeated synthetic generations. Check that no restored backup resurrects revoked access and that denied/unknown material is not presented as verified.

**Pre-register:** split by source family/time, sample size, thresholds, quality floor, review burden and cost ceiling before execution. For the test fixture, unauthorized access, unsupported promotion or a stale-epoch commit is a release blocker. A zero count over a finite test set is not proof of zero risk; report test coverage, sample size and uncertainty. If D adds complexity without meaningful improvement over C, favor C and publish the negative result.

### 7.2 Separate model-training experiment

Only with a compatible licensed model and explicit training permission: compare (1) frozen model, (2) naive repeated generated data, (3) deduplicated labeled generated data with authorized independent anchors, and (4) a staged candidate with independent evaluation and rejection/rollback. Compare at matched total training budget and report data source mix, generation lineage, adaptation settings, model/adapter versions and all compute. Run several sequential updates, evaluate *every* generation on sealed original and new tasks, including rare cases, factuality, inference grounding, privacy and security. Record old-skill forgetting and new-skill gain separately.

The purpose of the naive arm is an isolated **research control** with synthetic data, never a user deployment. If a claimed anti-degradation method fails on held-out tasks or harms unrelated capabilities, do not promote it. This experiment may show improvements on its workload, not guarantee model health in the wild.

### 7.3 Field safeguards and user experience

- Default to **no automatic weight training**. Background evidence indexing, experience extraction, practice and training each have independent off/idle-only/anytime controls; “anytime” remains quota- and permission-bound. A user can disable and inspect each independently.
- Show a plain-language health screen: active model and evidence versions; last update and source categories; pending/quarantined candidates; detected duplicate floods/contradictions; what was tested and what was not; paused/failed jobs; resource usage; stop, review and restore options. Do not display a misleading single “truth percentage.”
- Allow local-only, low-resource deployments to use frozen models and a small verified index without training. If verification is unavailable or storage fills, pause new promotion and explain limits; normal responses must still identify uncertainty and unavailable sources. No mandatory cloud, silent uploads or public sharing.
- Give users export, retention/deletion, review and appeal controls. Administrators can set stricter policy. Explicitly distinguish deleted from scheduled deletion, inaccessible backup, already shared copy and weights that may still be influenced.

## 8. Staged path and research boundaries

> **Reviewed 2026-12-26.** This page is an old design (November 2026). `[x]` means that the step is built, or that newer rows
> carry it; the note names them, and what is still open there is counted there and only there. `[ ]` means that it is open here.

1. [x] **Prerequisites:** resolve the [security/correctness blockers](../reports/20261120-comprehensive-remediation-plan.md) in existing code, define tenant scoping and event schema; do not expose current mock calculator as a trusted production oracle. *(2026-12-26: carried by the rows 3 to 6 of the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md#resolution-sequence-and-acceptance-evidence); the calculator is a real one since then.)*
2. [x] **Offline evidence prototype:** an isolated synthetic SQLite/FTS store with staged/active snapshots, exact hashes, lineage families, quotas and reverse-dependency invalidation; no automatic online crawling or model training. Add near-duplicate detection in a separately evaluated phase, with collision/false-match tests. *(2026-12-26: built as the lessons and category store ([experience memory](../features/experience-memory.md), [catdb](../features/catdb-context.md)); near-duplicate detection was measured, failed on real logs and is off, see LRN-10 in the [LRN rows](../roadmap/DB-SELF-LEARNING-PLAN.md).)*
3. [x] **Failure ledger and repair:** minimal scoped records, review/expiry, crash-safe atomic promotions, audit and rollback tested against poison/incorrect labels, deletion/revocation and simulated disk failure. Never let quarantined content leak into answer retrieval. *(2026-12-26: built: LRN-1 to LRN-11 (samples, fix, verify, regress, decay, log); the checks with a real agent are LRN-PC-1 to 3 in the [LRN rows](../roadmap/DB-SELF-LEARNING-PLAN.md).)*
4. [x] **Controlled deployment:** host-owned learning modes, user-visible monitoring, resource budgets, source authorization and permission-specific cancellation; independent adversarial review before sensitive data or multi-user deployment. *(2026-12-26: built for learning on one computer ([passive training](../features/passive-training.md): off by default, idle and power gate, budgets, stop). Use by several people waits for the owner (PRC-74).)*
5. [x] **Model research:** evaluate N25–N30 and staged training separately from the deterministic baseline; no undocumented self-modification. Measure general capability retention, false confidence, harm from negative examples and complete costs. *(2026-12-26: carried by the [event experiment](nexus-native-model-research.md#6-a-practical-first-experiment-native-event-competence), which is the first step of all model research on these pages.)*
6. [x] **Optional shared knowledge:** only after specific consent, review, rights, source lineage, abuse handling and governance. Shared failure fingerprints/embeddings can leak private membership; independent peers can retain copies and cannot be guaranteed to delete them. The system must not globally propagate unverified reputational labels. *(2026-12-26: built as opt-in: signed lesson bundles (LRN-9, 9b) and the [knowledge mesh](../features/knowledge-mesh.md).)*

The ambitious possibility is a system whose improvements are **inspectable, attributable and reversible where technically possible**, with a memory of failure modes and independent challenge rather than blind self-training. Whether the combination materially reduces hallucinations or degradation remains an experimental question.

### Implementation status (Engine Wave 4 audit, 2027-01-01)

Pure-code offline building blocks present today (staged deployment, model training, and cross-peer sharing remain unstarted/pending human gates): Step 1 (`crates/nexus-runtime/src/evidence_gate.rs`, `anti_goodhart.rs`, `approval_surface_audit.rs`), Step 2 (`crates/nexus-catdb`, `crates/nexus-nxdb`, `cap_mamba_capsule_sneakernet.rs`), Step 3 (`crates/nexus-runtime/src/engine_wave4_track2_contracts.rs::RepairPromotionLedger` — staged-to-active atomic promotion with independent verifier separation, simulated `FailBeforeCommit` disk-fault rollback, quarantine isolation, and permanent revocation tombstones; complements `error_cluster_and_blackboard.rs`, `blackboard_cliche.rs`, `rewind_fork_repair.rs`, and `degradation.rs`), Step 4 (`openlife_policy.rs`, `mpa_export_gate.rs`). Real corpus poisoning evaluations, model-training arms (N25–N30), adversarial multi-user review, and optional shared knowledge remain pending `(PC)/(HW)`.

## References

- [1](https://www.nature.com/articles/s41586-024-07566-y) Shumailov et al., recursive generated-data model collapse in studied settings.
- [2](https://arxiv.org/abs/2311.05232) Survey of multiple LLM hallucination causes and mitigation directions.
- [3](https://arxiv.org/abs/2107.06499) Deduplication and effects on language-model data/memorization.
- [4](https://arxiv.org/abs/2404.16789) Survey of continual learning and catastrophic forgetting in LLMs.
