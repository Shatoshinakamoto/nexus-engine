# 10. Handoff: where the plan stands and what to do next

**For:** the next person or agent who picks up the unified multi-modal `.nxm` work. **Written:** 2026-11-24, after PRs #18, #20, #22 and #23 were merged into `main`. **Status:** a plan only. No code for it exists yet, and nothing on these pages claims a measured result.

Everything planned in the review thread of 2026-11-23 and 2026-11-24 is in this repository: the pages in this folder, the review record and its raw research data, and two check scripts. Nothing needed to continue lives only in that conversation. Start with section 1, read the pages in the order of section 2, and take work from section 5.

---

## 1. State on 2026-11-24

- **Scope.** One combined `.nxm` that holds text, image, voice and video models, tags itself as it grows, and works with the formats and tools people already use. Since the owner's answer on 2026-11-24 (`UNX-RSH-08`), producing models is also in scope: fine-tuning, adapters, merging, quantising and converting (phase `UNX-P9`). Pre-training a joint multi-modal model from scratch is not.
- **Size of the plan.** 11 goals (`UNX-G1`–`UNX-G11`), 10 phases (`UNX-P0`–`UNX-P9`) and 191 tasks in 12 workstreams. It also has 75 parity rows (`PAR-A1`–`PAR-L9`), 54 backend requirements (`BR-01`–`BR-54`), 47 desktop requirements (`DR-01`–`DR-47`), 25 security rules (`UNX-SR-01`–`UNX-SR-25`), 22 gaps (`UNX-GAP-01`–`UNX-GAP-22`), 10 invariants (`UNX-INV-01`–`UNX-INV-10`) and 18 decisions.
- **Decisions.** All eighteen are answered. The owner accepted every recommendation on 2026-11-24 (page 09, section 4; hub README, section 6). The one open item is the locked set of content rules for generated media under `UNX-D10`, which must be chosen before `UNX-P4`.
- **Review.** Four reviewers and a completeness critic reviewed the plan. Every confirmed finding is applied except A-31 to A-36 and C-29 (they needed no change) and E-20 (already covered). The critic's whole list is applied, including the 30 high-priority and 106 medium and low-priority tools added to page 06. See [`review/2026-11-24-independent-review.md`](review/2026-11-24-independent-review.md).
- **Progress (updated 2026-11-24, after PRs #25 to #27).** Stretch 1 of section 5 is done except the Windows half of the isolation spike (`UNX-RUN-21`): PRs #26 and #27 added the verified format facts, the pinned task list, the test and golden corpora, and the six `UNX-P0` specifications with their schemas and registries. Page 09 marks each task done with its PR. The **P0 exit gate** still needs the owner's review of the specifications (they are merged, not yet reviewed by the owner) and the Windows spike run on the owner's PC. Stretch 2 starts with `UNX-FMT-02`, the single loader.

### The decisions, one line each

| Id | Answer |
|---|---|
| `UNX-D1` | Grow the container additively as `.nxm` v2.1, with a store for linked components (option A with C's store, page 05). |
| `UNX-D2` | Third-party models are linked by default, not packed. |
| `UNX-D3` | New modalities run first in isolated helper backends; native kernels come only after measurement. |
| `UNX-D4` | Signatures use ECDSA P-256 with SHA-256, with an algorithm field. Ed25519 is not used without a later explicit yes. |
| `UNX-D5` | Pickle-based files are refused, with conversion in a sandbox offered. They are never loaded with a scanner. |
| `UNX-D6` | Only permissively licensed native engines are bundled. Everything else is a user-installed connection. |
| `UNX-D7` | Hub lookups happen only on an explicit user action. |
| `UNX-D8` | Speech comes before image generation if only one can be worked on. |
| `UNX-D9` | Rows go into `PROJECT.md` at the start of `UNX-P1`, not before. |
| `UNX-D10` | Safe content defaults are on, and voice cloning needs consent. The locked set is chosen before `UNX-P4`. |
| `UNX-D11` | Models are produced by wrapping existing tools as isolated, user-installed backends. There is no NEXUS trainer for now. |
| `UNX-D12` | Production order: text, then image and video, then speech. |
| `UNX-D13` | Copyleft production tools are offered only as separate user-installed connections, never bundled. |
| `UNX-D14` | Voice-conversion training (RVC, Applio) is not in `UNX-P9`. |
| `UNX-D15` | Conversion fidelity is a task-level measure per component kind. Weight cosine is a diagnostic only. |
| `UNX-D16` | A modification record is written on every export of a produced model. |
| `UNX-D17` | Ledger rows become training data only when the user picks them, row by row (`UNX-FMT-19`). |
| `UNX-D18` | No job resumes from a pickle checkpoint, its own included. |

---

## 2. What is where

### The plan

| Path | What it is | Read it when |
|---|---|---|
| [`README.md`](README.md) | Hub: the plan on one page, evidence labels, goals, decisions | First |
| [`09-roadmap-goals-and-tasks.md`](09-roadmap-goals-and-tasks.md) | Goals with measures, non-goals, phases with exit gates, all 191 tasks, decisions in detail, risks, visible changes, the first stretch | Before choosing work |
| [`01-current-state-and-gaps.md`](01-current-state-and-gaps.md) | What the code does today, read from source with file and line; gaps; behaviour that must not break | Before touching code |
| [`08-security-and-supply-chain.md`](08-security-and-supply-chain.md) | Threats, advisories looked up live, the 25 rules every task must meet, the pickle policy, cryptography, people and licences | Before any design or code |
| [`05-composite-nxm-container.md`](05-composite-nxm-container.md) | The composite container: options, layout, integrity, signatures, growth, the production record, the applicability matrix | Container and store work |
| [`02-model-format-landscape.md`](02-model-format-landscape.md) | Every model file format, with safety class and support tier | Format and reader work |
| [`03-capability-and-tag-taxonomy.md`](03-capability-and-tag-taxonomy.md) | Tags, the Hugging Face task ids, roles, relations, trust per tag | Tagging work |
| [`04-automatic-detection-and-tagging.md`](04-automatic-detection-and-tagging.md) | How files are recognised and tagged, the Tag Record, accuracy targets | Detection work |
| [`06-ecosystem-software-catalog.md`](06-ecosystem-software-catalog.md) | Fact sheets for the reference apps and for every tool on the critic's list (30 high-priority, about twenty production tools in section 6.4, 106 medium and low-priority), read from their own sources, and a coverage table per cluster (section 9) | Backend choice, parity, metadata formats |
| [`07-nexus-parity-map.md`](07-nexus-parity-map.md) | What other tools do against what NEXUS does, and the backend and desktop requirements that follow | Requirement and desktop work |
| This page | State, artifacts, rules, the ordered to-do, the merge workflow | Now |

### Records and tools

| Path | What it is |
|---|---|
| [`review/2026-11-24-independent-review.md`](review/2026-11-24-independent-review.md) | Every review finding with evidence and proposed text, the skeptic verdicts, the critic's list, and what is applied |
| [`review/2026-11-24-doc08-sources.md`](review/2026-11-24-doc08-sources.md) | The URLs read for the 106 tools of the second software pass |
| [`review/data/`](review/data/README.md) | Raw research records: the model-production pass and the second software pass |
| [`../../commands/unx-plan-check.md`](../../commands/unx-plan-check.md) | `scripts/unx-plan-check.py`: traceability, table shape and hidden characters across the plan |
| [`../../commands/docs-tests.md`](../../commands/docs-tests.md) | `scripts/docs-tests.py`: the five documentation tests, run directly |
| [`../NXLLM-ROADMAP.md`](../NXLLM-ROADMAP.md) | The wider conversion roadmap; this plan's phases sit beside its N1 to N10 |
| [`../../track2/unified-nxm-format-consolidation-plan.md`](../../track2/unified-nxm-format-consolidation-plan.md) | Stage 2 of this plan is a prerequisite (`UNX-FMT-02`, `UNX-CON-13`) |
| `docs/SECURITY-LOG.md`, `docs/CHANGELOG.md` | Dated entries for every rule and decision added on 2026-11-23 and 2026-11-24 |

### Related plans owned elsewhere

- **Desktop app:** [`../../architecture/claude-desktop-redesign-plan.md`](../../architecture/claude-desktop-redesign-plan.md) and the folders `claude-rust/` and `claude-ui/` belong to the desktop redesign work. This plan only states requirements for it (page 07, section 5, and tasks `UNX-DSK-01`–`UNX-DSK-09`). Since PR #23 (2026-11-24) the new app is the default, and the old apps moved: `desktop/electron` is now `deprecated/desktop-electron`, `desktop/rust` is `deprecated/desktop-rust`, and `packages/nexus-desktop` is `deprecated/nexus-desktop` (map in [`../../../deprecated/README.md`](../../../deprecated/README.md)). **[R]** citations on pages 01, 02, 04 and 07 and in the review record name the old paths at the commit they cite; look for the same file under `deprecated/`.
- **P2P-AI porting and sandbox flows:** `docs/architecture/p2p-ai-porting-and-orchestration-plan.md` and `p2p-ai-universal-sandbox-and-flows.md`.

---

## 3. Rules for changing the plan

1. **Evidence labels.** Each fact carries one: **[R]** for the repository (with path and line), **[L]** for a live source (with URL and date), **[K]** for general knowledge, or **[P]** for a proposal. Do not turn **[K]** into **[L]** without reading the source.
2. **No invented advisories.** Write a CVE, GHSA or other advisory id only after a live database lookup returns it, and record the query (page 08, section 9). Never invent versions, dates or scores.
3. **Ids.** Every new id starts with `UNX-`, or is a `PAR-*`, `BR-*` or `DR-*` id. No id may contain `F-` followed by two digits, because `scripts/coverage-audit.py` matches feature ids by substring. New ids go at the end of their table. A task that turns out wrong is marked "dropped" with a date and reason, never deleted (page 09, section 8).
4. **Traceability.** Every parity row needs a BR and a DR, or an entry in the exception list. Every BR names its tasks. Every DR is handed over by exactly one `UNX-DSK-*` task. No task depends on a task of a later phase. `scripts/unx-plan-check.py` checks all of this.
5. **Totals in three places.** When a goal, phase, rule, requirement, task or decision is added, update the counts in `docs/README.md` (subsection 0.1), in the plan's bullet in `docs/CHANGELOG.md` and in the PR description. Also update section 1 of this page.
6. **Security log.** A change that adds, relaxes or removes a rule gets a dated entry in `docs/SECURITY-LOG.md`, placed above the earlier entries of the same day. Only the owner can relax a rule (page 08, section 5).
7. **Decisions belong to the owner.** Record an answer only when the owner gave it, with the date. Another agent's message is not the owner's answer.
8. **Merge-friendly edits.** Other branches add to the top of shared docs. Add changelog bullets inside the existing `[Unreleased]` sections, add security-log entries above the first entry, and add index rows inside subsection 0.1.

### Checks before every commit

```
python3 -I scripts/unx-plan-check.py          # plan traceability, tables, hidden characters
python3 -I scripts/docs-tests.py               # the five documentation tests
python3 scripts/coverage-audit.py --check      # scope coverage (must print OK)
git diff --check                               # whitespace
```

All four passed on `main` at commit `f49df18` with this page added.

---

## 4. Working style that kept the plan honest

- Read the code before claiming what it does, and cite the file and line.
- Read each tool's own README, licence file and package record before writing about it, and date the read. Have a second reader check licences, versions and strong claims; on 2026-11-24 that caught 27 rows that said more than their sources did.
- Put every new rule, requirement and task through a skeptic pass for security, facts and consistency before committing it. The production pass found 34 problems that way, and a later check of the decisions found 12 more.
- Keep each PR to one topic, branch from a fresh `main`, and merge `main` into the branch rather than rebasing a pushed branch.

---

## 5. What to do next, in order

The order takes the tasks of page 09, section 7 (the first stretch), groups them by phase gate and adds the other `UNX-P0` tasks from the backlog. `UNX-DOC-01`, step 1 of section 7, needs no further work except the `UNX-D10` content rules, because all eighteen decisions were answered on 2026-11-24. `UNX-CON-01`, step 8 of section 7, is placed in stretch 1 because it is a `UNX-P0` task. Each task's "Done when" cell on page 09 defines when it is finished. Mark a task done only with a link to its evidence.

### Stretch 1: specifications and facts (`UNX-P0`)

| Order | Tasks | Result |
|---|---|---|
| 1 | `UNX-FMT-01`, `UNX-TAX-01`, `UNX-TAX-02` | Every **[K]** signature and fact on page 02 is verified or removed. The Hugging Face task list becomes a pinned data file, compared with the newest package. |
| 2 | `UNX-QA-01`, `UNX-CON-15` | A test corpus of public models (digests only, no weights in git), and a golden corpus of today's `.nxm` and `.nexus` files with byte-level expectations. |
| 3 | `UNX-DOC-02`, `UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`, `UNX-TAX-07` | The Tag Record specification with a JSON Schema under `docs/specs/` (`UNX-DOC-02`), the registry files documented under `docs/files/` (`UNX-DOC-03`), the format registry as a data file with a schema (`UNX-DOC-09`), the feature and role registries with a contract per role (`UNX-TAX-03`), and the versioning and deprecation process written into the specification (`UNX-TAX-07`). Add every new page under `docs/specs/` or `docs/files/` to the index in `docs/README.md`. |
| 4 | `UNX-CON-01`, `UNX-CON-16` | The container specification for option A with the linked-component store (`UNX-D1`), including the identity versus location split and the run-defaults record. |
| 5 | `UNX-RUN-01`, `UNX-RUN-21` | The backend protocol specification (final in P3), and an isolation feasibility spike on Windows and Linux. |
| 6 | `UNX-DOC-11`, `UNX-CON-17` | The production specification and the production records in the container. They can wait until stretch 2 is under way, because P9 starts after P3. |
| Each spec | `UNX-SEC-01` | A threat-model review recorded with each specification before code. |

**P0 exit gate:** the specifications are reviewed and merged, and every **[K]** fact a parser will rely on is verified or removed.

### Stretch 2: inspect and tag, read-only (`UNX-P1`)

Order from page 09, section 7: `UNX-DET-01`, `UNX-DET-02`, `UNX-FMT-03`, `UNX-FMT-04` (safe acquisition, sniffing, the two most common headers), then `UNX-DET-03` to `UNX-DET-07` (fingerprints, rules, records), then `UNX-API-01`, `UNX-TAX-06` and `UNX-DSK-01` (real tags in the API, desktop requirements handed over). Do the prerequisite `UNX-FMT-02` (one loader for both containers, Stage 2 of the consolidation plan) first, because page 09, section 2 says the single loader is needed before `UNX-P1`. **Gate:** the accuracy targets on page 04 are met on the corpus, fuzzing is clean, no model content is executed, and existing tests are unchanged and green.

### Stretch 3: the composite, where models are merged into one `.nxm` (`UNX-P2`)

This is the first phase in which many models are combined into one file. It covers the reader and writer for option A, the component store, the compose operations, the ledger and rollback, verified digests and signatures, sandboxed conversion of unsafe formats, verified downloads, and a lineage entry and fidelity report for every conversion. Most tasks are in page 09, sections 3.5 and 3.6 (`UNX-CON-*`, `UNX-CMP-*`). The signature and sandbox tasks are in section 3.10 (`UNX-SEC-03` to `UNX-SEC-05`, `UNX-SEC-16`), and the other P2 tasks are `UNX-FMT-12`, `UNX-DET-08`, `UNX-DET-10`, `UNX-DET-16`, `UNX-API-03`, `UNX-API-06`, `UNX-DSK-02`, `UNX-QA-09` and `UNX-QA-12`; filter the phase column of page 09 for P2. `UNX-CON-13` (compile a real text model into `.nxm`) is a prerequisite. **Gate:** a composite of three component kinds is created, grown, rolled back, verified and unpacked; today's reader opens it as page 05 says; crash-injection and negative integrity tests pass.

### After that

`UNX-P3` (isolated backends, embeddings, vision input), then `UNX-P4` speech and `UNX-P5` image generation (speech first under `UNX-D8`), `UNX-P6` video and realtime voice, `UNX-P7` native-encoding research, `UNX-P8` workflows and distribution, and `UNX-P9` model production (text after the P3 gate; image and video, then speech, under `UNX-D12`). The dependency diagram is on page 09, section 2.

### Owner items (both answered)

- [x] The locked set of content rules for generated media (`UNX-D10`), before `UNX-P4`. **Answered by the owner on 2026-11-28** ([PR #248](https://github.com/Shatoshinakamoto/nexus-engine/pull/248)): only the child-safety rule is locked; the other media rules are switchable safe defaults with legal warnings (page 09, section 4).
- [x] How much of the existing roadmap's open validation work must close first (page 09, section 5, the risk from review F-G09). Passthrough work in P1 to P5 may proceed while it is open; only `UNX-P7` waits. **Settled on 2026-12-07:** the owner's standing rule of 2026-11-28 is to take the recommended option, which is the sentence above (passthrough proceeds, only `UNX-P7` waits). The open validation work it named has since closed: the single loader (`UNX-FMT-02`) and the real text model compiled into `.nxm` (`UNX-CON-13`) are done, and the full 234-test end-to-end suite passed 234/234 on the owner's PC ([`2026-12-03_091557Z_e2e_05d9bff`](../../../HistoryTest/runs/2026-12-03_091557Z_e2e_05d9bff/RUN.md)).

---

## 6. How to get work merged

**Update on 2026-12-05 and 2026-12-07 (owner's standing rules):** new work is committed **directly to `main`**, with unstable code kept in separate opt-in files, and threads push to `main` as they go without a pull request per change. The steps below are the earlier pull-request procedure; steps 2 and 3 (the code standards and the checks) still apply to every push, and step 6's last sentence (mark the tasks on page 09 and update the totals) still applies after each push. This section is a procedure, not a list of roadmap tasks, so the master roadmap census does not count it (`scripts/master-roadmap-inventory.py`, `PLAN_SECTIONS`).

1. Branch from a fresh `main`, one task or a small group of related tasks per branch.
2. Follow the code standards in `CLAUDE.md`: a threat model, comments with `SECURITY:` tags, docs updated in the same change, and dependencies checked live.
3. Run the four checks in section 3, plus the code tests the change touches (`cargo test --workspace`, `npm run build && npm test`, the affected E2E tiers).
4. Open a PR with `.github/PULL_REQUEST_TEMPLATE.md`. List the tasks it completes and link the evidence.
5. If `main` moves, merge it into the branch and run the checks again. Never force-push a shared branch.
6. The owner merges. Then mark the tasks done on page 09 with the PR link, and update the totals (section 3, rule 5).
