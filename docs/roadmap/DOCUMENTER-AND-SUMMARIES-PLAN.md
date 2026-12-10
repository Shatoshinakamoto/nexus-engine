# Documenter, summaries and roadmap view plan (`DOC-*`)

**Asked by:** the project owner, 2026-12-07 (project thread "Build native documenter and project summaries").
**Status of this file:** plan plus what was built on 2026-12-07. A status cell is this plan author's claim; "verified"
needs the done-when text to run on a real build.

## 1. What the owner asked for

Go over the `docs/` and `docs/project-memory/` layout used in every repository of this project, say how it could
help other people's projects today, and build it into NEXUS Engine so any user can turn it on for their own
projects: a built-in **documenter**, built-in **summaries** (never covered before), **project-memory** export and
import, and all of it working hand in hand with the universal goals, tasks and roadmaps and the NEXUS display of
them (Develop tab plan/board, Coordinator panel).

## 2. Review of the six repositories (2026-12-07)

Counted with `find docs -name '*.md'`, `ls docs/<kind>` and `ls HistoryTest/runs` on each `main` the same day.

| Repository | Markdown pages | features | commands | configuration | files | roadmap | HistoryTest runs | README index / CHANGELOG / SECURITY-LOG | project-memory |
|---|---|---|---|---|---|---|---|---|---|
| nexus-engine | 363 | 77 | 66 | 13 | 25 | 27 | 1,420 | yes / yes / yes | yes (public, redacted) |
| P2P-AI | 488 | 158 | 111 | 31 | 43 | 4 | 1,649 | yes / yes / yes | yes (public, redacted) |
| P2P-AI-IDE | 99 | 22 | 14 | 1 | 6 | 4 | 203 | yes / yes / yes | yes (public, redacted) |
| P2P-AI-Private | 65 | 4 | 2 | 0 | 2 | 3 | 15 | yes / yes / yes | yes (private, full) |
| TandemForge | 76 | 0 | 0 | 0 | 0 | 0 | 0 | no / no (root CHANGELOG) / yes | yes (private, full) |
| arena-nexus-engine | 48 | 0 | 0 | 0 | 0 | 0 | 0 | no / no / no | yes (private, full) |

What the layout is: a `docs/README.md` index (one line per page), a Keep-a-Changelog `CHANGELOG.md` (dated, newest
first, each entry linking its test evidence), a `SECURITY-LOG.md` with a fixed seven-field entry template, one page
per feature (eight fixed sections), command, configuration file and supporting file, `docs/roadmap/` plan files with
id tables (`XXX-n | what | done when | status`) rolled up by census scripts into totals, an owner goal map
(G-01..G-30) pointing each goal at its owning repo and ids, an append-only `HistoryTest/` archive with a hashed,
chained manifest per run, and `docs/project-memory/` (standing rules with the owner's own words, project
instructions, one memory note per topic, SHA-256 manifest `nexus-project-memory/v1`, redacted when public).

### 2a. How it helps other people's projects today

1. **A newcomer (person or model) can find anything in one hop.** The index plus fixed page kinds means "how is X
   configured" is always `docs/configuration/<file>.md`. In nexus-engine a model reads one index page instead of
   363 pages to find its way.
2. **Every claim has evidence.** A changelog line links a `HistoryTest/runs/...` folder with the exact command,
   environment and hashed output, so "done" can be checked later. That is what lets a roadmap row say done honestly.
3. **Security decisions are not lost.** The security log keeps the why (CWE, control, verification) next to the what,
   which is what audits (NIST SSDF PO.3, RV.2; SP 800-53 AU-6, CM-3) ask for.
4. **Plans are countable.** Id tables with a status column give totals (P2P-AI: 917 entries, 55.7% done on
   2026-12-05) and make overlap between threads visible.
5. **Project memory travels.** A new model, a new thread or another project learns the owner's rules and the
   project's history from `docs/project-memory/` instead of asking again.
6. **Uneven use shows the gap.** Two of six repos (TandemForge, arena-nexus-engine) have almost none of the layout,
   because it is kept by hand and by prompting. A built-in documenter that scaffolds, checks and drafts would make the
   layout the default rather than a habit.

What did not exist anywhere: summaries (project, run, changelog, thread digests) and a native, language-independent
documenter. Everything else exists as Python scripts tied to these repositories (`scripts/history_test.py`,
`scripts/sync_project_memory.py`, `scripts/master-roadmap-inventory.py`, `scripts/universal_roadmap_inventory.py`),
or as NEXUS code for one part (`coord.rs` memory export, Develop board).

## 3. Design

One new core module, `claude-rust/core/src/docs_kit.rs`, with no new dependencies, reused by the CLI
(`nexus-develop docs ...`), the desktop bridge (`docs.get` / `docs.act`) and the Develop tab. Native core is always
present; writing to a project's files and model-written summaries are opt-in.

```mermaid
flowchart LR
  R[Project folder] -->|bounded read| S[docs_kit scan]
  S --> C[check: layout findings DK-C01..C08]
  S --> M[summaries: project, changelog, runs, roadmap]
  G[git log / diff, fixed argv] --> D[drafts: changelog, page stubs, security-log draft]
  D -->|person: write| R
  S --> RM[roadmap census + ids + goal map]
  RM --> UI[Develop › Docs panel / board items]
  PM[docs/project-memory/] -->|verify manifest| V[memory verify, CWF-13 import]
```

Rules that keep it safe: read-only by default; it never overwrites a file (new files only, plus regions between
`<!-- nexus-docs:... -->` markers and a dated section inserted at the top of the changelog); every path is checked
to stay inside the project folder with no symlink hops (CWE-22, CWE-59); file, count and size caps (CWE-400);
git runs with a fixed argument list and a validated revision (CWE-78, CWE-88); text from documents is treated as
data and cleaned of control and bidi characters before display (CWE-117, CVE-2021-42574 style); writes are
person-only in the bridge and need `--write` on the CLI (NIST AC-3, AC-6).

## 4. Tasks

| Id | Task | Done when | Status |
|---|---|---|---|
| `DOC-0` | This plan and the six-repo review. | Plan committed and registered in the roadmap census. | done 2026-12-07 |
| `DOC-1` | Core scan and layout check: required files, page kinds, index links, feature sections, changelog order, security-log fields, HistoryTest links, undocumented scripts (findings DK-C01..C09). | Unit tests on a temp project; run on all six repos with findings listed. | done 2026-12-07: unit tests; six-repo run (findings in section 6) |
| `DOC-2` | Scaffold (create the layout for a new project, never overwrite) and index refresh between markers. | Scaffold twice gives the same files; a hand-written file is never touched. | done 2026-12-07: idempotent scaffold and index tests |
| `DOC-3` | Documenter drafts from changes: a dated changelog section from `git log`/`diff`, stub pages for new scripts and config files, a security-log draft when security-relevant paths change. | Test repo with commits gives the expected drafts; `--write` only adds. | done 2026-12-07: git fixture test (stubs, security draft, insert-only) |
| `DOC-4` | Run digest from `HistoryTest/INDEX.csv` (verdict and area counts, latest failures, window). | Counts match a hand count on a fixture and on P2P-AI. | done 2026-12-07: fixture test; run on nexus-engine and P2P-AI |
| `DOC-5` | Summaries: project summary (what it is, docs coverage, roadmap totals, recent changes, runs, open findings) and changelog digest, as Markdown and JSON, extractive (no model). | Golden tests; run on nexus-engine. | done 2026-12-07: summary test; run on all six repos |
| `DOC-6` | Native roadmap census (checkbox items and status tables, same rules as `universal_roadmap_inventory.py`), task ids and goal-map rows. | Same totals as the Python script on P2P-AI. | done 2026-12-07: totals identical to the Python census on P2P-AI, P2P-AI-IDE, P2P-AI-Private |
| `DOC-7` | Project-memory folder verify (`nexus-project-memory/v1`: hash every file, flag unlisted files, symlinks, bad names, caps), used by CWF-13 import. | Verify passes on all six repos' copies and fails on a tampered copy. | done 2026-12-07: passes on all six copies (48 files each), tamper test fails as expected |
| `DOC-8` | `nexus-develop docs` (`check`, `scaffold`, `index`, `changes`, `summary`, `runs`, `roadmap`, `memory-verify`). | CLI e2e on a temp project. | done 2026-12-07: CLI test |
| `DOC-9` | Per-project documenter settings (person-only) and `portable_settings` (schema `nexus-docs-settings/1`) for nexus-settings/1 bundles. | Round trip test; settings thread includes it. | done 2026-12-07: store, validation and portable form here; the settings thread's bundles carry `projects[].documenter` (test `documenter_settings_travel_and_are_checked_on_import` passes, [run](../../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md)) |
| `DOC-10` | Desktop: bridge `docs.get` (read-only) / `docs.act` (person-only writes) and a Develop › Docs panel (summary, findings, roadmap totals and ids, latest runs, buttons for scaffold/index/drafts). | Preview click-through; PC window in the DEV-11 slot. | done 2026-12-07: bridge + panel, preview click-through 17/17 ([run](../../HistoryTest/runs/2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6/RUN.md)); real Windows window passed in the DEV-11 PC pass (`HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a*`); its note on "Verify project memory" without the folder fixed ([run](../../HistoryTest/runs/2026-12-07_114935Z_claude-rust_c68e3bf/RUN.md)) |
| `DOC-11` | Roadmap ids to board: import open roadmap rows as Develop board items (kind `roadmap`, id kept) so the plan view and queue show them. | Import of a plan file adds its open rows once (idempotent). | done 2026-12-07: "Add to plan" in the Docs panel adds a goal/roadmap board item once per id (preview click-through) |
| `DOC-12` | Model-written summaries (opt-in extra): send the extractive digest to a chosen local model or connection and show the result labelled as model text. | Real local model run archived. | done 2026-12-07: `docs summary --model-prompt`, `docs.get.modelPrompt`, Docs button "Ask a model for an overview" (chat titled model-written); Gemma 4 E2B on the native runtime wrote a 121-word overview with every number right and one mislabelled run verdict ([run](../../HistoryTest/runs/2026-12-07_071305Z_docs-model-overview_01fb43b/RUN.md)) |
| `DOC-13` | Thread summary from the coordinator store for CWF-12 (read-only helper). | Unit test with 10 status changes. | done 2026-12-07: `docs_kit::thread_summary` + `nexus-develop docs threads`; test folds 10 status changes into one line per thread |
| `DOC-14` | Optional extra (owner 2026-12-07 "start all optional extras"): `DK-C09` reports numbered script families once (`verify-*-requirements.py`) and a command page naming the pattern covers them. | Fewer reports on nexus-engine; family test. | done 2026-12-07: 108 -> 13 reports on nexus-engine; `script_families_and_change_areas` test ([run](../../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md)) |
| `DOC-15` | Optional extra: changelog drafts from `docs changes` gain an "Areas" list (files per code area: added/changed/removed), so the draft says where the work happened, not only git status. | Draft test shows the areas. | done 2026-12-07: `change_areas`, draft test ([run](../../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md)) |

Ownership: CWF-12 digest and the coord side of CWF-13 import stay with the "Build coordinator workflows into NEXUS"
thread; the nexus-settings/1 bundle stays with "Add project settings export and share codes" (it adds
`projects[].documenter` from `DOC-9`). This plan does not edit `coord.rs`, `settings_*.rs` or `develop.rs`.

## 5. Security summary

Threats: a hostile repository (huge files, symlinks out of the folder, crafted paths in links or manifests,
control/bidi characters, prompt-injection text in docs fed to a model), a model steering writes, and command
injection through a git revision. Controls are listed in section 3 and in `docs/features/documenter.md`.
Following these standards does not by itself make a project compliant; formal compliance needs an assessment.

## 6. Results of the first build (2026-12-07)

Evidence: [`2026-12-07_050623Z_claude-rust-docs-kit_4e89154`](../../HistoryTest/runs/2026-12-07_050623Z_claude-rust-docs-kit_4e89154/RUN.md) (suite 276 passed), [`2026-12-07_050638Z_docs-kit-six-repos_4e89154`](../../HistoryTest/runs/2026-12-07_050638Z_docs-kit-six-repos_4e89154/RUN.md) (six repos, 15/15).

`nexus-develop docs check` on each repository's `main` (cloud, debug build; each run under half a second):

| Repository | Findings | Errors | By id |
|---|---|---|---|
| nexus-engine | 147 | 0 | C03 3, C05 5, C06 7, C07 26, C09 106 |
| P2P-AI | 119 | 0 | C03 6, C05 83, C06 1, C07 11, C08 5, C09 13 |
| P2P-AI-IDE | 12 | 0 | C03 1, C05 3, C07 8 |
| P2P-AI-Private | 3 | 0 | C02 1, C05 1, C07 1 |
| TandemForge | 34 | 2 | C01 2, C02 4, C07 1, C08 14, C09 13 |
| arena-nexus-engine | 8 | 3 | C01 3, C02 4, C09 1 |

- `docs roadmap --totals` gives the same ten totals as `scripts/universal_roadmap_inventory.py` on P2P-AI (917
  entries, 515 done after regenerating its stale totals file), P2P-AI-IDE and P2P-AI-Private.
- `docs memory-verify` passes on all six `docs/project-memory/` copies (48 files each).
- A first version reported prose such as `2026-11-28_13...` and project-memory notes as broken run links; the
  check now matches full run ids only and skips `docs/project-memory/` (notes name runs of other repositories).
- The findings are reported, not fixed, in this change: fixing other threads' pages is left to their owners.

## 7. PC checks for the later full pass

PC runs are paused (owner, 2026-12-07); one full local pass on the owner's PC will cover everything. Checks this plan
needs there:

- `DOC-10`: in the real desktop window, Develop › Quality › Docs: attach a repository folder, switch the documenter
  on, run "Set up layout" (dry run), "Refresh index", "Draft changelog", "Verify project memory", "Add to plan".
- `DOC-12`: press "Ask a model for an overview" with a local model loaded; the chat titled "Docs · Project summary
  (model-written)" opens and answers (CPU only, no GPU without the owner's yes).
- Send the run folder to this thread's successor or the coordinator.
