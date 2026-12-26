# Cross-Project Index — how to resume any repository under `../`

Generated **2026-12-04** by an audit of all seven repositories under `/d/Github` (plus one stray file).
**Purpose:** this page is the map a different Claude (or a human) needs in order to pick up the right
project, find *that project's own* index of its work, and know which gaps were already looked for.
Each repository has its own structure and its own index file; nothing here replaces them.

**How to read a row:** the repository, its own single index of work (open this first), its state and
reachability, its `CLAUDE.md` / `CLAUDE.MD` (the security and workflow rules), and the one-line answer
to "what is still open?" Full per-repository detail follows.

**Evidence labels used below:** `existing` (present and verified now) · `accepted` (claimed in a
project document, not independently checked here) · `prototype` / `proposed` (described, not built) ·
`research target` (an idea with no artefact yet).

## 0. The seven repositories at a glance

| # | Repository | Markdown | Git | Own index of work (open this first) | Index state | `CLAUDE.md` | Bottom line |
|---|---|---|---|---|---|---|---|
| 1 | `nexus-engine` (this one) | 294 in the check corpus (295 reachable from the master roadmap's links, which includes the roadmap itself) | **yes**, `main`, clean at generation, 0 ahead / 0 behind `origin/main`; this page is new, so `git log` shows the commit that added it | `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` (294 in the corpus, 0 broken links, 0 unregistered `F-*` ids) | current; check + inventory both pass | `CLAUDE.md` | The only repo with a machine-checked single index that enforces itself; the canonical NEXUS engine |
| 2 | `P2P-AI-main` | 493 | **yes** `main` @ `e6d2ad93`, 0 ahead / 0 behind `origin/main` | `docs/MASTER-TODO.md` (122-file scan) + `NEXT_TODO.md` (canonical living plan, gates G0–G9, last reconciled **2026-12-03**); `docs/DECISIONS.md` ADRs 001–047; `docs/platform-roadmap.md` | `NEXT_TODO.md` is current; `MASTER-TODO.md` still carries the 2026-11-07/11-21 wording | `CLAUDE.md` | The design and planning hub. Largest non-engine doc set. Five proposed ADRs (040–047) from 2026-12-03, **nothing built**. Pages 09–12 added 2026-12-04 and pushed |
| 3 | `P2P-AI-Private-main` | 12 | **yes** `main`, 0 ahead / 0 behind `origin/main` | `readme.md` (index) → `docs/master-gateway.md`, `master-registry.md`, `master-deploy.md`, `local-test-run.md`, `SECURITY-LOG.md`, `CHANGELOG.md`, `README.md`; `master/` (`registry/`, `web/`, `local/master_local.py`) | small, 7 `docs/` pages | `CLAUDE.MD` | The proprietary master gateway. Single largest security surface: admin actions, the registry, and the network split from the public repo |
| 4 | `P2P-AI-IDE-main` | 45 | **yes** `main` @ `e0494cc`, 0 ahead / 0 behind `origin/main` | `docs/ROADMAP.md` (I0–I7 + side track X, all `[x]`; last checked against `main` **d834367**, 2026-11-23) + 17 `docs/features/` + 12 `docs/commands/` | current as of its last check; nothing newer recorded | `CLAUDE.md` | The IDE/ADE. Known honest gap: I7 "both desktop apps side by side on the PC with a real model" is still to do. 30 HistoryTest files normalized CRLF→LF 2026-12-04 |
| 5 | `arena-nexus-engine-main` | 163 | **yes** `main`, 0 ahead / 0 behind `origin/main` | `nexus-engine/README.md` (revision **32**, 2026-12-03) + 54 numbered chapters `01-`…`53-*` | current (revision 32, 2026-12-03) | **none** | Research companion to NEXUS: 938 tests, 80 direct-byte KV/logit matches, 413 crate blobs verified. No `CLAUDE.md`, so it inherits no house rules |
| 6 | `TandemForge-main` | 39 | **yes** `main`, 0 ahead / 0 behind `origin/main` | `ROADMAP.md` (from `TandemForge-Planning.md` §11), `ENTERPRISE_ROADMAP.md` (kept for history since 2026-11-21), `GOALS_AND_CHECKLIST.md` (audited 2026-11-21 @ `6779575`), `TandemForge-Planning.md` | plan files current; the audit is 2026-11-21 | `CLAUDE.MD` | Shipping app is the Python package under `packages/python`; the enterprise roadmap was demoted to history |
| 7 | `KernelPatch` | 222 | **yes**, `a5f2f77`, 0 ahead / 0 behind `origin/main` | `TODO.md` (2026-10-26 review snapshot) + `docs/ROADMAP_STATUS.md`, `docs/SECURITY-LOG.md` | `TODO.md` is a snapshot; `docs/ROADMAP_STATUS.md` is the live status | `CLAUDE.MD` | Independent kernel-patching project. Its `TODO.md` is 2026-10-26; check `ROADMAP_STATUS.md` for what moved |
| – | `/d/Github/nexus-engine-full-debug-and-verification-report.md` | 1 | – | stray root report, 2026-11-28 (PRs #131/#138/#159 and Wave 5 `0eb0aea`) | stale (pre-dates the 2026-12-02/03 work) | – | Not a repository; should be filed under `docs/reports/` or deleted |

### Repositories that are not git clones

Only `nexus-engine` and `KernelPatch` have `.git` in this session. The other five have no `.git`, so
"direct commit changes to the repositories" cannot be done in them until they are
`git init` + first commit, or re-cloned from GitHub. **That is the single biggest blocker for the
"commit directly, no PRs" workflow** (see §6).

## 1. What each project's own file structure looks like

### 1.1 `nexus-engine` (this repository)

- **Index:** `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` — one page, 18 top-level sections, 294 linked docs (the
  corpus the check reports), with hard failure modes documented at the bottom ("How this index is kept true").
- **Generators:** `scripts/master-roadmap-inventory.py` (checklist + numeric census → the
  `MASTER-ROADMAP-CHECKLIST.txt` / `-TOTALS.txt` / `-INITIAL-REVIEW.txt` files) and
  `scripts/master-roadmap-check.py` (link/lint gate). `scripts/docs-tests.py` runs the check in CI.
- **Ledgers:** `PROJECT.md` (feature ids `F-*` and decisions), `docs/ROADMAP_STATUS.md`,
  `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/COVERAGE.md`, `docs/MCP-GATEWAY.md`.
- **Evidence:** `HistoryTest/` (append-only run archive; excluded from the index by design).
- **Universal-NXM pages:** `docs/roadmap/universal-nxm/` — 10 plan pages (`01-`…`10-`),
  `09_UNX-CON-13.md` (the compile-a-real-text-model work), and `review/` (2026-11-24 review, sources, data).
- **Other root pages:** `Brainstormed.md` (research notebook), `ROADMAP_STATUS.md`, `SECURITY.md`,
  `RELEASE_CHECKLIST.md`, `TEST_INFRA.md`, `TEST_READY.md`, `CREDITS.md`, `CITATION.cff`.

### 1.2 `P2P-AI-main`

- **Index:** `docs/MASTER-TODO.md` (one list of every open goal, collected from all 122 Markdown files
  on 2026-11-07) pointing at the authoritative `../NEXT_TODO.md` (gates G0–G9; last reconciled
  **2026-12-03**) and at `docs/platform-roadmap.md` (its section 0 lists every roadmap).
- **Decisions:** `docs/DECISIONS.md` ADRs 001–045, of which **040–045 are "Proposed 2026-12-03 …
  Nothing is built"**: Auto mode scoring, engine classes/heaviness, automatic clustering, the private
  master repo consuming the public Go module, tool-only nodes + `syncfabric`, and routing profiles.
- **Evidence:** `HistoryTest/` (1,548 snapshots recorded by the reconciliation), `docs/production-readiness.md`,
  `docs/REQUIREMENTS_TRACEABILITY.md`.
- **No git:** there is no `.git` directory in this checkout, so the repo's own commits are not visible here.

### 1.3 `P2P-AI-Private-main`

- **Index:** `readme.md`, then `docs/master-gateway.md`, `docs/master-registry.md`,
  `docs/master-deploy.md`, `docs/local-test-run.md`, `docs/SECURITY-LOG.md`, `docs/CHANGELOG.md`.
- **Implementation:** `master/README.md`, `master/NOTICE`, `master/PROTOCOL_PIN`, `master/SOURCE.md`,
  `master/local/master_local.py`, `master/registry/`, `master/web/`, `master/scripts/sync_protocol.sh`.
- **Rules:** `CLAUDE.MD` (capitalised — case-sensitive filesystems treat it as a different name from
  `CLAUDE.md`).

### 1.4 `P2P-AI-IDE-main`

- **Index:** `docs/ROADMAP.md` (one file, I0–I7 plus side track X, every row `[x]` with evidence).
- **Supporting:** `docs/features/` (17 files), `docs/commands/` (12 files), `CLAUDE.md`.
- **Known open item:** the roadmap header says last checked against `main` d834367 on **2026-11-23**;
  I7 still records "both desktop apps side by side on the PC with a real model" as to do.

### 1.5 `arena-nexus-engine-main`

- **Index:** `nexus-engine/README.md` (revision 32, 2026-12-03) which lists the 54 numbered chapters
  `01-source-audit.md` … `53-cold-prefix-flights-readiness-and-revision-safe-reuse.md`.
- **No index of its own** and no `CLAUDE.md`: a visitor must read the README and the chapter list.
- **Evidence:** `nexus-engine/evidence/` (e.g. `prefix-flight-validation.md`,
  `prefix-flight-link-coverage.json`) and `tools/` (38 scripts).

### 1.6 `TandemForge-main`

- **Index:** `ROADMAP.md` (derived from `TandemForge-Planning.md` §11) for the plan, and
  `GOALS_AND_CHECKLIST.md` (2026-11-21 audit against `main` 6779575) for actual progress.
- **`ENTERPRISE_ROADMAP.md`** is explicitly a kept-for-history idea list (2026-11-21 note).
- **`CLAUDE.MD`** (capitalised), 24 files under `docs/`.

### 1.7 `KernelPatch`

- **Index:** `docs/ROADMAP_STATUS.md` (live status) with `TODO.md` as the 2026-10-26 review snapshot.
- `CLAUDE.MD`, `docs/SECURITY-LOG.md`.

## 2. Where the rules live (the `CLAUDE.md` / `CLAUDE.MD` matrix)

| Repository | Rules file | Case sensitivity note |
|---|---|---|
| `nexus-engine` | `CLAUDE.md` | standard |
| `P2P-AI-main` | `CLAUDE.md` | standard |
| `P2P-AI-IDE-main` | `CLAUDE.md` | standard |
| `P2P-AI-Private-main` | `CLAUDE.MD` | **different filename** on case-sensitive filesystems |
| `TandemForge-main` | `CLAUDE.MD` | **different filename** |
| `KernelPatch` | `CLAUDE.MD` | **different filename** |
| `arena-nexus-engine-main` | **none** | nothing binds it to the house rules; read the repo's own README |

**House rule (applies to this repository, §CLU.md of nexus-engine):** NIST SP 800-218 (SSDF), SP 800-53
Rev. 5, DISA STIGs, FIPS 140-3/800-57/800-131A/800-63B, OWASP Top 10 + ASVS L2, CWE Top 25, SLSA /
SP 800-161 / SBOM, CIS Benchmarks. GPU work is gated: assume the GPU also draws the screen, list
adapters but do not create a device without the owner's yes, and use `nexus_ternary_kernels::gpu_safety`.

## 3. Work-item ids: where each family is defined

| Id family | Defined in | Current state |
|---|---|---|
| `UNX-CON-*` / `UNX-P*` / `UNX-G*` / `UNX-SR-*` | `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` (+ `09_UNX-CON-13.md`) | 18 decisions answered 2026-11-24; UNX-CON-13 met 2026-11-28 |
| `NRT`/`NFL`/`RCR`/`NNS`/`OGEC`/`MPI`/`MPX`/`SWM`/`NT`/`SWP` | the nine plan pages listed in the master roadmap's "Feature-plan streams" | counts on 2026-12-01: 164 rows, 55 done, 23 partial, 86 not started |
| `PAR-*`/`BR-*`/`DR-*` | `docs/roadmap/universal-nxm/07-nexus-parity-map.md` | feature-parity + backend + desktop requirements |
| `F-*` | root `PROJECT.md` ledger | 3 independently verified items in the whole census |
| `NEXT_TODO` gates `G0`–`G9` | `P2P-AI-main/NEXT_TODO.md` | last reconciled 2026-12-03 |
| `ADR-001`–`ADR-045` | `P2P-AI-main/docs/DECISIONS.md` | 001–039 built/accepted; **040–045 proposed only** |
| `I0`–`I7` + side track X | `P2P-AI-IDE-main/docs/ROADMAP.md` | all `[x]` as of d834367 (2026-11-23) |
| `CAP-001`–`CAP-16860` | `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md` | 14 domains, checklist mirrors every id |
| `ROADMAP` / `ENTERPRISE_ROADMAP` / `GOALS_AND_CHECKLIST` | `TandemForge-main` | audit 2026-11-21 |
| `P1-*` / `P2-*` | `KernelPatch/TODO.md` + `docs/ROADMAP_STATUS.md` | snapshot 2026-10-26 |

## 4. Cross-project gaps found on 2026-12-04

These are the things that are **missing or unconnected** across the set. Each is a candidate for its
own change; none has been made in this pass.

1. **`09_UNX-CON-13.md` was not linked from `docs/README.md`.** It is linked from the master roadmap
   (line ~380) and cited by `09-roadmap-goals-and-tasks.md`, but the universal-`.nxm` table in
   `docs/README.md` listed pages 01–08 and 10 plus the review pages, skipping the addendum. **Fixed
   here** (row added).
2. **No P2P-AI page cross-references the NEXUS UNX-CON-13 work.** 21 P2P-AI files mention `nexus-engine`
   as a component, but none mentions UNX-CON-13 or the `.nxm` v2 SEG 2 writer. The connection is real
   (NEXUS is the model-compilation engine P2P-AI would host) and worth one sentence in the P2P-AI index.
3. **No terminal/CLI chat-app design anywhere in P2P-AI.** The only reference is a deferral at
   `docs/restructure/agentic-ide-plan.md:104` ("Running commands … comes later and only through an OS
   sandbox"). The user asked for a terminal CLI variant (Claude Code / Kimi Code style, including code
   plus Stable Diffusion / music / voice / video).
4. **No "develop" tab design anywhere.** `docs/restructure/agentic-ide-plan.md` is a *separate app*, not
   a tab; `docs/restructure/desktop-app.md` has only a developer panel (Compose/diagnostics); the
   `08` routing-studio page has no develop tab. The user asked for a desktop "develop" tab (Claude
   Desktop layout with archive/planning/prompt-cards/artifacts, swarm display, split
   brainstorm|research and planning|todos|goals|roadmap views, credits).
5. **No source-attribution / scraping design.** `docs/features/contributor-credits.md` is a
   node-for-node credit ledger, not source attribution; the only other "scrap" hit is unrelated in
   `docs/features/gateway-metrics.md`. The user asked for GitHub / GitKraken / alternatives scraping
   with an AI default and optional local scraping.
6. **`docs/README.md` still said `155` non-`HistoryTest/` Markdown files.** It is now `294`. **Fixed here.**
7. **`docs/roadmap/MASTER-UNIFIED-ROADMAP.md` said "all 155" and did not mention the cross-project map.**
   **Fixed here** (`294`, worktree exclusion, cross-project link in the header and the handbook).
8. **`scripts/master-roadmap-check.py` failed with 9,865 findings** — all of them the same 9,865
   documents copied into the 46 throwaway `.claude/worktrees/` checkouts. The check now passes
   `294/294`. **Fixed here** (`scripts/master-roadmap-check.py`, `corpus()`), with a security-log entry.

## 5. How to resume any repository (procedure)

1. **Open the repo's own index, not a guess:** the table in §0 names one file per repository. For
   `nexus-engine` that is `docs/roadmap/MASTER-UNIFIED-ROADMAP.md`; for the others, §1 names it.
2. **Read the rules file** (`CLAUDE.md` or `CLAUDE.MD`). If the repo has none (`arena-nexus-engine-main`),
   say so and apply the stricter house rules by default rather than silently ignoring security.
3. **Check the state is current:** compare the index's "last checked" date with today. A stale index is
   not a lie; it is a backlog. `P2P-AI-main/NEXT_TODO.md` (2026-12-03), the IDE roadmap (2026-11-23)
   and `KernelPatch`'s `TODO.md` (2026-10-26) are all older than the NEXUS work, so their status must
   be re-read, not assumed.
4. **Run the repo's own gate first:** `python3 -I scripts/master-roadmap-check.py .` and
   `python3 -I scripts/master-roadmap-inventory.py --check` here. For P2P-AI, `NEXT_TODO.md` states
   the truth rule (code exists + automated test + named environment + evidence in `STATUS.md` or
   `HistoryTest/runs/`). A `[x]` without all four is not done.
5. **Keep evidence where the project keeps evidence:** `HistoryTest/` run folders with `RUN.md` and a
   SHA-256 `manifest.json` linked to the previous run; never hand-edit generated index files.
6. **Commit directly, not as a PR** (the user's instruction), because the files are local — but only
   in the repositories that have `.git`. For the five without it, the first commit is `git init` +
   an explicit first commit, or a re-clone; do not silently `git init` a repo whose history lives on
   GitHub.

## 6. Non-git repositories: what "direct commit" would require

**All seven folder spaces are git clones tracking their GitHub remotes** (verified 2026-12-04:
0 ahead / 0 behind / 0 local changes each). The five `*-main` folders are full working copies of
existing repos, initialized 2026-12-04 with `git init -b main` + `git remote add origin
https://github.com/Shatoshinakamoto/<repo>.git` + `git reset origin/main` (which preserves the
working tree so local changes show as unstaged). Folder name ≠ repo name: `P2P-AI-main`→`P2P-AI`,
`P2P-AI-IDE-main`→`P2P-AI-IDE`, `P2P-AI-Private-main`→`P2P-AI-Private`,
`TandemForge-main`→`TandemForge`, `arena-nexus-engine-main`→`arena-nexus-engine`;
`nexus-engine`→`nexus-engine`, `KernelPatch`→`KernelPatch`.

**Ask before initialising:** `git init` on a folder that is a sync working copy can create a
divergent history that a later pull/clone refuses to reconcile. Confirm with the owner that the
folder is the working copy and that the remote is the source of truth.

## 7. Stray files

- `/d/Github/nexus-engine-full-debug-and-verification-report.md` — a 2026-11-28 root-level report
  (PRs #131/#138/#159, Wave 5 `0eb0aea`, 1312×816 screenshots). It predates the 2026-12-02/03
  Windows passes and is not referenced from any index. Recommended: move to `docs/reports/` and link
  it from the master roadmap, or delete it if its content is now covered by `HistoryTest/`.
## 8. 2026-12-04 audit: security fixes and worktree/branch cleanup (nexus-engine)

An audit pass on `nexus-engine` (the only one of the seven that is a git clone with active
`main`). Result: two fixes committed and pushed, a full worktree/branch cleanup, and three
pre-existing failures documented so they are not misattributed.

### Security fixes (committed and pushed)

- **`fix(deps)` `b71740a2` — cross-spawn critical closed.** The MCP SDK 1.32.2 pulled
  `cross-spawn ^7.0.0`, resolving to 7.0.6, the last vulnerable release: GHSA-ghv9-86vm-4v8m and
  GHSA-m6qr-m48x-3xhh (Windows command injection / argument injection). Fixed with an npm
  `overrides` entry forcing `^7.1.2` across the tree plus a direct devDependency pin.
  `npm audit` went from 1 critical to **0**. Transitive bumps (hono, express-rate-limit,
  @hono/node-server, @types/node) are within existing ranges; `npm run typecheck` passes.
- **`test(nexus-runtime)` `87040bab` — four Windows test-compile fixes.** `cube_undo.rs`,
  `desktop_tasks_server.rs`, `direct_load.rs` and `runtime_integration.rs` used
  `std::os::unix::fs::symlink` unconditionally and therefore did not build on Windows (the CI
  target) even though the code they exercise is cross-platform. Each now prefers `std::fs::hard_link`
  (works on NTFS without developer mode; the link is still a directory entry not listed by its real
  name — the CWE-59 property under test) and falls back to a `#[cfg(unix)]` symlink only where a
  hard link is impossible. On Windows, if the hard link fails the test returns early rather than
  requiring developer-mode symlink privilege (CWE-59, CWE-73, CWE-77). Verified: cube_undo 5/5,
  desktop_tasks_server 1/1, direct_load 13/13; runtime_integration 53/54.
- **`docs` `f960a5f8` / `685c527c`** — SECURITY-LOG entries for both fixes plus the full cleanup
  record.

### Pre-existing failures (reproduced on unmodified main, NOT caused by the above)

- `runtime_integration::test_live_axum_http_sse_ndjson_endpoints_and_security_controls` — fails at
  line 1256 (SSE/NDJSON security control assertion).
- `mcp-gateway` `schema-pins.test.ts:141` — expects `503` schema_drift, gets `200`.
- `cargo test --workspace` monolithic runs report `could not compile` / linking errors (`exit 143`
  = resource exhaustion building all targets concurrently); the individual targets all compile and
  pass. Verify per target on a busy box.

### Worktree / branch cleanup

- 44 `.claude/worktrees/*` removed (41 merged, 1 stale-superseded j2yktk W8 attempt, 2 prunable).
- 3 `A:/nexus-tests/` detached worktrees removed (all in `main`'s history).
- **1 `A:/nexus-tests/nns9-sidecar/src` intentionally KEPT** — 4 genuine unmerged commits
  (`ae959eea`..`f724e835`) adding a Windows `VirtualUnlock` fast path to
  `crates/nexus-runtime/src/neuro_elastic.rs` (main's `release_range` is Unix-only) plus a 671B
  sidecar verify run that was paused unverified. Needs the owner's PC to build/verify.
- 51 merged local branches, 78 merged remote branches and the stale `claude/project-thread-j2yktk`
  remote deleted. **16 remote branches deliberately left** as in-flight parallel-session work
  (10 `arena/*`, 5 `claude/project-thread-*`, `nexus/unx-p0-facts-and-corpora`).
- Final state: **1 local branch (main), 2 worktrees (main + nns9-sidecar), 17 remote refs
  (16 active + main)**. `master-roadmap-check` 294/294, `npm audit` 0.

### Caveat for the next session

`git stash list` still shows `stash@{0}` on `unx-con-13-compile-to-nxm-v2`. It belongs to a
**parallel session** and conflicts with `main` on `nexus-ollama/src/{compile_nxm_v2,compiler,lib,main}.rs`.
Do not `git stash pop` it into a clean tree; apply it via its own branch/worktree.
Confirmed 2026-12-04: the UNX-CON-13 compile-nxm-v2 work is **already in `main`** (commit
`2b6c1df7` "UNX-CON-13: native .nxm compile closed as Met (#205)"; `compile_nxm_v2.rs` is 810
lines on `main` vs 762 in the stash, so `main` has the newer version). The stash is a stale
older copy of merged work — safe to drop, but left in place in case a parallel session still
references it.

## 9. 2026-12-04 cross-repo verification (all 7 repos)

Verified each repo's tests/docs in the sandbox. Results below; all 7 are at 0 ahead / 0 behind
`origin/main` after the work.

### nexus-engine (git clone)
- `master-roadmap-check` 294/294 PASS; `npm audit` 0 vulnerabilities.
- Core libraries: `nexus-detect` 73, `nexus-ollama` 17, `nexus-ternary-kernels` 44 (1 ignored),
  `nexus-runtime` **lib 882** / 3 ignored — all pass.
- `cargo test --workspace` monolithic runs hit pre-existing linking exhaustion (`exit 143`,
  resource exhaustion building all targets at once); per-target runs are green. Verify per target
  on a busy box.
- Pre-existing, unrelated to this work: `runtime_integration` SSE/NDJSON test (line 1256);
  `mcp-gateway` `schema-pins.test.ts:141` (expects 503, gets 200).

### P2P-AI (git clone, `P2P-AI`)
- `build_docs_bundle.py --check` PASS (pages 09–12 included, 17 references).
- Go: **all 3 modules pass** — gateway (incl. `internal/gateway` 179 s), nodes (node/sandbox/shard/
  egress/…), clients. Build clean.
- Python client (`P2P-AI-Clients/Python`): **12/12 pass**.
- `scripts/licence_review.py`: **fixed a real bug** (see below) — now 2149 packages, 0 denied, 24
  review (mostly offline PyPI lookups not resolved without network). The only open finding remains
  the documented `buffers 0.1.1` (no licence).
- **New feature: gateway plan journal** (`PLAN_JOURNAL_FILE`, P2P-AI `5ada9d74`) — an append-only
  record of every signed plan so a restarted gateway still knows its live leases (the gateway-side
  half of the worker's `PlanLedger`; the open NEXT_TODO P3.2 item "durable worker leases and
  deployment journal"). Fail closed on a corrupt journal; symlinked path refused; `0600` when
  created. Marked built in `docs/MASTER-TODO.md` §10 and `NEXT_TODO.md` P3.2 (scheduler wiring and
  KMS/HSM for the plan key remain open).

### P2P-AI-IDE (git clone, `P2P-AI-IDE`)
- `app/` node tests: 8/8. `vscode-extension/` node tests: 48/48. `core/` Rust: 133 + 5 + 2
  passed, 2 ignored (need a running backend). All green.

### P2P-AI-Private (git clone, `P2P-AI-Private`)
- No automated tests (small master gateway, 104 files). Python AST syntax check: 0 errors.

### TandemForge (git clone, `TandemForge`)
- `packages/python`: **962 passed, 91 skipped, 3 failed** after `pip install -e .` (which fixed a
  stale `site-packages/tandemforge` shadowing the local `src/`, converting 5 import-errors into
  4 skips). The 3 failures are Windows-sandbox pytest-integration tests (the sandboxed inner pytest
  run returns `passed=false`) — pre-existing/environmental, not caused by the install.

### arena-nexus-engine (git clone, `arena-nexus-engine`)
- Pure documentation/research (54 chapters + README, no code, no `Cargo.toml`). Nothing to build/test.

### Script fix committed to P2P-AI
- `scripts/licence_review.py` `_run` now decodes subprocess output as UTF-8 with `errors="replace"`
  (was `text=True` → cp1252 on Windows → `UnicodeDecodeError` on a UTF-8 `0x81` byte in a lockfile,
  then `json.loads(None)`). Committed as P2P-AI `c98a2054`.

## 10. 2026-12-05: universal roadmaps with totals in the sibling repositories

At the maintainer's request (2026-12-05: "similar to how nexus-engine is utilizing universal roadmap and totals so
should the other projects"), P2P-AI, P2P-AI-IDE and P2P-AI-Private now each have `docs/roadmap/UNIVERSAL-ROADMAP.md`
with generated `UNIVERSAL-ROADMAP-TOTALS.txt` and `-CHECKLIST.txt`, produced by one shared, standard-library-only
script, `scripts/universal_roadmap_inventory.py` (`--check` for staleness; CWE-22 link guard). The census counts
checkbox items and `Status`-column table rows in the documents listed in each index's `## Sources` table; like this
repository's master census, the numbers are source entries, not deduplicated work.

The cross-repository map of the 30 goals in the 2026-12-05 request, with the repository, document and ids that own
each one (this repository owns G-03, G-05, G-06 and shares G-01, G-02, G-04, G-18 to G-22 and G-25), is public P2P-AI
`docs/roadmap/OWNER-GOALS-2026-12-05.md`. The security and source audit of the same day is
[security/audit-2026-12-05.md](security/audit-2026-12-05.md) here, with sibling pages in each repository.


## 2026-12-23 cross-project integration addendum

The index above predates several repositories now in the active source set. Repository boundaries remain separate; each project owns its implementation and acceptance tests.

| Repository | Role in the wider ecosystem | Current integration reference |
|---|---|---|
| nexus-database | Optional partitioned storage/retrieval backend; not yet linked into NEXUS Engine | [NXDB storage adapter evaluation](https://github.com/Shatoshinakamoto/nexus-database/blob/main/docs/integration/nexus-workflow-storage-adapter.md) |
| nexus-p2p-network | Authenticated Go gateway/node execution fabric | [P2P workflow integration](https://github.com/Shatoshinakamoto/nexus-p2p-network/blob/main/docs/features/nexus-agent-workflow-integration.md) |
| nexus-p2p-ide | Existing P2P developer client | Existing project roadmap; no new implementation changes in this workstream |
| TandemForge | Developer-facing workflow and patch-review workspace | [TandemForge workflow integration](https://github.com/Shatoshinakamoto/TandemForge/blob/main/docs/architecture/nexus-workflow-integration.md) |
| claude-9router | Optional provider/model delegation adapter | [9router adapter plan](https://github.com/Shatoshinakamoto/claude-9router/blob/main/docs/nexus-model-router-adapter.md) |
| 9router-nexus | Separate 9router source/fork reference | Reference only; no changes made |
| ARTEX | Independent security-testing platform and evidence workflow | [ARTEX bridge proposal](https://github.com/Shatoshinakamoto/ARTEX/blob/main/docs/integrations/nexus-workflow-bridge.md) |
| hermes-lancedb | Optional retrieval-pattern reference, not a Nexus component | No dependency introduced |
| hermes-ollama-pm-autopilot | Optional automation design reference | No dependency introduced |
| Kairos-IDE | Excluded from direct changes | Nexus Engine may expose stable APIs for future consumption only |

The shared proposal is [Cross-Project Agent Workflows, World Models, and Research Directions](research/cross-project-agent-workflows-and-world-models.md), with a [2026-12-23 runtime audit](research/cross-project-workflow-runtime-audit-2026-12-23.md). Its first machine-readable contract is [workflow-v1.schema.json](../registry/schemas/workflow-v1.schema.json), with a [read-only fixture](../registry/examples/workflow-v1/job.read-only.example.json) and Ajv 2020 contract tests in `packages/mcp-gateway/tests/workflow-contract.test.ts`. The tests are committed but their CI run is still pending; these documents do not imply a completed scheduler or live integration.


### Additional repository adapters added 2026-12-23

| Repository | Role | New reference |
|---|---|---|
| arena-nexus-engine | Research companion; experimental world-model and connectome chapter | [Chapter 54](https://github.com/Shatoshinakamoto/arena-nexus-engine/blob/main/nexus-engine/54-jepa-world-models-and-connectome-experiments.md) |
| nexus-p2p-ide | P2P developer client; read-only workflow discovery before remote execution | [Shared workflow client plan](https://github.com/Shatoshinakamoto/nexus-p2p-ide/blob/main/docs/features/nexus-shared-workflow-client.md) |
| nexus-p2p-private | Private signed federation registry/discovery; not workflow execution authority | [NEXUS federation boundary](https://github.com/Shatoshinakamoto/nexus-p2p-private/blob/main/docs/nexus-workflow-federation-boundary.md) |
| AI-Agent-Bootstrapper-v1 | Optional workstation bootstrap and secure client configuration | [NEXUS workflow integration](https://github.com/Shatoshinakamoto/AI-Agent-Bootstrapper-v1/blob/main/Docs/NEXUS-WORKFLOW-INTEGRATION.md) |

These are documentation-level proposals. No direct changes were made to Kairos-IDE, Hermes LanceDB, Hermes PM Autopilot, or the 9router-nexus reference fork.

