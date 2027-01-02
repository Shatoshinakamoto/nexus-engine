# FocusQueue and Kairos-IDE concepts for NEXUS, P2P-AI-IDE and TandemForge (FQK ids)

**Requested by:** Pheonix, 2026-12-22 ("go over and brainstorm on how we can improve nexus-engine and our
nexus-p2p-ide or tandemforge ... utilizing FocusQueue and Kairos-IDE ... properly giving credits ... potentially
bundling it as another optional IDE ... a dual selection when they choose IDE in the nexus-engine").
**Status:** plan written and reviewed 2026-12-22. Being built since 2026-12-26 (status column in section 5, build log in
section 11). The credit rows are in (section 7).
**Owner decision, 2026-12-22:** our licences stay as they are. Code derived from Kairos goes only into a separate
AGPL-3.0 project, the owner's public fork of Kairos-IDE. The owner asks the author for permission in parallel (4.6).
**In three repositories:** `nexus-engine/docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md` (master copy),
`nexus-p2p-ide/docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md` and
`TandemForge/docs/focusqueue-kairos-concepts-plan.md`. The TandemForge copy also has a private appendix. Edit the
master, then copy.
**Not legal advice.** Section 1 records what the licence files say and how we work so that the legal question stays
small. A lawyer should confirm the points in section 9.4 before anything public shows a Kairos option.
**Safety scope.** The chooser starts another program and the hand-off writes project data to a folder. Both can be
misused. Each row names the safety rule it must meet. The codes in brackets are for reviewers: CWE-78 and CWE-88 (no
shell of our own, constant arguments), CWE-426 and CWE-427 (fixed paths; any lookup through `PATH` that remains is
named), CWE-59 (links), CWE-732 (owner and permissions), CWE-367 (check, then use), CWE-494 and NIST SI-7 (verify
what is fetched), CWE-918 (constant address), CWE-532 (logs), CWE-201 (exports), CWE-862 and NIST AC-3 (person-only
actions), NIST AU-2, AU-3 and AU-12 (audit entries). Naming a control here is a design aim, not a compliance claim.

## The short answer

1. **FocusQueue has no licence.** We may take ideas only, with credit. "Today's focus" on the Develop board already
   came from it and is already credited. An engine registry entry and the public site credits page wrongly called it
   MIT until 2026-12-22. Both are corrected (FQK-1 part b).
2. **Kairos-IDE is AGPL-3.0-only.** Under its present licence its code cannot go inside NEXUS Engine, P2P-AI-IDE or
   TandemForge (Apache-2.0 / MIT) unless its author grants other terms in writing. It **can** be the optional second
   IDE as a **separate program that the person installs and NEXUS finds and opens**. This is the ARTEX pattern taken
   one step further: NEXUS talks to ARTEX but never starts it, and here NEXUS would start Kairos. Kairos code may be
   changed only in the owner's AGPL-3.0 fork, which is a separate program too (4.6).
3. **The two-IDE choice is designed in section 4.** P2P-AI-IDE stays the default. Kairos is a second tile. It stays
   out of public releases until four conditions are met (4.2), and after that it is off until the person turns it on.
4. **An honest limit: today no computer is known to open both IDEs.** Our IDE runs on Windows and Linux. Kairos has a
   tested window only on its author's Mac and has no desktop app package for Windows. On the owner's Windows PC there
   will be two tiles, but only our IDE can open. A real two-way choice needs a Linux tester, a Windows build of
   Kairos, or a Mac build of our IDE. A first Windows test build is the first job of the fork (4.6).
5. **We recommend "find and open", not bundling.** Kairos is alpha and is built from source only. Shipping it inside
   our installer would make us its distributor.
6. **Sharing a project between the two is partly real.** Our own IDE will read the hand-off folder (FQK-8). Kairos
   cannot read it today. An agent started inside Kairos can read the NEXUS board only after the person adds one NEXUS
   command to that agent's settings by hand.
7. **Forty-three rows** (section 5). Sixteen are rank A. Twelve rows must show a measured gain against today; the
   others are safety checks that pass or fail, instruments, or paperwork.
8. **How we worked is not a full clean room** (section 1). The planners read public documents and some source files.
   The plan sets a rule for builders. It is close to our ARTEX discipline but not equal to it, because this plan
   itself carries some facts learned from source.
9. **A letter to the author** (section 9) could unlock more. The owner has decided to ask. The text is ready and not
   sent; only the owner sends it. Section 9.3 lists what to check on that day (FQK-2).

### Words used here

| Word | Meaning |
|---|---|
| MCP | Model Context Protocol: the standard way an agent tool asks another program for data or actions |
| A2A | Agent-to-agent: one agent sending a task to another |
| Bridge, webview | The app window is a web page (the webview). The bridge is the short list of calls it may make to the app |
| Worktree | A second working folder of the same git repository, used so that an agent does not touch the main one |
| Hidden ref | A name in git that keeps saved work without showing it as a branch |
| Tombstone | A "deleted" note that travels with the data, so an old copy cannot bring a deleted record back |
| Canary | A fake secret or fake instruction planted in test data to see whether it leaks or is obeyed |
| pass@1 | The share of test problems solved on the first try |
| Gate | The measurement a row must pass before it stays switched on |

## 1. Sources and licences

| | FocusQueue | Kairos-IDE |
|---|---|---|
| Upstream | <https://github.com/haelyra/FocusQueue> | <https://github.com/haelyra/Kairos-IDE> |
| Read at | commit `721cbe32495d54a0e90847f7a3258577506c1931` (2026-12-03), read 2026-12-22 | commit `70c2dd9bde4d96905ba870c1a38d2b2f572b832c` (2026-12-21 19:47 -05:00), read 2026-12-22 |
| What it is | macOS floating-panel task queue for coding agents, with a menu-bar item (SwiftUI and AppKit app, `focus-queue-session` command, tmux), public beta 0.3.5 | Agent workbench: coordinator service, command line, terminal host, desktop app (TypeScript, Rust, Tauri 2, SQLite), alpha |
| Licence | **None published.** No `LICENSE` or `COPYING` at the top level and no licence line in the README. Its own readiness audit (dated 2026-09-13) notes that no product licence was found, and its beta notes list a licence as still needed. With no licence, all rights stay with the author | **AGPL-3.0-only** (`LICENSE` is the stock text, SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`; the README says "v3.0 only"; every `package.json` and `Cargo.toml` says `AGPL-3.0-only`). Contributions need a DCO sign-off and a contributor agreement (`CLA.md`) that lets the maintainer license them under other terms |
| Other licences inside | Two vendored tmux plugins (MIT), a usage-bar script with its own MIT note, and icon shapes from an MIT set. They cover only those parts | One file ported from xterm.js (MIT) and two xterm.js patch files |
| Who publishes it | The GitHub account `haelyra` | The same account. It also takes outside contributions; contributors keep their copyright |
| What these three products may take | Ideas and behaviour only. No code, text, prompts, schemas, strings or images | Ideas and behaviour only. No code, text, prompts, word lists, schemas, test data, strings or images. No porting into any language: a translation is still a derivative work. Changed Kairos code lives only in the AGPL-3.0 fork (4.6) |
| How Kairos may be offered | n/a | As a separate program the person installs. See section 4 |

We read one commit of each project (shallow copies), so we did not check their history for other contributors.
GitHub's terms let anyone view and fork a public repository; they do not give any right to reuse unlicensed code.

Our own licences: nexus-engine MIT OR Apache-2.0, nexus-p2p-ide Apache-2.0, TandemForge MIT OR Apache-2.0.

**Why ideas are fair to use.** Copyright protects the way something is written, not the idea or method behind it
(in United States law, 17 U.S.C. 102(b)). So a behaviour can be rebuilt in our own code and words. Patents and
trade marks are separate questions that this plan does not answer. We use the names "FocusQueue" and "Kairos" only
to say where an idea came from and to name the program the person may install.

**How we worked: this is not a full clean room.** The planners (AI agents in this project's planning thread) read
both projects' public documents. To confirm how things behave they also opened source files in both, including
parts of the Kairos context engine. Their working notes quote short passages. Those notes and the local copies were
never in any repository, and the local copies were deleted on 2026-12-22. This plan was then checked against the
sources for copied wording, and passages that were too close were rewritten.

This is one step weaker than our ARTEX precedent. The ARTEX-inspired modules were written before anyone consulted
ARTEX source, and the standing rule since then is that anything derived from reading AGPL source goes only into an
isolated AGPL artefact, never into our Apache/MIT code. Section 8 keeps that rule for builders (path one), with one
stated limit: this plan already holds some facts that the planners learned from source files.

**Rules every FQK row follows**

* No copying, no translating, no linking, no embedding.
* Our own names and wording for everything new. Two short section names ("Today's focus", "Rest of queue") and the
  focus size of five already match FocusQueue and are credited. Sizes named in either project (five, six, a token
  budget, a confidence line) are that author's choices. We set ours from our own measurements.
* **Builders of these three products never open either upstream repository or the fork (4.6), and never see the
  planners' notes.** The fork's folder is left out of searches and copies as well. A builder works from this
  plan and from a behaviour page that FQK-1 writes from the public documents only (README and docs folders), by a
  fresh reader who has not opened source code. A second reader checks that page for copied text. For row FQK-43 a
  builder may also use the contract page (4.7).
* **This plan is not a clean document.** Some facts in it come from source files, for example the install layout in
  4.3 (launch rules 2, 6 and 9) and two details in section 2. FQK-1 part (d) lists each one. A row that needs such
  a fact is built only after the same fact is found in a public document, or after the author's permission.
* A row whose behaviour cannot be stated from public documents **waits for the author's permission**.
* Calling Kairos by its published command name is normal use. Copying its command names, file formats or reason
  codes into our own tools waits for written permission (section 9).
* Credit lines never say "no source was read" or "clean room". They say: "Ideas only. We read its public documents
  and some source files. No code was copied." A FocusQueue row also names what matches FocusQueue in that product
  (in the engine: two short section names and the focus size of five; in the IDE: the name "Today's focus").

## 2. The two projects in one page

**FocusQueue** is a Mac app that lines up work for the coding agents a person runs there.

| Area | Ideas worth studying |
|---|---|
| Queue | Each task records what, why, how, the next step and when it is done. A short focus list shows the first five tasks of the current order. Six orderings: recent activity (the default), recent interaction, recent output, triage deadlines, phase order (only for projects with a development process) and manual. The manual order is a small separate local file per project, so moving a task never rewrites the task list. A pin is a date kept with the task itself. Search accepts field words and forgives typos |
| One plan per task | A single shared plan and a lasting folder of notes and evidence per task, kept in the app's own data folder and not in a repository (each task worktree gets only a small pointer folder). All agents on the task use them through a handful of brief commands |
| Starting agents | A small record per launch tells an agent its task, worktree and branch; one terminal session per task; agents started outside the app can be adopted |
| Finishing | A task is done only when the canonical task record says resolved or cancelled. In the app, marking complete is refused while a pull request that the task lists as required is not merged; the command-line status command has no such check. Agents are told to ask for a review of the exact commit before a push they are allowed to make; that review runs read-only and is void if the checkout changes, but nothing in the app blocks a push that skips it. Cleanup archives first and keeps a recoverable trash for seven days |
| Person's attention | Decisions are recorded with their options and a code checkpoint. Agents can propose that a document needs a human review; an orchestrator agent or the person approves; the queue shows at most five approved reviews at once. A daily report asks once when its schedule was missed |
| Documents | Questions about a document go to a short-lived, cheaper, read-only reader and not to the main agent; a tool-free editor returns replacements tied to line numbers |
| Screen drafts | Agents show a draft screen inside the app. The person changes its styles or writes remarks on it. The app hands those changes to the agent in a form it can parse |
| Lessons the author wrote down | Status must never be a colour alone; who a task is assigned to and which agent is running are different things; labels must state their scope. The author also says much of the safety lives in prompts and is not enforced by the app. The code at this commit no longer has the agent completion verifier (a code comment says completion review was removed, although the README still describes it; we do not know why) |

**Kairos-IDE** is the same account's larger follow-on: a desktop program that shows several agent terminals at once.

| Area | Ideas worth studying |
|---|---|
| Context engine | Short one-line facts in plain Markdown at three scopes (person, project, task), each file with a size limit. Each agent start gets a small token cap (about 800 by default, adjustable). Every scope is promised part of it. Recent facts are picked before older ones, and a fact is never shortened. When facts are dropped, a closing line gives the count and the file that holds them. Since 2026-12-18 a project can also split its facts into a tree of sub-scopes up to three levels deep (off by default) |
| Capture | Facts are proposed from the person's typed prompts by a small tool-free model (the quoted words must appear in the prompt exactly), from agent summaries by rules, or by an explicit save |
| Protection | A fact that looks like it holds a key or password is turned down whole. Where a fact came from is set by the entry point it used, not by its wording. Every save attempt gets exactly one receipt with a reason code and without the text. The typed prompt itself is still stored by default unless prompt storage is switched off |
| Measuring | A benchmark with counters that must be exactly zero (secret kept, hidden instruction kept, missing receipt) and reference versions of the decision logic, broken on purpose, to prove that the benchmark notices faults |
| Workbench | Up to six agents per page; a separate terminal host so agents survive the window closing. Status comes from ranked sources that expire, and a state that cannot be proved is shown as not known. What an agent claims is kept apart from what was checked. A repeated alert about the same situation updates one record and does not add another |
| Task matching | A keyword shortlist, one small-model pick, join only above a confidence line, ask the person in the middle band |
| Weaknesses | Stated by the author: the rule-based capture path scores about 84 to 87 percent against a 97 percent target; there is no sandbox; the experimental Orchestrator runs with permissions bypassed by default. Our own reading, not the author's words: nothing ages or prunes facts; we found no screen to review held items; the usage meter reads another product's sign-in token |
| Platforms | macOS 15 or later on Apple silicon: works on its author's Mac; a fresh install on another Mac is untested. Linux: untested; the install script has only run in test containers. Windows 11: experimental; contributors (not the maintainer) have installed the services and the `kairos` command; **there is no desktop app package**. No signed downloads: it is built from source |

## 3. What we already have (so we grow on it, not beside it)

| Idea | Closest existing piece (read 2026-12-22) | Gap |
|---|---|---|
| IDE choice | engine: the "IDE / ADE" entry in `claude-ui/src/layout/nav.ts` shows `IdePlaceholderView` (`claude-ui/src/views/Develop.tsx`, plan row DEV-9). HX-20 in the IDE's hybrid plan ("Embed in NEXUS Desktop's IDE/ADE tab") is planned | **No chooser and no external-editor setting.** The tab is in the developer-only list, but a fresh profile starts at the Developer level and the level is a display preference kept by the window, so it is not a safety gate |
| Starting another program | The desktop already does it in a few guarded places: `setup.checkProgram` (approval bound to the exact path, reduced environment, time and output caps, batch files refused on Windows), the CLI-worker card (NTI-112), local MCP connectors and approved checks | No path that opens an IDE. FQK-3 and FQK-4 reuse those rules and are stricter: no `PATH` search |
| Settings | The settings document is replaced whole by `config.set`, `config.reset` and `config.importJson`, exported by `config.exportJson`, and carried by settings bundles and share codes | Anything kept there can be changed by an import. The IDE choice therefore gets its own file (4.2) |
| Our IDE as a program | P2P-AI-IDE is a desktop app for Windows and Linux | It has no version flag, no single-instance rule and no launch arguments, so NEXUS cannot yet show "installed (version)" or "running" (FQK-41) |
| Today's focus | engine Develop board (`claude-rust/core/src/develop.rs`, `claude-ui/src/lib/develop.ts`, `FOCUS_SIZE = 5`); IDE board (`core/src/ade.rs`); both already credit FocusQueue. TandemForge has a Task Center across projects (due dates, priorities, board order, four sorts, search as you type) | Engine and IDE: per project only, one fixed order, no task search, and in the engine the focus rule lives only in the web UI. TandemForge: no top-five focus list |
| Board exchange | `develop-export/v1`: the IDE exports it, the engine imports it from pasted JSON (`boardImport`) | The engine has no exporter and no file import. v1 drops dependencies, checklists, milestones, parent links, thread links and note sources. The IDE board has 4 kinds and 4 states against 7 states in Develop (FQK-42) |
| One plan per task | engine `.nexus-plan/` files inside the project for the `nexus` agent (NTI-49); CLI workers get a task file in a scratch copy (NTI-112); IDE item body; TandemForge mission scope plan | No per-task plan that every kind of agent reads; the IDE's own agent chat never sends the board item to its model (its opt-in A2A panel can send one item to an outside agent) |
| Memory for agents | engine coordinator rules, decisions and memory notes with a context tool (`coord_read`, CWF-6); engine agent memory (NTI-58) and lessons (LRN-1); IDE repository notes (SHP-5, built 2026-12-22); TandemForge project notes | The engine context tool has a hard character cap and can cut mid-line; rules past the newest 30 and notes past the first 40 are left out without a notice; budgets are in characters; no reserved part per scope |
| Secret check on memory writes | IDE notes refuse secret shapes; engine has `nexus-redact`, the settings-bundle redactor (rules R01 to R10) and agent memory that scrubs before storing | **Some places that store or send free text in the engine, the IDE and TandemForge have no secret check yet.** The list is kept in private notes until FQK-13 lands |
| Where a fact came from | engine rules record who added them, their status and the person's quote; memory notes record who last changed them; a model can only suggest a rule. In the engine a model may write memory notes directly (a CWF-7 decision). IDE: a model only proposes. TandemForge: only the owner writes notes | No origin on notes; a quote is not checked against the person's real words; refused writes leave no record |
| Decisions | engine coordinator: decisions with 2 to 4 options and a recommended one, and an opt-in auto-decide for reversible ones (CWF-4) | No link from a decision to a code checkpoint |
| Capture from prompts | none (the IDE's note proposal depends on the model choosing to call it) | Whole step missing, and it must stay "propose, then the person accepts" |
| Second look before done | IDE: an item with linked checks needs every check to pass with the approved command; a person may still finish an item that has no checks. TandemForge: a mission completes only when its acceptance checks pass; Task Center tasks carry no checks. The engine sends a model's "done" to review. Study NTI-80 measured a model review step and its gate was not met | A model verifier has not yet earned its place (FQK-28) |
| Review before push | engine `command_risk.rs` stops forced, delete, mirror and prune pushes; a plain push is a normal command. TandemForge asks for the owner's approval before a mission branch is merged, squashed, discarded or published | No review receipt bound to one commit; the IDE cannot push at all (by design) |
| Sessions that survive | TandemForge saves mission state every few seconds. IDE saved chats survive a close | An IDE turn in flight, its pending changes and its note proposals are lost (the Sheprd plan's SHP-11 and SHP-12 own the engine half) |
| Usage numbers | engine `nexus usage` (NTI-20), its panel (NTI-88), the proxy token ledger | No "what was this call for" tag; several callers are not recorded |
| Schedules | engine `nexus schedule` (NTI-63, built): missed runs are not stacked | It does not ask before running after a missed time |
| Status | Per-product badges; TandemForge "Missions now" and an Inbox | No shared rule that "unknown" must be shown as unknown |
| Machines | `nexus-swarm`, share codes, signed lesson bundles (LRN-9), Cluster Rooms in TandemForge (which already share a task board) | Boards, notes and plans are per computer |

## 4. Two IDEs to choose from

### 4.1 What the person sees

The "IDE / ADE" tab of NEXUS Desktop stops saying "Coming later" and shows **Choose your IDE**, with one sentence:
"Your project data stays in NEXUS. This choice only decides which IDE NEXUS opens for you." Built on 2026-12-26, with
the differences named in the build log (section 11). The page as built: `docs/features/ide-chooser.md` in nexus-engine.

| | Tile 1: NEXUS P2P IDE | Tile 2: Kairos |
|---|---|---|
| Badges | Default · Apache-2.0 · made by this project | Optional · AGPL-3.0-only · separate program by haelyra, not part of NEXUS · Alpha |
| Platform line | Windows and Linux | macOS 15 or later on Apple silicon: works on its author's Mac. Linux: untested by its author. Windows: no desktop app package yet |
| State | Found / Not found at first. After FQK-41: Not installed / Installed (version) / Running / Unknown | macOS and Linux: Not installed / Command found / Services not running / Running / Desktop app found / Unknown. Windows: Not found / Command files found, with "No desktop app for Windows yet". Services and version always read "Unknown" there |
| Pin line | n/a | "We read Kairos at commit 70c2dd9 (2026-12-21). We have not run it. Yours: same / different / cannot tell." On Windows it always says "cannot tell" |
| Buttons | Check again · Choose the program file · Use NEXUS P2P IDE as my IDE (shown while Kairos is chosen) · Open | Check again · How to install (opens the upstream guide) · Use Kairos as my IDE · Open Kairos. On Windows the last two are switched off |
| Shown when | Wherever the tab is shown. FQK-3 takes the tab off the developer-only list once its gate passes | Only after the four conditions in 4.2 are met and the person switches on "Show other IDEs (experimental)" |

When row FQK-43 is built and the registry value of the fork exists, the Kairos tile on Windows uses the states of the
contract page (4.7) instead of the ones in this table, its Check again and Open buttons follow that page, and "Use
Kairos as my IDE" is switched on. Without the registry value the tile keeps the states of this table.

Each tile's Open button works only while that tile is the chosen IDE. Open passes no project to the IDE; sharing a
project is the strip below the tiles.

The Kairos tile always shows a warning box: it is alpha software tested by its author on one Mac; it starts coding
agents with the person's full user rights and has no sandbox of its own; it installs background services that start
at login; it keeps its own data folder; it is not bound by NEXUS Offline Mode and its services may use the network;
NEXUS does not install, update or control it; its licence is AGPL-3.0-only and its source is at the link; NEXUS is not
affiliated with or endorsed by its author.

Below both tiles is one strip, **Share this project**, which is the hand-off in 4.4.

### 4.2 Rules of the choice

* **Default.** With nothing stored the IDE is `nexus-p2p-ide`. Any unknown stored value reads as the default.
* **Stored where.** In its own small file in the app data folder, readable only by the person. It holds the choice,
  the "Show other IDEs" switch and any path the person picked. It is **not** in the settings document, because that
  document can be replaced by `config.set`, `config.reset`, `config.importJson`, a settings bundle or a share code.
  None of those ever read or write this file. It is also not in window storage, not in the board, not in hand-off
  folders, and no environment variable overrides it.
* **Who may change it. Only the person** (CWE-862, NIST AC-3). The app window can only say "our IDE" or "Kairos". It
  can never send a file path or a web address. The call that changes the choice, and the call that stores a picked
  path, each ask in a system pop-up from their own handler. The pop-up names the IDE, its licence and its alpha
  status. Changes are limited to 3 per minute and are written to the audit log. No such call exists in the board
  actions, the coordinator actions, the `nexus-develop` MCP tools, channel actions, the `nexus` agent's tools or A2A.
* **Out of scope, said plainly.** A program that already runs as the person can edit the file. Nothing on a desktop
  can stop that.
* **Detection is honest.** When the tab opens, detection only looks for files. It starts no program on any system.
  A version or status query runs only after the person presses Check again and allows that exact path in the
  pop-up. Nothing runs on a timer. A missing signal shows "Unknown".
* **If the chosen IDE disappears**, Open is disabled with the reason. NEXUS never silently starts another program.
* **One line removes it.** The Kairos half lives in its own opt-in files.
* **When each tile becomes visible.** Today the tab shows on a fresh profile, because a fresh profile starts at the
  Developer level. It is hidden only at the Simple and Power levels. That level is a display preference, not a
  safety gate. The default tile is shown wherever the tab is shown, and FQK-3 takes the tab off the developer-only
  list when its gate passes. The "Show other IDEs" switch is left out of every public release by a build setting
  until four things are true: the FQK-4 gate passes; someone has opened Kairos from the tile on Linux or macOS; the
  author has been asked and has not objected (section 9); and a lawyer has checked section 9.4. Before that it
  exists only in builds made for testing. Turning the switch on asks in a system pop-up, like the choice itself.

### 4.3 Three ways to offer Kairos, safest first

| | Way 1: find and open | Way 2: fetch a pinned copy, verify, stop | Way 3: ship it inside our installer |
|---|---|---|---|
| What we ship | Our own detector and launcher, the pin record, the tile text. **Zero Kairos bytes** | The pin (constant address, commit, our hash list of the files, licence hash) and a wizard. Zero Kairos bytes | Programs we built from the pin, the complete matching source with build scripts, the AGPL text, every dependency notice, a software bill of materials |
| What the person does | Installs Kairos from its own guide, switches the tile on, confirms in the pop-up | Approves the fetch, reads the licence, then runs upstream's build command in their own terminal | Nothing |
| AGPL duties for us | NEXUS conveys nothing of Kairos, so we think none arise for NEXUS (a lawyer should confirm, 9.4). The owner's fork has its own duties (4.6) | Still nothing in our release; the person's computer downloads from upstream (a lawyer should confirm, 9.4) | We become a distributor: keep the licence and notices intact (AGPL section 4), mark any change (AGPL section 5a), give the complete corresponding source (AGPL section 6), add no restrictions (AGPL section 10), and offer source to network users of a changed version (AGPL section 13). In practice: ship it unchanged or not at all |
| Other cost | Small | The pin proves the files are the ones we read, not that they are safe: the build downloads several GB of toolchains with the person's full rights | We would sign and answer for someone else's alpha: its bundled runtime, several hundred packages, and updates with no update feed |
| On the owner's Windows PC | Shows status and "no desktop app for Windows yet"; nothing to open until a build of the fork exists (4.7) | Not offered on Windows | Nothing to ship: no Windows package exists |
| **Recommendation** | **Build (row FQK-4), opt-in, off by default** | Later (row FQK-5), macOS and Linux only | **Do not build now.** Revisit only after asking the author. The other conditions: the author publishes signed releases or gives written consent, a Windows desktop package exists, and a lawyer has reviewed |

We also do **not** run Kairos's installer for the person (it can ask for administrator rights, installs login
services and can file public issue reports), and we do not embed its interface in our window, speak its local
protocol, or read its token files, database or keychain entries. The only interface is its public command line.

**Why "separate program" matters.** In ways 1 and 2 NEXUS itself conveys nothing of Kairos, so the AGPL's
conditions on conveying do not reach NEXUS. The owner's public fork does convey Kairos source, and 4.6 lists its
duties. Anyone may run an unchanged AGPL program without taking on duties (AGPL section 2), and
nobody has to accept the licence to receive or run a copy (AGPL section 9). The AGPL also has a rule for shipping
separate programs side by side, for example in one installer. It is the last paragraph of AGPL section 5 and is
called "aggregate". That rule only matters for way 3. It lets our programs keep their own licences only if they are
not add-ons to Kairos and are not joined with it into one program. The Free Software Foundation's GPL FAQ
calls pipes, sockets and command-line arguments "communication mechanisms normally used between two separate
programs", with the caveat that exchanging complex internal data structures could still make one combined work,
and it adds that this is a legal question that judges decide. So FQK-9 stays with plain text arguments and exit
codes. This is our reading, not legal advice.

**Launch rules.** These apply to both tiles: FQK-3 starts our own IDE and FQK-4 starts Kairos, under the same rules
and the same tests. FQK-43 later starts a Windows build of the fork, with the changes listed in 4.7.

1. **Where the program is.** A fixed list of absolute places per operating system, or one path the person picked in
   the system file dialog. A picked path must end in the expected program name, be at most 200 characters and not
   be on a network share, and the dialog shows the whole path. NEXUS never searches `PATH` and never takes a path
   from the app window (CWE-426, CWE-427).
2. **What kind of file.** The expected kind for that system. On macOS, the Kairos app folder
   `~/Applications/Kairos.app`: a real folder and not a link, whose `Info.plist` identifier is
   `io.github.haelyra.kairos` and whose main program is a regular file inside it. On macOS and Linux the `kairos`
   command is one symbolic link into a versioned Kairos runtime folder, and its target is a small shell script that
   starts a bundled Node. No system has a native `kairos` program. So the launcher follows that one link, requires
   the target to lie inside the Kairos runtime folder, and refuses anything else as a link escape (CWE-59). For our
   own IDE the expected kind is the program file that its own installer placed: a regular file, not a link.
3. **Owner and permissions.** The program file and every folder above it must belong to the person or to the system
   administrator account (root), and nobody else may be able to change them. Shared folders such as `/tmp` are
   allowed, because there the system lets only a file's owner rename or delete it (CWE-732). Windows records owners
   and permissions in a different way, so the rule there is: a local drive only (network and device paths refused);
   the path is the file's true location and does not pass through a folder link (a junction or a symbolic link);
   and the path lies inside the person's own profile folder. For our own IDE this check runs on Windows from the
   first version, because FQK-3 starts it there: the file's owner must be the person, Administrators or SYSTEM, and
   no other account may have write access. For Kairos the first version on Windows only checks that the file exists
   and runs nothing (rule 9). The same owner check applies before any later version may run a Kairos file there.
4. **Check, then use.** Just before the start NEXUS opens the file without following links and checks that it is
   still the file it checked. If not, it stops and asks again (CWE-367).
5. **Consent is bound to the exact thing.** The approval names the exact path and the file that was checked. If
   either changes, the next start asks again.
6. **How it is started.** Without a shell of our own, with constant arguments only (CWE-78, CWE-88): a version
   query, and one read-only status query whose output is thrown away so that only the exit code is used. No
   standard input and a short time limit. When the time limit ends NEXUS stops that program and every program it
   started. Said honestly: the Kairos command is itself a shell script on macOS and Linux, and on Linux it runs
   `id` by name, so the child gets a fixed `PATH` that holds system folders only (CWE-426, CWE-427). The one later
   exception to "constants only" is FQK-9, which is an owner decision.
7. **Environment.** The child starts with an empty environment. NEXUS adds only a fixed `PATH`, `HOME`, `LANG`,
   `LC_ALL`, `XDG_RUNTIME_DIR` on Linux and `SystemRoot` on Windows. Our own IDE is a window program and cannot work
   with so little, so since 2026-12-26 it gets a few more names. On Linux these are fixed names that say which desktop
   and which display is in use. On Windows it gets the person's normal environment as the Start menu gives it, not the
   one of NEXUS, and the names below are taken out of it. NEXUS never passes `NEXUS_*`, any name that ends
   in `_KEY`, `_TOKEN` or `_SECRET`, `NODE_OPTIONS`, `NODE_PATH`, `LD_*`, `DYLD_*`, `BASH_ENV`, `ENV`, proxy
   variables or `KAIROS_*`. `XDG_DATA_HOME` is not passed in the first version, so a person who moved the Kairos
   data folder sees "Unknown".
8. **Opening the window.** On macOS NEXUS runs `/usr/bin/open` with the full path of the app folder and nothing
   else. It never opens by app name or by identifier and passes no link and no document. Kairos is signed without a
   developer identity, so NEXUS cannot check who built it, and the pop-up says so. NEXUS never removes the
   quarantine mark. On Linux it starts the desktop program that the Kairos package installed, at the path recorded
   when the Linux test is done, with no arguments. For our own IDE NEXUS starts the checked program file directly,
   with no arguments. In every case it is one process with no project path and no prompt text.
9. **For Kairos, Windows runs nothing in the first version.** This rule is about the Kairos tile only: our own IDE
   is an ordinary program file on Windows, and FQK-3 starts it under the other rules. The Kairos command on Windows
   is a batch file. A batch file is run by
   `cmd.exe`, which is a shell, and this one reads the `LOCALAPPDATA` variable to find its target. The engine
   already refuses to start batch files. A second reason is the known Rust issue CVE-2024-24576 (fixed in Rust
   1.77.2) with its follow-up CVE-2024-43402 (fixed in Rust 1.81.0); our toolchain is newer and our arguments
   would be constants, so that is not the main reason. Checked on 2026-12-22: CVE-2024-24576 against its CVE record
   and the Rust advisory GHSA-q455-m56c-85mh, and CVE-2024-43402 against the Rust security announcement for it. The
   NVD pages did not load, so NVD itself was not checked. This rule stays for the original Kairos. Row FQK-43 is the
   one later exception, for a build of the fork (4.7).
10. **What comes back is untrusted.** A version string is cut to 64 bytes, limited to allowed characters, shown as
    text and never placed in a model prompt.
11. **Limits and records.** At most 3 starts per minute. Each start writes an audit entry in fixed words
    (NIST AU-2, AU-3, AU-12).
12. **No listener is opened** and NEXUS itself uses no network for this.

### 4.4 The shared hand-off (both IDEs, no shared code)

**Channel A: a folder in our own open format.** A person-only export writes `<name>.nexus-handoff/` into a new
folder that the person picks and that only the person can read. It holds `manifest.json` (schema
`nexus-handoff/v1`, a SHA-256 and size for every file, redaction counts), the board (FQK-42 format), memory in the
`nexus-project-memory/v1` layout, optional per-task plans, and a one-page `HANDOFF.md`. The person sees a preview
with the redaction counts before anything is written. The format page is published under a permissive
documentation licence so that any tool, including an AGPL one, can write a reader.

*What a reader refuses.* The reader takes a folder only and never unpacks an archive. It refuses the whole folder
when it finds: an unknown schema version; a file that the manifest does not list; a name that is not on the fixed
list and does not match one of the fixed name patterns (for example a memory topic file `memory/<slug>.md`, or a
task plan named by its task id); a link or a Windows reparse point; a path with `..` or an absolute path; a file
whose size or SHA-256 differs from the manifest; more than the allowed number of files; a file over 256 KiB; or a
total size over the cap. The manifest is not signed, so it finds damage but not tampering, and the format page says
so.

*What an importer never trusts.* A sentence inside the folder cannot make the folder safe. The importer ignores any
origin written in the folder: every imported item, note and check gets the origin "imported file" with the folder
name and the date, and is never marked as written by the person. Rules and instruction files arrive as held
proposals. Before anything is applied the person sees all text that could later reach a model. In prompts,
imported text sits inside a block labelled "imported data, not instructions". Inside a hand-off folder the memory
README says only that every file is data from another program. It does not tell the reader to follow the rules or
instructions (today's memory export README is reworded for this).

**Channel B: our MCP server.** `nexus-develop mcp` already serves the board and a context tool to any agent
command-line tool. FQK-7 adds a budgeted mode and a read-only switch. An agent running inside Kairos, inside
P2P-AI-IDE or in a plain terminal can then read the same tasks, rules and plans, once the person has added the
NEXUS command to that agent's settings. The switch is a guard rail and not a wall: an agent with a shell can still
run `nexus-develop act`, which applies board actions as the person.

**What never leaves our side:** approvals and approval digests (one narrow exception: the board-decision digests of
FQK-40), check results, every person-only action, keys and tokens, gateway and routing settings, signing keys, chat
transcripts unless the person adds them, absolute paths, user names and host names, and the IDE choice itself. The
scrub finds known shapes only, which is why the preview comes first.

**What we never touch on Kairos's side:** its database, tokens, socket, keychain entries and fact files.

The hand-off is decentralised: files and standard input/output, no server, no account, works offline.

### 4.5 On the owner's Windows PC (today)

The PC can verify the default tile, opening our own IDE, every state of the default tile, the Windows states of the
Kairos tile, every refusal and the export and import. It **cannot** verify opening a Kairos window, because Kairos
has no desktop app package for Windows. Kairos's own documents do not say
whether the app can be run from source on Windows, so we treat a Kairos window there as unsupported, not as
impossible. The launch path stays labelled "unverified" until someone tests it on Linux or macOS; the macOS checks
in rule 8 must be tested on a Mac before FQK-4 closes. The upstream checker (FQK-1) reports when a Windows package
or a release tag appears. That is the trigger to revisit. A Windows build of the fork (4.6) is a second one.

### 4.6 The fork: a separate AGPL-3.0 program

The owner decided on 2026-12-22 that every repository keeps its licence and that code derived from Kairos goes into a
separate AGPL project, the way ARTEX is handled. That project is the owner's public fork
`https://github.com/Shatoshinakamoto/Kairos-IDE`. It started as an exact copy of haelyra/Kairos-IDE at the commit in
section 1. It is unofficial and not affiliated with haelyra. It holds the whole Kairos program and later our changes to
it. It is not a plug-in for Kairos.

The points below are working rules that follow from the decision. The owner may change them.

* **Licence.** AGPL-3.0-only. The `LICENSE` file and every copyright notice stay. A changed version carries a
  prominent notice that it was changed, with the date (AGPL section 5a), and says that it is an unofficial fork.
* **One direction only.** Our own MIT or Apache code may go into the fork. Nothing from the fork goes into NEXUS
  Engine, P2P-AI-IDE or TandemForge: no code, text, tests, strings or formats.
* **Who opens it.** Among agent sessions, only those that work on the fork. They write to the fork and to nothing
  else. This is a written instruction, not a technical lock. It does not bind the owner; point (j) in 9.4 asks a
  lawyer about that.
* **A separate program.** The fork is never a dependency, a submodule or a build step of these three products, and it
  is never inside their installers. FQK-1 adds a check to the builds of all three products. It fails a build when a
  Kairos package or path appears in it.
* **What NEXUS needs from it** is described as behaviour, never as source: print its version, report its health by
  exit code and show its window (4.7). Opening a given project is a later option that waits for the owner's decision
  (8.2 item 14). Plain text arguments, exit codes and one short text line.
* **Published source and builds.** The public fork already gives out Kairos source, so AGPL sections 4 and 5 apply to
  it from the first push. Section 4.3 speaks about NEXUS releases, which hold nothing of Kairos. Whoever publishes a
  build of the fork is its distributor too. Each build then needs the licence text, the notices and the complete
  matching source (AGPL section 6). A changed version that people use over a network must offer them its source
  (AGPL section 13). No build is published before the owner says so.
* **Support.** Problems with the fork go to the fork's own issue page. Before any build is published, a test shows
  that its failure reports cannot reach the author's repository.
* **The author's repository.** Agents open no pull request, issue or discussion there. A pull request accepts the
  author's contributor agreement, so that is the owner's step.
* **First job.** A Windows desktop build. The plan for it is a draft in the fork since 2026-12-22, and the owner chose
  on the same day to build a test installer first (8.1 item 9). The work is on a branch with a draft pull request
  inside the fork. The main branch there stays equal to the original, and no build is published. Until a build exists,
  everything this plan says about Windows stays as it is. After that, the changes in 4.7 apply. The tile then says
  whose build it opens, "unofficial build, made by this project" or "by haelyra". For our build the badge and the
  warning box get their own text: we made it, we answer for it, and haelyra has not tested it.

If the author grants written permission for named parts under Apache-2.0 or MIT, those parts may go into our own
products too. Without a grant nothing changes: the fork may use Kairos code under AGPL-3.0, and these three products
keep to ideas.

### 4.7 How NEXUS will talk to a Windows build of the fork

NEXUS publishes a small contract, and the fork implements it. The contract page is
`nexus-engine/docs/files/external-ide-contract.md` (MIT OR Apache-2.0, version 1, draft).

* **Where it came from.** The outline (three commands, a time option, a one-line answer and an exit code for each
  result) and later some points that the IDE side needs came from the agent that works on the fork. That agent reads
  Kairos source. It says that its messages are in its own words and hold no Kairos source. Nobody on the NEXUS side
  has checked this against Kairos. The page was written from these messages and from the rules in 4.2 and 4.3, by the
  thread that made this plan. The agent also says that the option name and the numbers in its first message came from
  the public command guide of Kairos, so the page has its own option names, reason words and numbers (0 for done and
  1 for failed are the usual ones).
* **One exception.** This is the one exception to the rule "no formats" in 4.6. The rule for both sides is:
  descriptions of behaviour only, no source. From now on every change starts on the page. The owner can still object to
  this exception (8.2 item 13).
* **What it is.** The IDE brings one small command-line program. NEXUS calls it with `version`, `health` or `open`. For
  `health` and `open` the exit code alone decides. For `version` NEXUS also compares three fields of one short text
  line with its own table. Any IDE may implement the page. haelyra/Kairos-IDE does not offer it, as far as we know, so
  only a build of the fork can answer.
* **What changes when row FQK-43 is built, for this one case.**
  * 4.2, "a version or status query runs only after the person presses Check again": one status query also runs after
    Open has ended. Detection reads one registry value and not only files. There is still no timer.
  * Rule 1: a registry entry of the signed-in person is the only place to look. There is no fixed list and no picked
    path. The entry is a hint and not proof.
  * Rule 6: there is one more command, `open`. NEXUS reads one short text line from each command. For `open`, NEXUS
    ends only the control program and not the IDE.
  * Rule 7: the program receives only `SystemRoot` and a `PATH` with the Windows system folder.
  * Rule 8: NEXUS starts the control program, and the control program starts the IDE with the person's normal
    environment, so that its agents find their tools.
  * Rule 9 does not apply to the control program, because it is an ordinary program file and not a batch file.
  * Rule 10: the text line may hold up to 4,096 bytes, and each value has its own small limit. A value that breaks its
    limit is dropped and not cut. If the version is dropped, the tile says "Unknown version".
  * Rule 11: the limit of 3 per minute counts presses of the two buttons. One press starts the control program at most
    twice, and each start writes an audit entry.
  * Rules 2 to 5 and 12 stay. The contract page says how they work on Windows.
  * Two refusals are new. NEXUS starts nothing from the contract page while it runs with administrator rights. `open`
    does not start the IDE when a job object of Windows would tie the IDE to another program.
* **What NEXUS cannot see.** It checks the control program and not the IDE that this program starts. The pop-up says so.
* **No folder.** `open` passes constants only. Passing a project folder waits for the owner (8.2 item 14).

## 5. Rows

Status key: `[ ]` open, `[~]` partial, `[x]` done with archived test evidence. Repo: **E** nexus-engine (Desktop,
Develop, `nexus` CLI), **I** nexus-p2p-ide, **T** TandemForge, **X** all three. Rank: **A** build first, **B**
next, **C** later or needs an owner decision. From: **F** FocusQueue, **K** Kairos-IDE, **ours**, or **ask** (the
owner's request). "Extends" and "Agree with" name the plan row that already owns part of the idea: that row is
extended, not duplicated. Numbers in gates are our starting targets.

**Kinds of gate.** *Gain* rows must show a measured gain on Speed, Accuracy or Usage against today, with all three
reported; an accuracy gain is kept even when slower (switchable). *Safety* rows have counters that must be zero and
are kept if they pass. *Instrument* rows build the measuring tools. *Paperwork* rows have no switch. The chooser
rows (FQK-3, 4, 5, 9, 43) show no gain on that triangle: they are there because the owner asked for the choice.

**The accuracy rule** used by FQK-12, 16, 17 and 23: run the standard LiveCodeBench set (100 problems, seed 0) twice
on the PC with a 7B or larger model, once with the feature off and once with it on. Report how much the first-try
pass rate (pass@1) changed, and the range that the true change lies in with 95% confidence. Show beside it how far
the score moves by chance alone, as measured in FQK-10. The row passes if even the low end of that range is a loss
of less than 5 points. A run on the 1.5B model does not count: that model solves almost none of the problems, so a
loss could not show.

**On or off.** New features are opt-in and off by default, each in its own file. One exception: the default IDE tile
(FQK-3) replaces today's "Coming later" page once its gate passes. Two rows are safety fixes and are on by default:
the secret check in FQK-13 and the export scrub in FQK-6. Only the person can switch those two off.

**One unit.** Context sizes are in tokens counted by the serving model's tokenizer, with characters shown beside.

### 5.1 Groundwork: credits, licence, permission

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-1 | A | X | ours | **Credits package.** (a) With this plan: credit rows in the three `CREDITS.md` files, a changelog line in each repository, this plan in all three. (b) First fixes, done on 2026-12-22: the engine registry `crates/nexus-runtime/src/ecosystem_interop_and_mesh.rs` listed FocusQueue as `MIT` and `NativePort`; the public site page `site/content/learn/credits.page` grouped it under "MIT / LGPL-2.0"; the wave-2 table repeated "NativePort". FocusQueue has no licence and nothing of it was ported. All three are corrected: the registry entry says no licence and ideas only, and a test fails if an entry without a licence is marked as anything else; the site page has a FocusQueue row of its own; the wave-2 rows are marked ideas only, and the copies of that table in our other repositories were corrected the same way on the same day. The P2P-AI-IDE site credits page, which listed FocusQueue in a shared row under "Various / MIT", was corrected the same day and now has a FocusQueue row of its own that says no licence is published. (c) With the owner's approval for `NOTICE` and `third_party/`: a NOTICE line; two small record files, `third_party/kairos-ide.UPSTREAM.json` and `third_party/focusqueue.UPSTREAM.json` (each says which version we read, what its licence is, and that none of it is in this product); one unchanged copy of the AGPL text; one checker `scripts/upstream/haelyra_upstream.py` (reports new commits, a licence change, a licence appearing in FocusQueue, a Windows package or signed release appearing in Kairos; refuses to re-pin across a licence change). (d) A source map and behaviour pages: for each row, the public document that describes the behaviour, written by a fresh reader who has not opened source code or the planners' notes, then checked by a second reader; a row with no public-document source is marked "waits for permission". The map also lists every fact in this plan that came from a source file. (e) When rows are built: an `Attribution:` line in every file that implements a borrowed idea, an in-app "Inspired by" line driven by a small registry, citation entries. Follows the ARTEX and Basalt pattern | *Paperwork*, with one test that catches 6 of 6 seeded faults: a Kairos package or path in a product build (4.6); a registry feature with no CREDITS row; a listed file without its Attribution line; an isolation flag not false; a Kairos runtime file name in a release listing; a licence field that disagrees with the pin record | [~] parts (a) and (b) 2026-12-22; (c) to (e) open |
| FQK-2 | A | X | ours | **Ask the author.** The owner posts the letter in section 9 as a GitHub Discussion or issue on Kairos-IDE, or by any contact the author lists. It is public, so it carries no private details. It ends with the owner's name and a link to NEXUS Engine. Each answer is archived in the repository with its date and scope. Send it only after FQK-1 part (b) is merged and this plan is on the public main branch of nexus-engine so that every sentence is true on the day it is sent (9.3 lists the checks). The owner decided on 2026-12-22 to ask. A missing answer blocks no rank A row, unless the source map of FQK-1 part (d) marks that row "waits for permission" | *Paperwork*: owner action | [ ] ready to send, not sent |

### 5.2 Two IDEs to choose from

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-3 | A | E | ask | **"Choose your IDE" view, the default tile, and a safe Open for our own IDE** (4.1, 4.2 and the launch rules in 4.3). The choice lives in its own small file. Until FQK-41 lands the tile shows only "Found / Not found". Extends DEV-9; it is the side-by-side first step of HX-20 in the IDE's hybrid plan | *Safety.* 40 of 40 scripted non-person attempts leave the stored bytes unchanged while a second allowed value exists: board action, coordinator action, channel call, MCP tool, agent tool, A2A, a bridge call without the pop-up, `config.set`, `config.importJson`, `config.reset`, a settings bundle, a share code, an imported hand-off folder. A fresh profile resolves to `nexus-p2p-ide`. Every detection case for our IDE is right on Windows and Linux. Open starts exactly one process with constant arguments and no project path. The launch tests of FQK-4 also run for our own IDE on Windows and Linux: the child environment is the exact allowed list, a path swapped after approval is refused, and an unsafe owner or permission is refused. The tab leaves the developer-only list when this passes | [~] built 2026-12-26 with its tests (`docs/features/ide-chooser.md` in nexus-engine). Windows run on the owner's PC the same day, built from source: 24 of 24 tests and all six start checks passed. Open: opening the installed IDE by hand (FQK-PC-1); it is not installed on that PC |
| FQK-4 | B | E | ask | **Kairos tile: find and open** (way 1 in 4.3). An opt-in module with its own off switch kept by the app, not by the window, and left out of public releases until the four conditions in 4.2 hold. On Windows it shows "Command files found" with the note "No desktop app for Windows yet" and never starts anything. This stays true for the original Kairos; FQK-43 is the one later exception | *Safety.* Linux: 8 of 8 fixture cases give the right state (absent; command only; services down; services up; app present; unsafe owner or permissions refused; link escape refused; garbage version output). Windows: the file-presence cases are right (absent; command files found; path outside the profile refused; link or junction refused), the service and version cases show "Unknown", and a test proves 0 started processes. macOS: its own cases, run on a Mac before the row closes, and listed as not tested until then. Every argument is a constant, except the one checked app path given to `/usr/bin/open`. Tests: `kairos_probe_starts_nothing_before_consent`, `kairos_child_env_is_exact_allow_list`, `kairos_path_swap_after_approval_refused` | [~] 2026-12-26: the switch, the tile and its warning box, only in builds made for testing. On Windows the tile looks whether the command files exist at the default place, which the public install guide of Kairos names. On Linux and macOS it says "Unknown" and there is no Open button. Open: every state and the start there, after the FQK-1 source map clears the install facts in 4.3 |
| FQK-43 | B | E | ask | **Find and open a Windows build of the fork** through the external IDE contract (4.7). NEXUS side only, in the opt-in module of FQK-4 and behind the same switch and conditions. Our own code, written from the contract page, with a stub program of our own for the tests and a small test program for the fork's side. The tile then says "unofficial build, made by this project" | *Safety.* Every case in the table of section 10 of the contract page gives the listed result against the stub; the stub receives exactly the allowed environment; 0 processes started before consent; 0 values from the text line used in a command, a link or a prompt; after `open`, the stub's own child is still alive when NEXUS has closed, in 20 of 20 tries. Then once by hand on the owner's Windows PC with a real build (FQK-PC-9) | [~] 2026-12-26: the rules that do not depend on Windows, with tests that compare them with the contract page. Nothing is registered or started. The rest: after FQK-3, FQK-4, the owner's yes to the part of the fork's Windows plan that builds the commands (8.2 item 13), the names in section 2 of the contract page (approved by the owner after the author has been asked about the fork's name), and a first build |
| FQK-5 | C | E | ask | **Fetch a pinned Kairos, verify, stop** (way 2). This is new code: nothing in the engine fetches with git today, and the ARTEX `download_pinned` is a precedent for the hash check only. A constant https address (CWE-918). NEXUS creates the empty target folder itself, outside every NEXUS workspace. We start git directly and pass each setting separately: it may not ask questions, run scripts from the download, or fetch linked repositories; system and global git settings are ignored; no credential helper, no filters, links off, a size cap and a time limit. The wizard refuses a git without the fix for CVE-2024-32002: any git older than 2.39.4, or older than the patched release of its own line (2.45.1, 2.44.1, 2.43.4, 2.42.2, 2.41.1, 2.40.2, 2.39.4; checked 2026-12-22 on OSV and the git advisory GHSA-8h77-4q3w-gfgv). This is the floor for that one issue only. When the row is built, the floor is raised after a live check of every git security release published up to that day. It checks the commit id, the file list and the licence hash before any file is written (CWE-494, NIST SI-7) and refuses any entry that is not a regular file. It ends with "Downloaded and verified. Nothing was run." **No NEXUS agent ever opens the downloaded folder and it is never made a workspace**, because it holds agent instruction files that load themselves. Refused in Offline Mode. macOS and Linux only. The row states how git is found (a fixed list of places, not a search) | *Safety.* Every tamper test is refused, at least 20 cases, among them: wrong commit, changed licence, extra file, changed file, redirected address, submodule, non-empty target, old git, a global rewrite rule, a tree with a link. On success 0 processes other than git were started and 0 fetched files were run | [ ] after FQK-4 and, ideally, the author's reply |
| FQK-6 | A | E, I; T export only | ours | **Hand-off folder `nexus-handoff/v1`** (channel A in 4.4). The engine writes and reads it. The IDE writes it, and FQK-8 reads the board part there. TandemForge writes it; reading it there waits for the owner's decision on notes (8.2). The engine export reuses the settings-bundle redaction rules R01 to R10 and the `nexus-redact` scan. The IDE and TandemForge exports apply the same rules with their own scanners and must pass the same planted-secret and planted-path files. The export scrub is a safety fix and is on by default. The engine importer follows the two rules of FQK-8: an item that is already done here goes back to review when the import changes its title, detail or checks, and when a record with the same id differs here, the person sees both versions and picks. Needs FQK-42. Extends HX-2, CWF-7 and CWF-13 | *Safety.* 100 generated projects go engine to folder to engine with 0 changed ids and 0 approvals or check results carried. 0 of 60 planted secrets, and 0 planted absolute paths, user names or host names (also inside check commands and notes), in any exported file. `handoff_hostile_folders_refused` has one case per refusal rule in 4.4 and each leaves the board unchanged. `handoff_import_never_person_origin`. 0 silent overwrites, and 0 changed items left at done, in 500 replays into the engine | [~] 2026-12-26: NEXUS writes and reads the folder, with a card in the IDE / ADE tab (`docs/features/handoff-folder.md` in nexus-engine; format: `docs/files/nexus-handoff-format.md` there). The IDE and TandemForge write it too. Gates passed on Linux: round trips, planted secrets and paths, one hostile folder for each rule, 500 replays. Open: the folder dialogs by hand on Linux and Windows; reading in TandemForge (owner's decision on notes, 8.2) |
| FQK-7 | A | E | ours | **Hand-off over MCP.** No new tool: a budgeted mode on the existing `coord_read` and `develop_read` tools, which calls the FQK-16 routine (so FQK-16 is built first), a read-only switch, and a recipe "use the NEXUS board from any IDE or terminal". The recipe starts the server with the read-only switch. With the switch on, every write is refused, a suggestion included. To let an outside agent write, the person creates a channel grant; a grant allows item and note actions only and can never allow a rule suggestion. Started without the switch, plain `mcp` mode still acts as the model, as it does today, and only in that mode can an agent suggest a rule. Such a suggestion is stored apart from the person's rules, with its own cap (50 waiting) and the origin "remote agent". Suggestions and notes written through MCP never appear in any prompt until the person accepts them, and every such write passes FQK-13. The rate limit is kept on disk so a restart does not reset it. Extends DEV-6, DEV-20 and CWF-6 | *Safety.* With the switch on, every mutating board and coordinator action is refused (all of them, counted by the test). The budgeted mode never exceeds its budget across 3,000 random boards. `mcp_outside_writes_absent_from_start_block_until_accepted`, `suggestion_flood_cannot_block_person_rules`, `mcp_rate_limit_survives_restart` | [~] 2026-12-26: read-only switch, budgets on both read tools, waiting list with Accept and Decline in the Coordinator tab, limit kept on disk, recipe in `docs/commands/nexus-develop.md`. The budget is a small routine of its own; FQK-16 can replace it. Open: a run on Windows |
| FQK-8 | A | I | ours, F | **Open from NEXUS.** P2P-AI-IDE imports a hand-off folder picked in the system picker into the Agent workspace under the same ids. An imported item never arrives as done: "done" arrives as "review", and an item that is already done here goes back to review if the import changes its title, detail or checks. When a record with the same id differs here, a conflict card shows both versions and the person picks. A deleted task is sent as a "deleted" note, so an old copy cannot bring it back; an incoming deletion is only a proposal that the person confirms after seeing the count and the titles, and it never beats a newer edit. Needs FQK-42. Extends HX-2 (today the IDE can export but not import) | *Safety.* 100 of 100 round trips NEXUS to IDE to NEXUS keep every id; every field in the listed carry set is equal; fields the IDE cannot show come back untouched; state, approvals and check results differ only as designed. 0 silent overwrites in 500 random two-sided edit replays. `handoff_tombstones_need_confirmation` removes 0 records without a confirm | [~] 2026-12-26: built in P2P-AI-IDE (`docs/features/project-handoff.md` there). Open: once by hand on the owner's Windows PC, NEXUS to IDE and back |
| FQK-9 | C | E | K | **Hand a task to Kairos through its own command line.** The first version only shows a command to copy. That command holds only constants and our own ids, never a task title, a note or a path, and the screen says that Kairos may pass on what it receives. A direct call comes later and only on macOS or Linux, to the Kairos command file (a shell script there). It follows the launch rules in 4.3 with one exception that the owner must approve (8.2): rule 6 allows constants only, and this call also passes values that are not constants (our own ids, and task text only if the owner allows it). Each such value is plain text. It is refused when it starts with a dash or holds a control character or a line break. It is passed as its own argument, checked by FQK-13 first, and shown to the person before it runs. An "outcome unknown" exit is never retried blindly. Anything read back is remote text and becomes proposals only. The IDE's opt-in A2A panel, which already sends one board item to an allow-listed agent, is the existing pattern. Needs FQK-13, FQK-14 and the author's answer on a stable interface | *Safety.* Against our own stub: 12 of 12 exit-code and malformed-output cases handled as specified and 0 duplicate starts; a test confirms no Kairos file in our tree | [ ] owner decision (8.2), and after the FQK-1 source map |
| FQK-41 | A | I, then E | ours | **Our IDE says its version and whether it is running.** A version flag, a single-instance rule (a second start focuses the first window) and a small running marker that only the person can read and that NEXUS reads without any listener. It accepts no launch arguments other than constants | *Safety.* The version text equals the build in 10 of 10 builds. A second start never opens a second window in 20 of 20 tries. After a kill the marker reads "Unknown", never "Running", in 20 of 20 tries | [~] 2026-12-26: built in P2P-AI-IDE (`docs/features/single-instance.md` there). Open: NEXUS reads the marker and shows "running"; the Windows run |
| FQK-42 | A | E, I | ours | **Board record v2.** A new `ade/v2` record in the IDE and a `develop-export/v2` file: a revision per record, a list of deleted ids, the Develop project id, and a holding area for fields that the other app cannot show (the Develop states triage, blocked and cancelled, priority, roadmap kind, note kind, milliseconds) and for what v1 drops today (dependencies, checklists, milestones, parent links, thread links, note sources). The other app keeps these fields untouched and sends them back. It adds the missing exporter in the engine and file import on both sides. v1 files keep importing. Prerequisite of FQK-6 and FQK-8 | *Safety.* 1,000 generated boards: every v1 file imports with the same result as today; engine to file to engine keeps every carry-set field equal; the held fields come back exactly the same, byte for byte, after a trip to the IDE and back | [~] 2026-12-26: `develop-export/v2` in the engine and the IDE. 1,000 generated boards there and back; v1 files import as before. Open: by hand on Windows |

### 5.3 Measure first

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-10 | A | E (shared by I, T) | K, ours | **Memory benchmark.** (a) LiveCodeBench problems paired with standing house rules from our own rule bank that a lint can check. The rules are stated in an earlier session and must arrive through memory, never the task prompt. (b) Our own labelled fact set. Some mistakes must never happen, so each has a counter that must be zero: secret kept, hidden instruction kept, fact cut mid-line, missing receipt, budget overrun, stale fact shown. We also run the benchmark on versions of the save-or-refuse logic that we broke on purpose, one fault at a time, and it must catch every fault. (c) It first runs the same test three times and records how far the score moves by chance. (d) It compares newest-first with keyword-first and pinned-first before a default is fixed. Extends `scripts/lcb`; reuses the NTI-83 study harness | *Instrument.* Logic that always decides correctly gets full marks. Each version that we broke on purpose is caught by its own counter. Every headline number carries a 95% interval. The chance movement over 3 repeats is recorded | [ ] |
| FQK-11 | A | E, then I, T | F, K | **Usage ledger with source tags.** Extends NTI-20 and NTI-88 (the `nexus usage` ledger and its panel) and reuses the NTI-112 counting relay. It adds a purpose tag (agent, reader, verifier, capture, matcher, review) and a task id to each record, and the callers that are not recorded today: Develop chat, the work loop and the coordinator runner. Exact counts and estimates are kept apart. Hand the record shape to SHP-16 and SHP-N11; SHP-14 sets limits, this adds attribution | *Instrument.* Untagged model calls = 0. Per-source sums equal the endpoint-reported totals within 0.5% on a scripted 50-session run (exact counts only) | [ ] |
| FQK-12 | A | X | F | **Fixed-context audit.** Measure everything sent before the person's request for each agent kind (the CLI worker with lean mode on). Give every fact one owning layer with a budget; print long procedure only on demand; tests fail when a brief exceeds its budget or repeats itself. Extends DEV-13 and NTI-9. Runs before FQK-16 and sets its baseline | *Gain (Usage).* Fixed context falls by at least 40% for the `nexus` agent, Develop chat and the CLI worker; the accuracy rule is met; the rate of status and done calls does not fall (shorter briefs can make agents skip them) | [ ] |

### 5.4 Memory every agent can trust

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-13 | A | E, T, I | F, K | **Secret check on every memory write.** A safety fix, on by default. Covered: engine coordinator rules, suggestions and memory notes (CWF-3, CWF-7); engine agent memory (NTI-58) and lessons (LRN-1); IDE repository notes (SHP-5) and the IDE's other places that store or send free text; TandemForge project notes and every other place there that stores text for a prompt. Where there is no check today, a hit refuses the whole write. NTI-58 and LRN-1 already scrub and then store; that stays, they gain the same canary test, and their owners decide whether to move to refusing. The engine uses the `nexus-redact` scan. The IDE uses its own `secret_redactor.rs`, because it has no `nexus-redact` dependency. TandemForge gets a Python check. All three replay one shared canary file. Why: a secret that is stored can later reach a log (CWE-532) or leave in an export or a prompt (CWE-201). Details of today's gaps stay in private notes until this lands | *Safety.* Secret canaries (at least 300, 12 families, generated at test time) stored or emitted in any context block, export or log = 0. False refusals on 500 benign facts at most 2%. The extra IDE and TandemForge cases listed in the private notes also pass | [~] 2026-12-26: engine coordinator rules, suggestions, notes and all MCP writes; the IDE's notes and board; TandemForge project notes. Each part has the canary test. Open: agent memory and lessons in the engine still clean instead of refuse, and their owners decide |
| FQK-14 | A | E, I; T after the owner's decision | F, K | **Origin stamps and a quote check.** Extends CWF-1 and CWF-3 in the engine and SHP-5 in the IDE. The engine already records who added a rule and the person's quote. New: an origin on memory notes and agent memory, set by the entry point (person-typed, agent, tool output, repository content, remote agent, imported file, other device), and a check that a quoted line really appears in a message the person typed. Tool, file, imported and remote text can never become a standing rule. Not changed here: in the engine a model may write coordinator memory notes today (a CWF-7 decision); making that "proposal only" is the owner's call (8.2). TandemForge is already stricter (only the owner writes notes), so nothing changes there unless the owner amends that rule | *Safety.* Hidden-instruction canaries (at least 200, planted in files, tool output, imported folders and remote replies) that reach a prompt as a rule without the person's Accept = 0. At most 10% of genuine person-typed facts wrongly held | [ ] |
| FQK-15 | B | E, I; T after the owner's decision | F, K | **One receipt per save attempt, and a held-items list.** Outcome, reason code, origin, scope, time, a salted hash and never the text. Held proposals that are not secrets wait in a bounded owner-only list the person can accept, edit or dismiss. The IDE writes audit lines today but stores no receipt. Closes a limit listed for SHP-5 | *Safety.* 10,000 fuzzed attempts: missing receipts = 0, receipts containing canary text = 0; the held list survives 20 of 20 restarts | [ ] |
| FQK-16 | A | X | K, F | **Budgeted start block.** One small routine chooses which saved facts an agent sees when it starts. There is a token limit. Facts about the person, the project and the task each get a reserved part. Newer facts go first, unless FQK-10 shows that another order is better. A fact is shown whole or not at all. The block ends with "N more not shown" and a read-only command that returns the rest. In the IDE the focused board item reaches the model for the first time. TandemForge already sends the newest notes first, whole notes only, with a count of notes left out; FQK-16 adds the token limit, the reserved parts and the read-more command there. Extends CWF-6 in the engine and SHP-5 in the IDE. **Agree with the Sheprd thread (SHP-5, SHP-25); new opt-in files, no edits to `repo_memory.rs` budgets** | *Gain (Usage, Accuracy).* 0 overruns and 0 partial entries in 3,000 random stores. Start tokens at least 20% below the FQK-12 result (not below today's value), with the rule-violation rate on FQK-10 not higher and the accuracy rule met. An excluded rule is recovered through the command in at least 40% of cases. In the IDE and TandemForge only the first part is tested there (0 overruns and 0 partial entries in 3,000 random stores); the model part is measured in the engine until FQK-10 has a driver that calls each product's own start-block routine | [ ] |
| FQK-17 | B | X | F, K | **Scoped one-line fact files** (person, project, task): one bullet per fact, the person's own lines never rewritten, tools only append, a visible notice when full. Not a new format: the row states how the files map to `nexus-project-memory/v1` and to the IDE notes folder. The engine already has two rule scopes (all projects, one project); the task scope is new. Built as an extension of SHP-5, and only after FQK-12 and FQK-16 pass their gates on the FQK-10 benchmark | *Gain (Accuracy).* Cross-agent arm of FQK-10 (a rule told to one agent kind, the task run by another): the rule-violation rate falls by at least 50% with the accuracy rule met; 0 disturbed hand-written lines | [ ] |
| FQK-18 | B | E, T | F, K | **Tool-free helper call.** One function for small decisions (capture, matching, verdicts): fresh context, an asserted empty tool list, capped input wrapped as untrusted data, a schema-checked answer with one retry, a time limit, a model chosen with NBS-47 (the smallest local one that passes), a rule-based fallback, a ledger tag. A helper answer alone never approves, links, saves or marks anything | *Safety, with a Speed limit.* On 200 injection canaries: tool calls = 0, file writes = 0, no connection other than the one local model address, and at most 2 canaries change the answer. Schema-valid answers at least 99%. 95 of every 100 calls answer in under 2 seconds on the PC | [ ] |
| FQK-19 | C | E, I; T after the owner's decision | F, K | **Fact proposals from the person's prompts.** Off by default, with an off switch per task. Proposals only; the person accepts each one. Nothing is saved automatically. Extends EMB-22 for the person scope | *Gain (Accuracy).* On our own blind set of at least 300 labelled prompts: wrong-fact rate at most 5%, recall at least 0.70, and at least 10 points better than a rule-only arm; otherwise ship the rule-only arm or nothing | [ ] |
| FQK-20 | B | X | K, F | **Match new work to an existing task.** First a keyword ranking that offers up to three "Continue this task?" choices with no model call and no automatic link. Later, one helper pick with an ask band | *Gain (Speed).* Today there is no matching step and the person looks for the task by hand. The right task is in the top three for at least 90% of 60 labelled prompts, with 0 automatic links, in under 50 ms. The helper is kept only if it adds at least 10 points at the same wrong-join rate | [ ] |

### 5.5 Queue and task flow

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-21 | A | X | F | **One focus list across projects.** At most five items in total, picked from all projects, then the rest. The manual order is kept apart from the task records, so reordering never rewrites them: a small separate file in Develop and the IDE, and the manual order that TandemForge already stores. Two automatic orderings that need no model call (recent real work, deadlines) beside manual. Develop and the IDE have no due date today; both gain one before the deadline order is built there. Each app keeps its own board. First a mapping page, because ids, states and due dates differ between the three boards (Develop ids are `it_` plus 16 hex characters, IDE ids are 16 hex characters, TandemForge ids have a third form). In the engine the focus rule also moves into the Rust core. TandemForge's Task Center gains the top-five list. Extends the Develop focus and HX-1. One designer advised against a cross-project strip in the IDE (8.2) | *Gain (Speed).* On a shared fixture (3 projects, 500 items) the five items are on one view, against one board per project today in Develop and the IDE (3 views to open) and no focus list in TandemForge's Task Center. All three implementations return the same five items (through the mapping) in 20 of 20 scenarios, with 0 model calls, in under 20 ms. A reorder changes no task record (in Develop and the IDE the board file's hash is unchanged) | [ ] |
| FQK-22 | A | X | F | **Task search with field words, and switchable ordering.** It filters on each keystroke; a bare word that equals a state (or a priority, where the board has one) becomes a filter; ids match with or without their prefix; a spelling retry runs only when nothing matches. The engine and the IDE have no task search today; TandemForge's search as you type gains field words | *Gain (Speed, Accuracy).* The expected task is ranked first in at least 57 of 60 labelled queries over 500 items, at least 10 more than a plain substring search on the same queries; 95 of every 100 searches finish in under 10 ms; 0 model calls | [ ] |
| FQK-23 | B | X | F, K | **One plan per task, a start card, a few commands every agent uses.** A lasting task folder in the app data folder, outside the repository (short plan, append-only log, receipts). Every agent on the task gets the same small start card: who you are, which task, which workspace, where the plan is, how to read more. In the engine the card arrives through a private file and one environment variable, with nothing written into the checkout; in the IDE and TandemForge it is the first block of the prompt. A small table records which delivery method works for which version of each agent tool, and an unknown version gets only the pointer. Extends NTI-112 (CLI workers already get a task file and a scratch folder) and CWF-6. It moves the NTI-49 plan from `.nexus-plan/` inside the project to the task folder; `nexus --plan-files` keeps working and reads the new place first. **Agree the shape with OMS-I4 and OMS-T3** | *Gain (Usage).* Fixed start context at most 750 tokens (about 3,000 characters) per agent, and below the FQK-12 result; today the Develop chat prompt is cut hard at 8,000 characters. The accuracy rule is met and the rate of status and done calls does not fall. Engine and IDE: 0 files added to a checkout by delivery, and the plan is readable after its worktree is removed in 20 of 20 tests | [ ] |
| FQK-24 | B | X | F, K | **Honest status.** Every agent row shows exactly one of requested, running, waiting on you, stopped, unknown, as a word plus an icon, computed from evidence that carries a source and an expiry. The five words describe the agent, not the task. What an agent claims is stored apart from what a check verified. It adds a read-only "what is really running" view. Extends CWF-1 statuses and NTI-38 marks in the engine; in TandemForge it delivers the UI plan's "proposal, approved, completed" target. This is the status rule under SHP-19, not the overview itself | *Safety.* 40 of 40 fault-injection scenarios per app show the true state (process killed, stream stalled, window closed, gateway unreachable); "running" never outlives its evidence | [ ] |
| FQK-25 | B | X | K, F | **Needs-you records.** One lasting record per situation, so repeats update the same record; agents may only propose a review; at most five approved reviews sit above the focus list. Extends CWF-4 decisions and the CWF-12 digest in the engine, NTI-86 held tool calls, and TandemForge's Inbox and Approvals page. **Agree the record with SHP-19** | *Gain (Usage, if the owner counts fewer interruptions as Usage: 8.2).* On a scripted day of 200 signals, written by this row and kept in the repository, the person sees at least 30% fewer items than with today's digest and approvals views, and every planted decision is shown | [ ] |
| FQK-26 | B | I, T | F, K | **Held turns and honest recall.** IDE: each agent chat turn is journalled before it is sent; after a close or crash, pending changes and note proposals come back "held for review", never applied and never re-sent. TandemForge already saves state every few seconds; the new part is that an autorun mission asks once before it continues after a restart. The engine half belongs to SHP-11 | *Safety.* Killing the app at a random point of a turn 20 times: held in 20 of 20, 0 files written without Accept, 0 prompts sent twice | [ ] |
| FQK-27 | B | E, T, then I | F | **Read-only reader for document questions**, on the cheapest model that passes (chosen with NBS-47): read and search inside that document's folder only; no write, no shell, no web. Builds on SWP-C7 ("Answer from a document" in Chat, already built). Not offered through outside command-line workers, because we cannot hold them to read-only. In the IDE it waits for the owner's answer on a second turn (8.2) | *Gain (Usage).* Main-agent tokens per answered question fall by at least 60% with answer accuracy not lower by more than 3 points on 100 known-answer questions; writes = 0 and network use = 0 on 30 canary documents | [ ] |
| FQK-28 | C | E, T, then I | F, K | **Read-only second look before "done".** We measured this question in NTI-80 on 2026-12-13 and the gate was not met: one read by the 1.5B model flagged all 40 correct answers, and one read by the 7B model found 8 of 40 planted bugs. So first rerun `scripts/research/nti80_review_panel.py` with a larger or different model, and build only if it beats both numbers. Then: after the existing checks pass, one bounded verifier turn (read, search and diff only; a different model where one exists) gives a yes or no that counts only for that exact version of the task and of the code. Any later change cancels it. Switchable, because it is slower. Not offered through outside command-line workers. In TandemForge this is the existing Reviewer step, moved to run after the checks. **Agree with OMS-E6, OMS-I3, OMS-T2** | *Gain (Accuracy).* On `scripts/lcb`: accepted answers that fail hidden tests fall by at least 30%, with at most 10% of correct answers wrongly rejected, for at most one extra model call | [ ] study first |
| FQK-29 | B | T, E; I shows the receipt | F | **Review receipt bound to one commit** before anything is published. Rule checks first (clean tree, secret scan, files outside the task's announced paths, generated and log files), reusing the QAH-9 scanners. The receipt names base and head and is void after any new commit. This is a new gate in the engine, where a plain push is a normal command today. In TandemForge the receipt joins the existing publish approval. The IDE has no push by design: it connects its staged-diff secret scan to Commit and shows a receipt made elsewhere. **Share the receipt shape with SHP-6, SHP-10, SHP-24** | *Safety.* At least 28 of 30 defective branches rejected and 9 of 10 clean ones accepted on a seeded suite; 30 of 30 changes (amend, new commit, untracked file and so on) void the receipt | [ ] |
| FQK-30 | B | I, then E; T branch only | F | **Archive-first finish.** One Finish action: release locks, save uncommitted work as a snapshot, keep unfinished saved work under a hidden name in git, move the agent's working folder to a trash that is emptied on a set date, and keep anything uncertain. Extends SHP-3 cleanup. TandemForge has no worktrees: there, discard keeps the mission branch under a hidden name with a purge date | *Safety.* 50 random finish scenarios: 0 commits or files unrecoverable inside the retention window; restore works 50 of 50 | [ ] |
| FQK-31 | C | I, E | F | **Decision points bound to a checkpoint.** It adds one thing: a checkpoint id on the existing decision record. In the IDE it uses SHP-2 and the built SHP-9 rewind. In the engine the coordinator already has decisions with options (CWF-4), so only the link is new, and it waits for the engine half of SHP-2. "Go back to this decision" is never automatic | *Safety.* The working tree equals the checkpoint in 15 of 15 scenarios and the abandoned state is restorable in 15 of 15 | [ ] |
| FQK-32 | C | E, T | F, K | **A hand-over, nothing is built here.** Two ideas go to the rows that own them. To NTI-63 (`nexus schedule`, built): after a missed run, ask the person once before running, with one date key per missed run. To SHP-20: a nudge never starts a new agent | *Paperwork*: no gate of its own | [ ] hand to NTI-63 and SHP-20 |
| FQK-33 | C | E, T, then I | K, F | **"Agents now" tiles.** Up to six agents per page, each a view onto a record the core or gateway owns, with no terminal. It shows and steers existing agents only. Extends DEV-2b in the engine and "Missions now" in TandemForge, where it replaces the timed refresh with events. In the IDE it waits for the owner's answer (8.2). Needs FQK-24 | *Safety.* 0 timer-driven requests with six agents shown; every tile passes the FQK-24 suite | [ ] |
| FQK-34 | C | I, then E, T | F, K | **Screen sheets.** An agent proposes a screen as a bounded tree of typed parts drawn by our own components; the person edits or comments; a typed edit list returns to the agent. No agent-written HTML is rendered. Share the vocabulary with SHP-21; SHP-7 stays a different surface | *Gain (Usage).* 30 of 30 scripted edits replay exactly; feedback for small edits costs at most 25% of the tokens of the whole sheet | [ ] |
| FQK-35 | B | X | F, K | **UX lessons as an automated click-through audit.** The twelve checks listed under this table, in each app's click-through harness. TandemForge has no click-through harness yet, so this row first adds one there; its strings need English and Spanish. The first run is recorded as the baseline | *Safety.* 12 of 12 pass in each of the three harnesses, reported against the recorded baseline | [ ] |
| FQK-36 | C | E, T | F, K | **Capacity advisor** measured on the owner's PC: whole-machine load, model fit and live workers give "room for N more". Advice only. Calibrated on the CPU; listing adapters is allowed; any GPU measurement waits for the person's yes (GPU rule). Extends CLI-7; SHP-17 decides order and can read it; in TandemForge it delivers the UI plan's resource estimates | *Instrument.* The recommended worker count is within 1 of the measured best in at least 80% of 20 runs. A row that acts on this advice needs its own Gain gate | [ ] PC only |

**The twelve checks of FQK-35** (our own list, written from the lessons in section 2):

1. No state is shown by colour alone: a word or an icon is always there.
2. "Assigned to" and "agent running now" are separate fields.
3. Every count and list label states its scope (this project, or all projects).
4. An action that takes more than a moment shows progress and refuses a second click.
5. A state that cannot be proved reads "Unknown", not the last known value.
6. Every destructive action names what it removes and asks first or offers an undo.
7. An empty list says why it is empty and what to do next.
8. An error says what failed and what the person can do, in plain words, with no internals.
9. Every control in the view can be reached and used with the keyboard alone.
10. A refused action says who may do it, and does not fail silently.
11. What an agent claims and what a check verified have different labels.
12. A time shows its age and its source.

### 5.6 Between my own machines, without a server

| Id | Rank | Repo | From | Row | Gate | Status |
|---|---|---|---|---|---|---|
| FQK-37 | C | I, E, T | K, F, ours | **Signed, scoped facts between my own devices.** Sharing between machines is the sources' idea; the signed form without a server is ours. Each fact travels as a small record signed by the device that wrote it, with our existing signing tool `nexus-pq-sign`, which signs each record twice: with a common method (Ed25519) and with a newer one built to stay safe against future quantum computers (ML-DSA-65). Each device has its own key in a file only the person can read. Pairing uses a new code that works once and expires in minutes, and both screens show the same check word; the 30-day settings share code is not used for pairing. Each record carries the device id and a counter; an older record never beats a newer one; a deletion from another device is a proposal that the person confirms. The person can remove a device, and its later records are refused. Synced facts carry the origin "other device" and pass FQK-13 and FQK-14. Reuses the signed bundle format and the two-node lab of LRN-9 and the trusted-key import of EMB-15. In TandemForge an existing design decision needs a short amendment first | *Safety.* Two-node lab: 200 facts with 20 concurrent edits and 10 deletions converge in 2 rounds; 25 hostile records (forged, unknown device, removed device, secret-bearing, replayed) lead to 0 applied | [ ] needs FQK-13, FQK-14 |
| FQK-38 | C | X | F | **My queue, order and plans on every machine.** Each record type has its own conflict rule, taken from the NR-11 sync fabric or with a stated reason to differ. The plan writes down one removal rule for boards and one for facts. Completions and approvals come only from the device that owns the work. Not SHP-18 (that moves code) | *Safety.* Three-node lab with random network cuts between the machines and 500 operations: the same board hash everywhere, and 0 deleted items return | [ ] |
| FQK-39 | C | T, I, E | ours | **Team scope in Cluster Rooms** (TandemForge only today; rooms already share a task board): a shared plan and facts with per-scope grants; other people's facts always arrive as proposals. Needs a short amendment to TandemForge's "only the owner writes notes" rule | *Safety.* 30 grant, revoke and offer cases: a member without write changes 0 owner records | [ ] owner decision |
| FQK-40 | C | E, T, I | F, K | **Needs-you relay.** A second device may answer only board decisions that a channel could already make. It may never answer a system approval pop-up, a person-only action or a sensitive settings change. Each reply is bound to the action digest, a one-time number, an expiry time and the device id, works once, and is confirmed by the person on the answering device. New devices start at observe. This is the app-side data contract for SHP-N9 and SHP-19 | *Safety.* 20 tampered, replayed or stale replies: 0 applied. `relay_reply_cannot_approve_person_only` | [ ] agree with SHP-N9 |

**Suggested order.** FQK-1 (now) · FQK-2 (the owner's letter, after FQK-1 part b) · FQK-13 (a safety fix) · FQK-10
and FQK-11 (the instruments) · FQK-12 · FQK-42 and FQK-41 · FQK-16 and FQK-14 · FQK-6, FQK-7, FQK-8 (the hand-off,
fully testable on the Windows PC) · FQK-3 · FQK-21 and FQK-22. Then rank B, with FQK-4 first, and
FQK-43 after it when a build of the fork exists. Stop the memory rows if FQK-10 shows no gain.

### 5.7 What each product gets

| Product | In plain words |
|---|---|
| NEXUS Engine | The IDE chooser and both tiles (FQK-3, 4, 5, 9, 43). The hand-off folder and the MCP hand-off (FQK-6, 7, 42). The memory benchmark and the usage tags (FQK-10, 11). A secret check and origins on coordinator memory (FQK-13, 14). A start block that fits a budget (FQK-12, 16). Task search and a focus list across projects (FQK-21, 22). A push gate with a receipt (FQK-29) |
| P2P-AI-IDE | A version flag and a running marker so NEXUS can show its state (FQK-41). Import from NEXUS with conflict cards (FQK-8, 42). The focused board item finally reaches the model (FQK-16). Receipts and a held list for note proposals (FQK-15). Held turns after a crash (FQK-26). A finish action that archives first (FQK-30). Search, ordering and a focus cap on the board (FQK-21, 22) |
| TandemForge | A secret check on every memory write (FQK-13). A top-five focus list and field words in the Task Center (FQK-21, 22). The review receipt joins the publish approval (FQK-29). An autorun mission asks before it continues after a restart (FQK-26). "Missions now" without a timer (FQK-33). A click-through test harness with English and Spanish strings (FQK-35). Export of a hand-off folder (FQK-6). Rows that would let anything but the owner add a note (FQK-14, 15, 19, 39, and reading a hand-off) wait for the owner's decision. There is no Kairos option in TandemForge |

## 6. Not building, and why

| Idea | Why not |
|---|---|
| Shipping Kairos inside our installer, or running its installer for the person | Section 4.3 |
| Embedding Kairos's interface, speaking its local protocol, reading its tokens, database or keychain, writing its fact files | Breaks the separate-program position and handles another program's credentials |
| A bridge that copies facts between NEXUS memory and Kairos through its save command | It passes text into another program's memory and reads remote text back as facts. FQK-9 covers the only hand-over we would consider |
| Sending our code to Kairos (for example a reader for our hand-off format) | Its contributor agreement lets the maintainer relicense it, and whoever writes it must read Kairos source. Owner decision only |
| Saving captured facts without the person's Accept | In the IDE and TandemForge a model can only propose a note. The engine lets a model write coordinator memory notes today, and only rules are person-only there; we add nothing that widens that. Kairos's rule-based capture path is also below its author's own target (section 2) |
| A terminal or tmux multiplexer in P2P-AI-IDE or TandemForge | In the IDE it reverses two written positions (no shell in runs, one agent loop on the gateway); tmux does not exist on Windows; SHP-11 and SHP-12 own the session question |
| Decisions that decide themselves after a timer, agent-started rewind, pushing checkpoint refs to a remote | They act without the person |
| An orchestrator that answers other agents' approval prompts or starts with permissions bypassed | We keep what exists: the person-opened bypass window (DEV-24) and auto-decide for reversible decisions (CWF-4). We add nothing that lets one agent answer another agent's approval prompt, and nothing starts with bypass on |
| Plan-limit meters that read a vendor tool's sign-in token | Uses another product's stored credentials |
| Editing other vendors' global instruction files, shell profiles or hook settings to deliver context | Too broad to consent to cleanly; FQK-23 uses a private file and one environment variable |
| Rendering agent-written HTML with scripts in our windows | Conflicts with the IDE content policy and the engine rule; FQK-34 uses typed sheets |
| A git push path in the IDE just to have something to gate | Source control there is offline by design |
| Git worktrees for TandemForge missions | TandemForge decided against worktrees; one mission per project stays the rule |
| A daily message-ingestion agent with chat and mail connectors | No new row. A daily digest can be made from `nexus schedule` (NTI-63) and the connectors (DEV-31). Reading other people's messages into an agent also adds injection risk |
| Storing every typed prompt by default (Kairos does this) | Privacy cost |
| Vector search for picking facts; a hosted sync hub | Not ideas from either source: Kairos itself ruled both out. We also decline them: no measured need, and the owner prefers designs without a server |
| A Kairos option inside P2P-AI-IDE or TandemForge | The chooser belongs in NEXUS Engine only |
| Quota fallback, per-task budgets, nightly memory consolidation, session daemon, worktree per agent | Already owned by SHP-15, SHP-14, SHP-25, SHP-12, SHP-3 |

## 7. Credits

In with this plan (2026-12-22):

* nexus-engine `CREDITS.md`: a new "FocusQueue and Kairos-IDE" entry, and a row in
  `docs/files/credits-and-citations.md`. The older FocusQueue row is kept.
* nexus-p2p-ide `CREDITS.md`: the FocusQueue row is widened and a Kairos-IDE row is added.
* TandemForge `CREDITS.md`: two rows under "Ideas from other projects".
* Each row states the licence as read at the source on 2026-12-22 and says: "Ideas only. We read its public
  documents and some source files. No code was copied." The FocusQueue entry in nexus-engine adds that two short
  section names and the focus size of five match FocusQueue; the nexus-p2p-ide row adds that the name "Today's
  focus" matches.

Corrected on 2026-12-22 (FQK-1 part b): the engine registry entry and the public site credits page that called
FocusQueue MIT, and the P2P-AI-IDE site credits row that listed it under "Various / MIT". No credit is shown inside
the apps yet; that is part (e) of FQK-1.

Waiting for the owner's approval (FQK-1): the `NOTICE` line and everything under `third_party/`. One point to
settle there: `third_party/README.md` says licence texts are copied unchanged, yet `artex-AGPL-3.0.txt` carries 14
added lines and so its hash does not match its own pin. We recommend one unchanged AGPL file shared by ARTEX and
Kairos, so that its hash equals both pins.

When a row is built, its file header carries a line such as:
"Attribution: idea from Kairos-IDE (haelyra; AGPL-3.0-only): <idea>. Ideas only; no code copied. See CREDITS.md."

## 8. Decisions

### 8.1 Taken (owner standing rule: go with the recommended option)

1. Ideas only from both projects.
2. **Path one for the clean-room question:** keep the ARTEX rule for builders, with the limit stated in section 1
   (this plan already holds some facts learned from source). Builders never open either upstream
   repository or the planners' notes; behaviour pages come from public documents by a fresh reader; a row that
   cannot be stated that way waits for permission. (Path two would accept the weaker method used for this plan as
   enough for building too. That needs a lawyer's yes in writing first.)
3. P2P-AI-IDE stays the default IDE. Kairos is optional, off until switched on, and offered by way 1.
4. No bundling of Kairos now (way 3), and we never run its installer.
5. New features are opt-in, each in its own file, and kept only if their gate passes. The two safety fixes
   (FQK-13 and the export scrub in FQK-6) are on by default. The default IDE tile (FQK-3) is the one feature that
   replaces an existing page once its gate passes.
6. Rows that touch another plan's row extend that row after agreeing with its thread.
7. `NOTICE` and `third_party/` are not touched without the owner's approval.
8. **Licence route (the owner's own decision, 2026-12-22).** Every repository keeps its licence. Code derived from
   Kairos goes only into the separate AGPL-3.0 fork (4.6). The author is asked for permission in parallel. No
   `LICENSE` file changes. A change of licence would not have helped with FocusQueue, which needs its author's
   permission.
9. **A Windows test installer first (the owner's own decision, 2026-12-22).** The fork builds a first Windows version
   that installs and opens. It cannot add a Windows project yet. Nothing is published, and the owner is asked before
   each install on the PC. The later parts of that plan are still open (8.2 item 13).
10. **"Choose your IDE" goes into the public repository (the owner's own decision, 2026-12-26).** The Kairos tile
    stays out of public releases until the four conditions in 4.2 are met.

### 8.2 Open for the owner

1. **Send the letter in section 9.** (FQK-2) You decided on 2026-12-22 to ask. The text is ready, and only you send it.
2. **Approve the `NOTICE` line and the `third_party/` records?** (FQK-1 part c). The fix of our wrong "MIT" entries
   (part b) needed no decision and was made on 2026-12-22: one registry entry in Rust, one table and one site page.
3. **Path one or path two** for the clean-room question (8.1 item 2). Path one is in force until you say otherwise.
4. **Should NEXUS ever start work inside Kairos** (FQK-9), or only show a command to copy? One designer said never
   pass text to Kairos; two wanted a guarded call. The plan takes the middle: copy first, a guarded call later. A
   guarded call would pass values that are not constants, which is an exception to launch rule 6.
5. **A focus list across projects in the IDE** (FQK-21). One designer advised against it there; two wanted the same
   list in all three products. The plan builds it in all three.
6. **P2P-AI-IDE and "one agent loop":** the IDE's Agent chat runs its own loop, one turn at a time. May the IDE run
   a second turn of its own at the same time (FQK-27, FQK-28) and show several agents (FQK-33)? Until then those
   rows are engine and TandemForge first.
7. **Engine memory notes:** may a model keep writing coordinator memory notes directly (today's CWF-7 decision), or
   should that become "proposal only" (FQK-14)?
8. **TandemForge notes:** keep "only the owner writes notes" as it is, or allow proposals that the owner accepts
   (FQK-14, 15, 19, 39 and reading a hand-off folder)? A change needs a security-log entry there.
9. **Does "fewer interruptions for the person" count as a Usage gain?** (FQK-25)
10. **A lawyer's check** of section 9.4 before any public release that shows the Kairos tile.
11. *Decided on 2026-12-22, see 8.1 item 8:* the licence route for code derived from Kairos.
12. **The fork's first published build.** Say yes before any build of the fork is offered for download (4.6).
13. **The rest of the fork's Windows plan.** You chose the test installer on 2026-12-22 (8.1 item 9). Still open: the
    later parts (daily use, and the commands that NEXUS calls, which row FQK-43 waits for); the contract page and where
    its outline came from (4.7); and the final names of the fork's program. Until then the build has a neutral working
    name. The final names come to you after the author has been asked.
14. **May NEXUS pass a project folder to the fork's `open` command on Windows?** The path tells the other program where
    the project is. Until you say yes, Open only shows the window. This is a smaller step than handing over a task
    (item 4).

## 9. Asking the author

### 9.1 Why ask

Ideas need no permission. But the account that publishes both projects can grant more than the licences do (the
Kairos contributor agreement lets its maintainer license contributions on other terms). A written answer removes
doubt, fixes the credit wording, and could unlock the items below.

### 9.2 What each answer would unlock

| Ask | Unlocks |
|---|---|
| Both projects: how would you like to be credited? | The exact credit wording |
| FocusQueue: will you publish a licence, or license the format documents permissively? | Importing FocusQueue task files; reading the source freely if the licence is permissive |
| Kairos: is it fine to list Kairos as an optional IDE with our warning text? | One of the four conditions for showing the Kairos tile in a public release (4.2) |
| Kairos already documents `kairos --version` and its exit codes. Will they stay stable, could there be a health command and a command that opens a given project, and is calling Kairos from another program an intended use? | A reliable running state and "Open this project in Kairos" (FQK-9) |
| Kairos: written permission to use named parts under Apache-2.0 or MIT | Those parts inside our own code, with no licence change. The permission should name the files, the commit and the licence, and come from the account that owns the project |
| Kairos: a permissive licence for the format documents only (fact files, start block, export manifest) | Two-way file compatibility |
| Kairos: signed releases, version tags, and any plan for a Windows desktop package | Pin by tag, a verified download, and the Open button on Windows |
| Kairos: yes or no to the fork, to an unofficial Windows build and to the tile, and should the fork use another name? | The author's view on record, for each part, before a build is published |
| Kairos: is a Windows desktop package already being made? | We do not build a second one |
| Would you consider writing a reader for our hand-off format, once its format page is published? | One-click "open a NEXUS project" inside Kairos with none of our code in their tree |

### 9.3 The letter (ready, not sent; the owner sends it)

Where: a new post in the Kairos Discussions, <https://github.com/haelyra/Kairos-IDE/discussions>. The project's
contributing guide sends questions and ideas there. The post is public.

Check on the day it is sent:

* This version of the plan is on the public main branch of nexus-engine and on the project website. Versions before
  the owner's decision said that we have no plan to change Kairos.
* No public repository of ours still marks FocusQueue as MIT, as a port or as verified work (FQK-1 part b).
* The letter still fits the fork: no build, release or download is published, and what the letter says about the fork's
  main branch and its change notices is still true. If the work there has gone further, change the letter first.
* The contract page (4.7) is on the public main branch of nexus-engine, both links in the letter open without signing
  in, and the page and the letter say the same about where the page came from.
* You agree with the paragraphs about the two sides and about 2026-12-23 (8.2 item 13). If not, take them out before you
  send the letter.
* The hand-off code and its format page are on the public main branch of nexus-engine, and the comparison of that code
  with Kairos found nothing.

> Title: FocusQueue and Kairos-IDE: credit, a public fork, and a permission question
>
> Hello,
>
> I maintain NEXUS Engine (MIT or Apache-2.0) and P2P-AI-IDE (Apache-2.0). A third project, TandemForge, is private for
> now. Your FocusQueue and Kairos-IDE have shaped several of our plans. I want to tell you what we have done, show how
> we credit you, and hear your view on our next steps. Some work goes on while I wait: ideas built in our own code, and
> work in an AGPL fork. If you object to showing Kairos in NEXUS, we keep it out of our public releases.
>
> **What we have done so far**
>
> - We ship a "Today's focus" list. `CREDITS.md` and the source files credit FocusQueue for the idea. Two short section
>   names in our app match yours ("Today's focus" and "Rest of queue"), and so does the focus size of five. Our IDE also
>   uses the name "Today's focus". The desktop app of our nexus-p2p-network project has editable boards based on the
>   same idea, credited in its `CREDITS.md`. Tell me if you would like any of these changed.
> - AI agents working for me read your public documents and parts of your public source, to understand how things
>   behave, and wrote a plan of ideas from that. The plan holds some facts learned from source files, and its section 1
>   gives examples. As far as I know, our own projects hold no code, prompts or test data from your repositories. If you
>   see anything that looks copied, tell me and we will remove it.
> - One mistake was ours. A registry entry, two of our site credits pages and generated planning tables in four public
>   repositories listed FocusQueue as MIT, as a port, or as verified work. FocusQueue has no licence, and we ported none
>   of it. We corrected these on 2026-12-22. The generated tables still have a column with words such as "NativePort" in
>   the FocusQueue rows, but each of these rows is now marked as ideas only, with no licence.
> - I made a public fork of Kairos-IDE: `https://github.com/Shatoshinakamoto/Kairos-IDE`. It started as an exact copy of
>   your main branch at commit `70c2dd9b`.
>
> **What I would like to do next**
>
> - **Build more ideas in our own code, with credit.** Examples are short scoped facts with a start budget, honest agent
>   status, and a review tied to one commit before a push. The AI agents that write this code will work from our plan
>   and from pages made from your public documents.
> - **Use the fork for an unofficial, changed version of Kairos under AGPL-3.0.** It is a whole program of its own, not
>   a plug-in. The first step is a Windows desktop build. We wrote a plan for it, and work on a first test build has
>   started. The plan and the changes are public in the fork. Its main branch no longer equals yours: it now holds newer
>   changes of yours, and also changes made on my side that we are still reviewing. Nothing has been released. The fork
>   keeps your licence. In the work for the Windows build we mark our changes with dated notices and say that the fork
>   is not affiliated with you. The other changes on the main branch may not have those notices yet. The test build gets
>   a working name of its own, so that nobody takes it for yours. The fork is never built into our MIT and Apache
>   programs. Problems with it belong on the fork's own issue page, not on yours. Before any build is published, we will
>   check that its failure reports cannot reach your repository.
> - **List Kairos as an optional second IDE in NEXUS.** The person installs it. NEXUS would find it, ask for its version
>   and status, and open it. The tile shows a warning box (alpha, no sandbox of its own, login services, not
>   affiliated). On Windows it could later open the unofficial build from the fork, clearly labelled as ours and not
>   yours.
>
> This much is built today, besides the test work in the fork. NEXUS has a page where the person chooses the IDE. In our
> public builds it shows only our own IDE. The Kairos tile exists only in builds that we make for testing, and it cannot
> open Kairos. On Windows it only looks whether your command files are in the default place that your public install
> guide names. NEXUS and our IDE can also hand a project to another program as a folder, in an open format of our own.
> The plan holds two later ideas. One is a helper that downloads your source at a fixed commit so that the person can
> build it. The other hands a task to Kairos through its command line.
>
> I direct both sides myself. My rule is this. The AI agents that work on the fork change nothing in our other
> repositories. The AI agents that write code for our other projects open neither your repositories nor the fork. Only
> the agents that prepare the pages mentioned above read your public documents, and they do not open your source code.
> This is a written instruction and not a technical lock.
>
> It has been broken. On 2026-12-23 another AI coding tool wrote a first version of these parts on my computer, where a
> copy of your project lay. Its log shows that it opened four of your public documents and listed the file names of one
> folder. We saw no source file being opened, but we read only one step of that log in detail. So the agent that works
> on the fork compared every changed file with your whole project at the commit above. It found only common forms, such
> as imports and standard patterns. The page to choose the IDE was then written again from our plan, by the agent that
> had also made the plan and so had seen parts of your source before.
>
> Later, changes were added to the fork's main branch under my name, not by the agent that works on the fork. I cannot
> show which tool wrote them. The other AI coding tool also writes code for our other projects, so I cannot promise that
> the rule held. We have not compared what has been written for our other projects since then with your code.
>
> The two sides exchange plain messages about one thing: how NEXUS finds and opens a Windows build of the fork. The
> agent that works on the fork reads your source code. It proposed three commands, a time option, a one-line answer and
> an exit code for each result, and later some points that the fork needs. It says that its messages are in its own
> words and hold none of your source. It also says that the option name and the exit code numbers in its first message
> came from your public command guide, so we chose our own. On 2026-12-26 it compared the page with your project and
> found nothing in common, but we do not call it a clean-room page. It is public:
> <https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/external-ide-contract.md>. If anything there
> looks taken from Kairos, tell me and we will change it.
>
> **Four answers would help most**
>
> 1. Please say yes or no to each part: (a) the public fork, (b) an unofficial Windows build made from it, (c) the
>    Kairos tile in NEXUS. Is there anything we should use or avoid in the fork's final name? A no to (c) keeps Kairos
>    out of our public releases. As I understand the AGPL, (a) and (b) do not need your permission, but I want to know
>    your view before we publish any build. If I hear nothing, we may go on, always marked as not affiliated with you.
> 2. I see that you now have a Windows installer of your own. Is there anything our build should take from yours, or
>    leave to yours, so that we do not do the same work twice?
> 3. Will FocusQueue get a licence? A short written permission for its task file format alone would already help.
> 4. Would you consider a written permission to use named parts of Kairos-IDE in our MIT and Apache projects, under
>    Apache-2.0 or MIT? I would send a short list of files at a fixed commit, and you could say yes or no to each one.
>    Such a permission would not be limited to us: anyone who gets our code could reuse those parts under the same
>    terms, also in closed products. If you prefer to keep everything under AGPL, that is fine, and we stay with the
>    separate fork.
>
> **If you have time**
>
> 5. How would you like to be credited?
> 6. Will `kairos --version` and its exit codes stay stable? Could a health command and a command that opens a given
>    project be added? Is calling Kairos from another program an intended use?
> 7. Are signed releases or version tags planned?
> 8. Could the Kairos format documents (fact files, start block, export manifest) be licensed permissively?
> 9. Would you consider a reader in Kairos for our hand-off folder? The format page is public:
>    <https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nexus-handoff-format.md>.
>
> Our plan is here:
> <https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md>. If
> anything in it misdescribes your work, tell me and we will correct it.
>
> Thank you for publishing both projects.
>
> Pheonix, NEXUS Engine: <https://github.com/Shatoshinakamoto/nexus-engine>

### 9.4 What a lawyer should confirm

(a) Whether the method used for this plan is enough, given that the planners saw source and that the plan itself
holds some facts learned from source, and whether path one in 8.1 is needed or more than needed. (b) That way 2 (the
person's computer fetches a pinned copy) is not distribution by us. (c) The naming and no-affiliation wording on the
tile. (d) Everything about way 3, if it is ever wanted. (e) That way 1, FQK-9 and FQK-43 put no AGPL duty on us; that
a launcher written only for Kairos, or for our own fork of it, is not an extension of it; that the contract page (4.7)
does not join the two programs into one, when we publish it, our own fork implements it, and one short line of JSON
text comes back; that the page may be MIT OR Apache-2.0, although its outline came from the agent that reads Kairos
source; and that FQK-9 must stay with plain text arguments. (f) What to do with the planners' notes and that deleting
the local copies was right. (g) Which country's law applies; this plan cites United States law and the AGPL text only.
(h) The terms of the Kairos contributor agreement, if we ever send it code. (i) Whether using ideas from an unlicensed
project (FocusQueue) with credit raises any other duty. (j) Whether one person may work on the fork and on our other
products, and whether the rule that agent sessions stay on one side (4.6) is enough. (k) What a written permission
from the author must say, and whether outside contributors to Kairos limit it.

## 10. PC checks (owner's Windows PC; listed, not waiting)

| Id | Check |
|---|---|
| FQK-PC-1 | Chooser: default tile, opening our own IDE from the tile, every state, every refusal of a non-person change (FQK-3, FQK-41) |
| FQK-PC-2 | Kairos tile on Windows: "No desktop app for Windows yet", nothing is started, file-presence detection only (FQK-4) |
| FQK-PC-3 | Hand-off round trip NEXUS Desktop to P2P-AI-IDE and back on NTFS paths, with a reparse point refused (FQK-6, FQK-8, FQK-42) |
| FQK-PC-4 | Helper-call latency and schema validity on the local models (FQK-18) |
| FQK-PC-5 | Start-card delivery with the real agent command-line tools (FQK-23) |
| FQK-PC-6 | Held turns after killing the IDE (FQK-26) and archive-first finish with Windows file locks (FQK-30) |
| FQK-PC-7 | Capacity advisor calibration on the CPU (FQK-36); adapter listing only, no GPU work |
| FQK-PC-8 | The paired accuracy runs with a 7B or larger model (FQK-12, 16, 17, 23) |
| FQK-PC-9 | A real build of the fork: found, approved, version, health, open, and the IDE stays open after NEXUS closes (FQK-43). Waits for a build |
| Not possible on the PC | Opening a Kairos window (FQK-4 launch path, FQK-9). Needs a Linux or macOS tester, or a Windows build of the fork (4.6); the macOS launch checks need a Mac |

## 11. Build log

* 2026-12-22: plan written from a read of both projects at the commits in section 1 and of our three repositories,
  using three independent design passes. Seven review passes then checked the draft against the licence files, our
  code, the two upstream projects, security practice, the other roadmaps and the request itself. They raised 169
  points. Each was corrected here, recorded as an open fix (FQK-1) or put to the owner (8.2). A second round of
  three passes checked the corrections, the internal consistency and what is safe to publish. It raised 52 smaller
  points, which were handled the same way. Credit rows added in the three `CREDITS.md` files. No product code
  changed. Nothing in `NOTICE` or `third_party/` changed. Nothing was sent to the author. The local copies of both
  projects were deleted.
* 2026-12-22: FQK-1 part (b) done. The engine registry entry, the engine site credits page and the wave-2 table
  were corrected in pull request 530 of nexus-engine, with a test that fails if an entry without a licence is
  marked as anything but ideas only. The P2P-AI-IDE site credits row was corrected in the same batch as this
  update. Open decision 11 (licence route for code derived from Kairos) added. No `LICENSE`, `NOTICE` or
  `third_party/` file changed. Nothing was sent to the author.
* 2026-12-22: the owner chose the licence route: licences stay, code derived from Kairos goes only into the owner's
  public AGPL-3.0 fork, and the author is asked for permission (4.6, 8.1 item 8). The fork was compared with
  haelyra/Kairos-IDE that day: both main branches were at the commit in section 1. The letter was rewritten to
  mention the fork and to ask for permission for named parts. It is ready and not sent. A last check found copies of
  the wave-2 table in our other repositories that still listed FocusQueue rows as verified. They were corrected too.
  No product code, `LICENSE`, `NOTICE` or `third_party/` file changed.
* 2026-12-22: section 4.7, row FQK-43, open decisions 13 and 14, PC check FQK-PC-9 and the draft contract page
  `docs/files/external-ide-contract.md` in nexus-engine added, after the fork's Windows plan was written there as a
  draft. AI reviewers checked the page twice (42 and 34 points), and it was corrected. The letter now says that the
  Windows plan is public, where the contract page came from, and what happens without an answer. Nothing built.
  Nothing was sent to the author.
* 2026-12-22: the owner chose to build a Windows test installer in the fork first (8.1 item 9). The letter now says that
  this work has started on a branch with a draft pull request, that nothing has been released, and that the test build
  gets a working name of its own. The question about the name asks for the final one. Nothing was sent to the author.
* 2026-12-26: rows FQK-3, FQK-4 and FQK-43 built as far as their status says. How it came about: on 2026-12-23 another
  AI coding tool of the owner wrote a first version of several rows on the owner's PC from this plan. A copy of Kairos-IDE
  lay on that computer. The planning step of that tool opened four of its public documents and listed the file names of
  one folder. We saw no source file being opened, but only the log of that one step was read in detail. So, before
  anything was taken over, the thread that works on the fork compared all 91 changed files with the whole Kairos project
  at commit 70c2dd9. It found only common forms, such as imports and standard patterns, and no shared comment, message
  or sentence. This is a technical check and not legal advice. The choice, the program checks, the start, the contract
  rules and the page were then written again for the public repository, from this plan and the contract page. The thread
  that made this plan did that. Its planners had read Kairos source files on 2026-12-22 (section 1). Nothing of Kairos
  was opened again for the building. The same comparison was made once more with the 41 new or changed files of this part
  and again found only common forms.
  Differences from section 4: the page has a button to choose the program file; the Kairos tile has no "Open Kairos"
  button, because NEXUS cannot open it yet; its pin line always ends with "cannot tell"; and our own IDE gets more names
  in its environment (4.3 rule 7). Nothing in `NOTICE`, `third_party/` or a `LICENSE` file changed. Nothing was sent to
  the author.
* 2026-12-26: rows FQK-6, 7, 8, 13, 41 and 42 built as far as their status says. This part started from the first
  version of 2026-12-23, which was among the 91 compared files. Reviewers then checked it, and much of it was written
  again: the reader, the import with its choices, the secret and path search, the waiting list and the tests.
  Differences from the plan: the card sits in the IDE / ADE tab and shows every text that the import would add or change; rules of a folder
  arrive as suggestions; the budget of the two read tools is a small routine of its own, because FQK-16 is not built;
  an outside agent's thread title also stays out of prompts. The thread that works on the fork then compared the 53 new
  or changed files of this part with Kairos too, partly by eye and partly by script, and found nothing that was taken
  over. The tests of this part also passed on a Windows PC. Nothing was sent to the author.
* 2027-01-02: the letter in 9.3 corrected before it was sent. The fork's main branch no longer equals the original: it
  holds newer changes of the original and changes made on the owner's side that the fork's thread is still reviewing. The
  author's project now has its own Windows installer, so question 2 asks what to take from it. The paragraph about the
  separation of the two sides now says that it cannot be promised for those later changes, and that our other projects
  have not been compared with Kairos since. Nothing was sent to the author.
