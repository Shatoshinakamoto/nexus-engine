# Coordinator workflows plan (`CWF-*`)

**Asked by:** the project owner, 2026-12-07 (project thread "Build coordinator workflows into NEXUS").
**Status of this file:** plan plus what was built on 2026-12-07. A status cell is this plan author's claim; "verified"
needs the done-when text to run on a real build.

## 1. What the owner asked for

The owner runs the NexusEngine project as one Claude coordinator ("main thread") plus many worker threads. Over
weeks they shaped how that works by telling Claude in plain words, and they asked (2026-12-07) for all of it to be
**built into NEXUS Engine** (and P2P-AI where it fits), some parts native, others as switches, so nobody has to
prompt for it again. They also want project memory and per-project instructions stored where another model or
project can read and learn from them.

The habits below come from the owner's own messages and the project memory. Each one maps to a task.

| # | What the owner does today (in their words, shortened) | Date | Built-in feature | Task |
|---|---|---|---|---|
| O1 | A coordinator starts threads with instructions and the owner's own messages attached | 2026-11-23 on | Coordinator and worker roles; person words copied into messages by id, never retyped | CWF-1 |
| O2 | "Threads notify each other ... rather than background checks ... with give ups, this causes stall outs" | 2026-12-06 | Thread messages delivered with every tool result (the "wake"); no polling, no give-up timers | CWF-1, CWF-6 |
| O3 | "Let the coordinator decide the order ... equal run time and PC access ... what can test at the same time" | 2026-12-07 | Shared-resource queue: coordinator orders, fair order, capacity units for light jobs in parallel, automatic "your turn" to the next thread, leases that expire | CWF-2 |
| O4 | "Continue forward on things it can do in the cloud while it waits so it doesn't just idle" | 2026-12-07 | Waiting is a status (`waitingOn`), not a stop; join reply tells the thread to keep working | CWF-1, CWF-2 |
| O5 | Standing rules said once (GPU safety, A: drive, commit to main, merge lowest first, build only measured wins) | 2026-11-28 on | Standing rules with the owner's verbatim quote and date, sent to every thread; models may only suggest | CWF-3 |
| O6 | "Go with the recommended option, auto-decide, keep moving"; but irreversible steps need the owner's own words, and a relayed rule is not approval | 2026-11-28 | Decisions with a recommended option; auto-decide switch for reversible steps only; answers only from the person | CWF-4 |
| O7 | "Move forward and continue on all open threads"; change focus or workflow by just saying so | 2026-12-05 on | Directives: one plain-words message to every open thread, optionally kept as a rule | CWF-5 |
| O8 | Project memory: index + one file per topic, saved as you learn; copy it into each repo so other models learn from it | 2026-12-07 | Memory documents (4 KB each) and export in the shared `docs/project-memory/` layout with a hashed manifest | CWF-7 |
| O9 | Per-project instructions (the secure-development standards) apply to every thread | 2026-11-23 | Board project instructions sent first in every thread's coordinator context | CWF-6 |
| O10 | Progress checklists, few replies, outcome first | ongoing | Per-thread progress lines and a coordinator digest | CWF-12 |
| O11 | Test evidence archived (HistoryTest), dual verification cloud + PC | 2026-11-23 on | Already in the repo tooling; the queue gives PC turns | (existing) |

## 2. Design in one picture

```mermaid
flowchart LR
  P[Person: window or terminal] -->|personSay, directivePost, ruleAdd, decisionAnswer, resourceCreate| S[(coord.json, owner-only)]
  C[Coordinator thread model] -->|relay, queueOrder, send| S
  W1[Worker thread model A] -->|send, queueJoin, release, statusSet| S
  W2[Worker thread model B] -->|send, queueJoin, release, statusSet| S
  S -->|new messages ride along with each tool result| W1
  S -->|"your turn" on release| W2
  S -->|handoff notes| C
  S -->|export| M[docs/project-memory/ in a repo]
```

- One store per data folder, next to the Develop board: `<data>/develop/coord.json`, shared lock scheme with the board.
- A model is bound to exactly one thread (`nexus-develop mcp --thread=ID`); it acts only as that thread.
- No background loops: delivery happens when a thread makes any tool call, and leases are checked at the same time.

## 3. Tasks

| Id | Task | Done when | Status |
| --- | --- | --- | --- |
| `CWF-0` | This plan: owner habits O1..O11 mapped to tasks; registered in the master roadmap inventory. | Plan on main. | done 2026-12-07 |
| `CWF-1` | Core store `claude-rust/core/src/coord.rs`: roles (one coordinator per project, person-assigned), statuses with `waitingOn` and progress lines, messages (direct, to "coordinator", to "person"), relays that keep the original sender and copy cited person words, trust set by the store (person/model/system), delivery once, rate limit 30/min, caps and pruning. | Unit tests: impersonation refused, person-only actions refused for models, cites only from person messages, model relay never becomes person trust, delivery once. | done: 15 unit tests ([run](../../HistoryTest/runs/2026-12-07_043253Z_claude-rust_f682042/RUN.md)) |
| `CWF-2` | Shared-resource queues: capacity units (heavy job takes all, light jobs share), order fifo / fair (least held time) / manual, coordinator or person orders, backfill with at most 3 skips of a heavy head, leases (default 1 h, renew), expiry releases and notifies, release grants the next waiters and posts "your turn" plus a handoff note to the coordinator. | Unit tests for hand-off, ordering, fair order, backfill bound, expiry; end-to-end: the waiting thread learns of its turn on its next call with zero polling calls. | done (cloud): queues, leases, backfill and hand-off tested in the store and e2e; use by real threads on the PC is check PC-CWF-7 in the PC pass list |
| `CWF-3` | Standing rules: person adds with verbatim quote and date (project or all projects), models only suggest, person accepts or retires; active rules go into every thread's context. | Unit test: suggested rule does not reach context; e2e: rule text in context. | done |
| `CWF-4` | Decisions: 2-4 options, recommended index, reason, `reversible` (default false); project switch `autoDecide` (off by default) auto-picks the recommended option for reversible ones only; answers only from the person, delivered as person words to the asking thread. | Unit + e2e: open while off, auto when on and reversible, never auto when irreversible, model cannot answer. | done |
| `CWF-5` | Directives: the person's plain-words change of workflow or focus goes to every thread that is not done, as person words, and can be saved as a rule at once. | e2e: all three threads receive it as person words. | done |
| `CWF-6` | `nexus-develop` integration: `mcp --thread=ID` adds `coord_read` (context, inbox, memory, full) and `coord_act`; every tool result carries the thread's new messages, rendered with trust first; context starts with the board's project instructions; terminal `coord show/act/context/export`. | Two-process e2e with real binaries (17 checks). | done: 17/17 ([run](../../HistoryTest/runs/2026-12-07_043256Z_claude-rust-coord-e2e_f682042/RUN.md)) |
| `CWF-7` | Project memory documents (slug names, 80-character descriptions, 4 KB bodies; written by models as notes, rendered as data) and export to `docs/project-memory/` (README, PROJECT-INSTRUCTIONS, STANDING-RULES with quotes, memory/MEMORY.md index + topic files, manifest.json `nexus-project-memory/v1` with SHA-256), the layout agreed with the "Copy project memory into each repo" thread. | Unit + e2e: hashes match, rules quoted, symlink and traversal refused. | done: export (`coord export`, desktop button from CWF-9) and import, built as CWF-13 (`coord import`, read-only, untrusted, layout verified) |
| `CWF-8` | Wake into running answers: deliver a message to a thread that is mid-answer on the native runtime through mid-prompt injection (`as: "context"`, MPX-3), and start an idle local-model thread's next turn when a message arrives (desktop runner). | A local model mid-answer receives a "your turn" message and changes course. | **done 2026-12-07** for the thread shown in the window: `coord.get` `unread` counts, `inbox` returns trust-labelled `rendered` text, claude-ui `lib/coordWake.ts` + Develop "Wake on messages" switch. Measured on Qwen2.5 0.5B ([run](../../HistoryTest/runs/2026-12-07_065848Z_coord-wake-real_f5e5140/RUN.md)): injected as a **user turn** the model stopped counting and answered; as an MPX-3 context update it ended with no text, so the desktop uses the user turn. Threads not shown in the window: the background runner, built as CWF-14 (`nexus-develop runner`) |
| `CWF-9` | Desktop: bridge `coord.get` / `coord.act` and a Coordinator panel in the Develop tab (threads with roles and status, inbox, resource queues with drag order, rules, decisions as cards with the recommended option marked, directives box, memory notes, export button). | Browser-preview click-through, then the PC window (DEV-11 slot). | **done 2026-12-07**: bridge `coord.get`/`coord.act` (window = person) and Develop › Coordinator (threads, queues with Up/Down and "Free it now", decisions with the recommended option marked, rules add/accept/retire, directive box, message to the coordinator, message feed with trust, switches, memory notes); preview click-through 15/15 ([run](../../HistoryTest/runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5/RUN.md)), UI suite ([run](../../HistoryTest/runs/2026-12-07_044237Z_claude-ui_2ec35a1/RUN.md) 1 failure fixed in [run](../../HistoryTest/runs/2026-12-07_044350Z_claude-ui_2ec35a1/RUN.md)), core + parity 262 passed ([run](../../HistoryTest/runs/2026-12-07_044251Z_claude-rust_2ec35a1/RUN.md)); real Windows window passed 2026-12-07 in the DEV-11 PC slot (tab opens, seeded resource + rules show, "Send to all threads" and "Add rule" work; [run](../../HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a/RUN.md), -2, -3), export button added 2026-12-07 (bridge `coord.export`, native dialog, writes `<first folder>/docs/project-memory/`; [core](../../HistoryTest/runs/2026-12-07_205418Z_claude-rust_4614edb/RUN.md) 341 + parity 13, [UI](../../HistoryTest/runs/2026-12-07_205522Z_claude-ui_4614edb/RUN.md) 357/357); the button in the real window is PC-CWF-8 |
| `CWF-10` | Local-model work loop (with DEV-10): the coordinator role played by a local model splits work into board items, starts worker threads, orders the PC queue, and relays; workers run one item per fresh context. | A 3-thread run on local models finishes a small multi-file task with checks passing. | **done 2026-12-07**: `claude-rust/core/src/work_loop.rs`, `nexus-develop work` (any OpenAI-compatible endpoint, e.g. `nexus-runtime serve`). The coordinator model plans board items; workers (coordinator threads) get the coordinator's message, their item and only its files in a fresh context, with the check's files read-only; the person-approved check (digest-gated, no shell) decides; failures go back for up to 5 rounds; writes outside the item or folder, through links, or to the check's own files are refused. Scripted e2e 9/9 ([run](../../HistoryTest/runs/2026-12-07_071936Z_work-loop_5e82751/RUN.md)); real ([run](../../HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3/RUN.md)): Qwen2.5-Coder 1.5B as all three threads passed a two-file task in round 1 (3 calls), Qwen2.5 0.5B produced no usable plan. Not built: model-ordered PC queue, MPI feedback mid-answer (DEV-10) |
| `CWF-11` | P2P-AI: the same queue across nodes on the gateway (opt-in `GATEWAY_COORD_QUEUES`), reusing foreman grants (NR-10) and shared boards (NR-11) so one node's GPU or PC is a resource with leases and "your turn" messages. | Gateway test: two nodes, one resource, hand-off message on release. | **done 2026-12-07** (P2P-AI `2cd9ef87`): `coord_queues.go`, admin resources, owner-only tickets, `.../wait` long poll woke 1 ms after the release, foreman grants tied to a held `coord_ticket` (capped at the lease, revoked with it); P2P-AI `docs/features/coordinator-queues.md`, `HistoryTest/runs/2026-12-07_063440Z_coord-queues_b2cb323`. Shared across federation members and persisted queues followed as CWF-17 and CWF-16 |
| `CWF-12` | Batched status: a coordinator digest that folds unread status changes and handoffs into one summary per turn, and a reply budget (after two replies with nothing needed from the person, progress goes to the checklist only). | Digest test with 10 status changes gives one summary. | **done 2026-12-07**: digest (coordinator's `coord_read` context carries one digest of the last 2 hours from `docs_kit::thread_summary`, DOC-13; e2e 19/19, [run](../../HistoryTest/runs/2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc/RUN.md)) and reply budget (setting `replyBudget`, default 2; `send` to the person takes `reason` progress\|result\|blocker\|question, only progress counts until the person writes; context shows what is left; Develop › Coordinator switch; unit test + e2e 20/20, [run](../../HistoryTest/runs/2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d/RUN.md)) |
| `CWF-13` | Import another project's `docs/project-memory/` as read-only, untrusted notes (verify the manifest hashes first) so a new project can learn from an existing one. | Import of this repo's export lists its notes, flags tampered files. | done 2026-12-07: `nexus-develop coord import --project ID --from DIR` (`coord::import_memory`), layout check by `docs_kit::verify_memory_folder` (documenter thread, DOC ids), whole folder refused on any problem, hash re-checked per note, notes become `imp-<name>` marked as imported; unit test + e2e check 18/18 (see CHANGELOG) |
| `CWF-14` | Background thread runner: `nexus-develop runner` keeps named coordinator threads alive without a window; when mail arrives for one it runs that thread's next turn on a local model (coordination context + new messages), and the model acts only as that thread through `nexus-coord` JSON blocks (reply, send, statusSet, queueJoin, release, renew, decisionAsk, ruleSuggest, memoryWrite). | A thread nobody has open answers a "your turn" message, and its reply reaches the coordinator, with no polling model calls. | done in the cloud (f776a54e): scripted 7/7 + unit tests (run 2026-12-07_074446Z); real 0.5B/1.5B models wake and reply but miss part of the ask (run 074455Z, partial); larger model = PC-CWF-5 |
| `CWF-15` | Mid-answer check feedback in the work loop (DEV-10 MPI part): while a worker is still answering on `nexus-runtime`, each finished file block is written and checked, and a failure is injected into the running answer instead of waiting for the next round. Kept only if it measurably saves model calls or time. | Measured against round-based feedback on the same task and model. | done (fb095908), measured: **mid-answer injection not built**: the model ends its answer right after the file block, so the check result always arrived too late (refused 4/4, [run](../../HistoryTest/runs/2026-12-07_082848Z_cwf15-feedback_fb09590/RUN.md)). **Built instead: `work --warm`**, each worker resumes its previous KV (MPX-10) with a stable-first prompt: 14.6 to 9.7 s per model call (-34%) on Qwen2.5-Coder 1.5B ([run](../../HistoryTest/runs/2026-12-07_083528Z_cwf15-warm-work-loop_fb09590/RUN.md)); planner merges items that share a file |
| `CWF-16` | Gateway queues survive a restart: optional `GATEWAY_COORD_QUEUES_FILE` (mode 0600, atomic) keeps resources, tickets, leases and fair-order history. | Restart test: a holder keeps its turn, a waiter keeps its place. | done P2P-AI aa6f9472 (+docs d49d4759): restart, deleted-key, expired-lease and fail-closed tests; run 2026-12-07_075618Z_gateway-coord-file_aa6f947 |
| `CWF-17` | Gateway queues across federation members: a resource on a hub can be joined from member gateways' keys (trusted members only), so one PC is shared across sites. | Two-gateway test: member key joins hub resource, wakes on release. | done P2P-AI f8bce26a (+docs 905cf08a): `GATEWAY_COORD_QUEUES_FEDERATION`, `/v1/coord/hub/...`; hub + 2 members test; run 2026-12-07_080426Z_gateway-coord-federation_f8bce26 |

## 4. Decisions taken (owner rule: go with the recommended option)

- **Own store file, not the board**: coordination traffic (many small messages) would bloat and churn `board.json`;
  `coord.json` keeps the board readable and lets the feature be removed by deleting one module and one subcommand.
- **Delivery with tool results, not a background poller**: matches the owner's "notify, don't poll" rule and costs no
  tokens when nothing is new (the inbox check only reads the file; it writes only when something is delivered).
- **Auto-decide off by default** even though the owner prefers it: it is a per-project switch the person turns on, so
  the safe default holds for other users; irreversible decisions are never auto-decided.
- **Memory notes may be written by models, rules may not**: memory is working notes (rendered as data); rules steer
  every thread and are person-only (persistent prompt-injection risk, OWASP LLM01).
- **Shared export layout** with the "Copy project memory into each repo" thread (2026-12-07): `docs/project-memory/`,
  schema `nexus-project-memory/v1`, so Claude's copy and NEXUS's export are read the same way.
- **Direct commits to `main`**, new code in its own files (`coord.rs`, `scripts/coord_e2e.py`).

## 5. Security summary

Threats: a worker model speaks for another thread or for the person; a prompt-injected message pretends to be an
approval; a model rewrites standing rules to steer every thread; a looping model floods others; a hand-edited
store bypasses caps; an export writes outside its folder.
Controls: actor binding (`Who::Model { thread }`, NIST AC-3/AC-6, CWE-639), trust set by the store and person
quotes copied by id (OWASP LLM01), person-only rules/decisions/directives/settings/resources, irreversible
decisions never automatic, rate limit and caps (CWE-400/770/799), text checks (CWE-117/150/1007), shared O_EXCL
lock and atomic writes (CWE-362/367), export name allow-list, symlink refusal and SHA-256 manifest (CWE-22/59,
NIST SI-7). Details: [feature page](../features/coordinator-workflows.md), [store file](../files/coord-store.md),
[security log](../SECURITY-LOG.md).

## 6. Checks for the later full PC pass (owner 2026-12-07: PC runs paused, one full local pass later)

Run these on the owner's Windows PC (A: drive) in the real desktop window during the one full pass:

| Id | Check | Pass when |
|---|---|---|
| PC-CWF-1 | Develop › Coordinator tab (CWF-9): seed with `nexus-develop coord act roleSet` + `resourceCreate "Owner PC"`; reorder, free the PC, answer a decision, post a directive, add a rule | the 15 preview checks of `HistoryTest/runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5` pass in the real window. **Done 2026-12-07** (Develop thread's DEV-11 run 112506Z_develop-native-clickthrough_ec2e41a) |
| PC-CWF-2 | Reply budget (CWF-12): switch shows 2; a worker MCP thread's third progress reply is refused, a result goes through | e2e checks hold with the window's data folder |
| PC-CWF-3 | Desktop wake (CWF-8): open a Develop thread on a native local model, give it a coordinator role, send `personSay` "Your turn on Owner PC" from a terminal while it answers; then with "Wake on messages" on while idle | the answer changes course mid-reply; the idle thread starts a turn; with the switch off mail stays unread |
| PC-CWF-5 | Background runner (CWF-14) with a 7B+ model on the PC: `python3 scripts/coord_runner_real.py <nexus-develop> <endpoint> <model>` | `pass: true` (reply addressed to the coordinator in the model's own words, status working) |
| PC-CWF-6 | DEV-10 delta repair with a 7B+ coder model on the PC: `python3 scripts/dev10_edit_measure.py <nexus-develop> <endpoint> <model> 2` (both modes; whole-file mode is too slow for the cloud machine) | edits mode passes and keeps big.py's size; compare seconds with whole-files mode |
| PC-CWF-7 | Shared-resource queue used by real threads (CWF-2): two Develop threads on the PC join "Owner PC", the first releases, the second gets its turn message | the hand-off message reaches the second thread and the queue shows it as holder |
| PC-CWF-8 | Export button in the real window (CWF-9): Develop project with a folder, Coordinator tab, **Export to the project folder**, Allow in the dialog | `docs/project-memory/` appears in the folder with `manifest.json`; Cancel writes nothing |
| PC-CWF-4 | Gateway queues (CWF-11, P2P-AI): `GATEWAY_COORD_QUEUES=on`, two machines (PC + cloud) join "Owner PC", one releases | the other's `/wait` answers at once; a foreman grant tied to the ticket is revoked on release |
