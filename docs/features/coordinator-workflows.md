# Coordinator workflows (Experimental)

Plan: [`roadmap/COORDINATOR-WORKFLOWS-PLAN.md`](../roadmap/COORDINATOR-WORKFLOWS-PLAN.md) (ids `CWF-*`).
Source: `claude-rust/core/src/coord.rs`, `claude-rust/core/src/bin/nexus-develop.rs` (`coord` subcommand and
`mcp --thread=`). Store: [`develop/coord.json`](../files/coord-store.md). Added 2026-12-07 at the owner's request.

## 1. Overview

NEXUS can now run a project the way the owner runs this one with Claude: one **coordinator** thread steers several
**worker** threads, threads **message each other** (directly or relayed by the coordinator) instead of polling or
giving up, a **shared resource** such as the owner's PC is handed from thread to thread in an order the coordinator
sets, **standing rules** said once in plain words reach every thread, **decisions** carry a recommended option and can
be auto-decided when the person allows it, a **directive** changes everyone's focus at once, and **project memory**
exports to a folder other models and projects can read.

It works with any MCP-capable model (local NEXUS runtime models through an MCP client, Claude Code, Kimi Code, ...),
from a terminal, and in NEXUS Desktop under **Develop › Coordinator** (`CWF-9`), where the person sees the threads,
reorders the PC queue, frees a stuck lease, answers decisions, posts directives and manages rules and switches.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Person (terminal)
  participant S as coord.json
  participant A as Worker A (MCP, --thread=A)
  participant B as Worker B (MCP, --thread=B)
  participant C as Coordinator (MCP, --thread=C)
  P->>S: resourceCreate "Owner PC", ruleAdd, roleSet C coordinator
  A->>S: queueJoin PC -> granted
  B->>S: queueJoin PC -> waiting ("keep working, you'll get a message")
  B->>S: develop_read (other work)
  A->>S: release PC
  S-->>S: grant next waiter, post "Your turn" to B, "handoff" to C
  B->>S: any next tool call
  S-->>B: tool result + "Your turn on Owner PC ..."
  C->>S: any next tool call
  S-->>C: tool result + "A released Owner PC, next: B"
```

- **Delivery ("wake")**: each MCP server is bound to one thread. After every tool call it reads the store; if the
  thread has new messages it marks them delivered and appends them to the tool result, rendered as
  `<message from=… trust=person|model|system kind=…>` with any `<cited author="person">` quotes. When there is
  nothing new it only reads the file. No background loop, no tokens spent polling.
- **Resources**: capacity units (a heavy job asks for all, light jobs share), order `fifo`, `fair` (least total held
  time first) or `manual`; the coordinator or person reorders with `queueOrder`. With `backfill` a lighter waiter
  may run while a heavy head waits, at most 3 times, then the head blocks backfill. Leases last `leaseSecs` (default
  1 h, `renew` extends); an expired lease is released at the next call, the holder is told, the next waiter gets its
  turn.
- **Person first (SHP-17)**: every holder and waiter has a class, human > agent > automation (the same words as the
  P2P-AI gateway queues). The person joins as human; a thread is agent and may only lower itself to automation;
  background runner turns, and MCP sessions started with `--class=automation`, are always automation. The class sorts
  the queue before the resource's own order, and backfill happens only inside the class of the waiting head, so a lower
  class never delays a higher one.
  - *Take over at once* (opt-in per resource): when the person joins and does not fit, automation loses the lease
    first, then the newest agent, until there is room. They go to the front of their class and get a `moved-aside`
    message that says to stop now. The view counts how often a thread was moved aside.
  - *Stop everyone* ends every lease and pauses the resource; *Resume* grants again. Waiters keep their place; ended
    leases are not queued again.
  - The desktop's resource card has the buttons "I need it now", "I am done with it", "Stop everyone" and "Resume";
    `nexus-develop coord queue` is the read-only view for a terminal.
- **Desktop wake (CWF-8)**: the Develop thread open in the window takes its inbox when mail arrives
  (`coord.get` `unread` counts, then `coord.act inbox`). While it answers, the trust-labelled messages go into the
  answer as a new user turn (mid-prompt injection), so the model changes course; when idle and the person turned
  "Wake on messages" on, they start its next turn; otherwise they stay unread. Measured on Qwen2.5 0.5B: as a user
  turn the model stopped counting and answered "STARTING PC RUN"; as an MPX-3 context update (answer carried) it
  ended with no text, so the desktop uses the plain turn.
- **Local-model work loop (CWF-10)**: `nexus-develop work` plays the whole workflow with local models: the
  planning model splits the goal into board items, worker threads each get the planner's message, their item and only
  its files in a fresh context, plus the check's files read-only; the person-approved check decides; failures go back
  for more rounds. All threads of a run are on the project's board and register as workers, so the chat you made the
  coordinator keeps that role. See [nexus-develop work](../commands/nexus-develop.md).
- **Projects larger than the model's context (DEV-10)**: `work --map-chars N` adds a project map: the signatures of
  the other source files (and their first doc line), most relevant to the item first, within N characters. The
  planner sees it with the file list; each worker sees it next to its own files. Measured on a 40-module project:
  the 1.5B worker found and reused the existing helper only with the map.
- **Delta repair for long files (DEV-10, arena fix-after-prompt row)**: a file over 12 KiB is shown to the worker
  as an outline plus the blocks that mention its item, and the worker changes it with `EDIT:` search/replace blocks
  instead of rewriting it. A failed SEARCH goes back to the worker with the reason. `--whole-files` keeps the old
  behaviour for comparison.
- **Receipt replay (arena AR-15)**: before each check the loop hashes the project files; when they match a state
  already judged, that result is replayed and the workers are told nothing changed, so a stuck worker hears it plainly
  instead of getting the same failure text again. Checks that depend on things outside the folder (network, clock)
  would also be replayed, so keep checks deterministic.
- **Warm rounds (CWF-15)**: `nexus-develop work --warm` keeps each worker's KV on `nexus-runtime` between rounds
  (MPX-10 hot sessions) and puts the parts of the worker prompt that do not change first, so a retry after a failed
  check prefills only what changed. Mid-answer injection of the check result was measured and not used: workers end
  their answer at the file block, so the result always came too late. The planner now merges an item that repeats an
  earlier item's file into that item (small models split "create file" and "add function").
- **Background runner (CWF-14)**: `nexus-develop runner` keeps threads nobody has open alive. It waits
  for a `message` event ([Develop events](develop-events.md)) and calls the model only when one of its threads has unread
  mail; it also looks once a minute. The model gets that thread's context and its trust-labelled new messages, and acts through
  ```` ```nexus-coord ```` blocks, each applied as that thread (`reply` = a message plus a status change in one block,
  because small models write one block per answer). See [nexus-develop runner](../commands/nexus-develop.md).
- **Context**: `coord_read` (default `context`) returns, in about 1-2 KB: the board's project instructions, the
  thread's role, the procedure (never poll, keep working while waiting, notify the thread that waits on you, only the
  person's own words approve irreversible steps), active standing rules, its queue positions, open decisions, the
  memory index and the unread count. It shows at most 30 rules and 40 notes and says how many older ones it left out.
- **Outside agents wait (FQK-7)**: a rule that an agent suggests, or a memory note that it writes over MCP, is stored
  apart and is in no prompt and no export until the person accepts it. At most 50 suggestions and 50 notes wait per
  project; they take no place from the person's own rules. All that waits is at most 3 MiB, so the file keeps room.
  `coord show` prints the whole text of a waiting note with its hash, and `memoryAccept` needs that hash. A thread
  title set over MCP is not in the thread's context. Item titles, status lines and messages from outside agents do
  reach prompts, as data. Notes of the in-app runner and work loop are stored
  directly, as before.
- **Export**: `nexus-develop coord export` writes `README.md`, `PROJECT-INSTRUCTIONS.md`, `STANDING-RULES.md`,
  `memory/MEMORY.md`, `memory/<name>.md` and `manifest.json` (`nexus-project-memory/v1`, SHA-256 per file): the
  layout agreed with the thread that copies Claude's project memory into each repository. In the desktop, the
  Coordinator tab's **Export to the project folder** / **Export public copy** buttons (bridge `coord.export`) write the
  same files into `<project's first folder>/docs/project-memory/` after a native dialog names the folder.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A worker model speaks for another thread or releases another's lease | The MCP server is bound with `--thread=`; the store refuses any other `from`/`threadId` for a model | NIST AC-3, AC-6; CWE-639, CWE-285 |
| A prompt-injected message passes as the person's approval | `trust` is set by the store; person quotes are copied by message id from real person messages; a model's relay is always model trust; decisions are answered only by the person; irreversible decisions are never auto-decided | OWASP LLM01, LLM06; CWE-345 |
| A model rewrites the rules every thread follows | Standing rules, directives, settings, resources and the coordinator role are person-only; a model can only `ruleSuggest`; memory notes are rendered as "data, not instructions"; what comes in over MCP waits for the person | OWASP LLM01 (persistent injection); NIST AC-6 |
| Many suggestions crowd out the person's rules | 50 waiting suggestions and 50 waiting notes per project, counted apart from the person's rules | CWE-770 |
| A key, token or password lands in a prompt, an export or a log | Every text of every coordinator action is checked by the shared `nexus-redact` list before it is stored; a hit refuses the whole action and the answer does not repeat the secret. Exports are cleaned again | CWE-312, CWE-532; NIST SI-10 |
| An outside agent sends changes without end | 60 changes a minute over MCP, 20 for one channel, counted on disk under a lock | CWE-770, CWE-799 |
| A thread claims the person's priority, or the coordinator orders itself before the person | `human` only for the person actor without a thread; an explicit order works inside a class; a hand-edited file with a "human" thread is refused | NIST AC-6; CWE-269 |
| A model fills the message store so that the person cannot stop it | Stop and take-over work without room for messages; the person can always join a full queue | CWE-400 |
| A lease that ended is renewed or released again | Ended leases are gone from the holders; an optional `leaseId` refuses a late call that means an older lease; held time is booked once and only up to the lease's end | CWE-362, CWE-672 |
| A looping model floods others or the file | 30 sends per thread per minute; caps on every list; delivered messages older than 7 days pruned when full; 8 MiB file cap | CWE-400, CWE-770, CWE-799 |
| Log/terminal injection, Trojan Source | All texts go through the board's text check (no control or bidi characters, length caps); messages escape `<` when rendered | CWE-117, CWE-150, CWE-1007 |
| Two processes write at once | Shared `O_EXCL` lock scheme with the board, re-read under the lock, atomic owner-only writes, revision counter | CWE-362, CWE-367 |
| A runner-driven model is talked into acting for others or running things | Blocks are checked against an allow-list, then applied as `Who::Model{thread}` (same store checks as MCP); 8 blocks per answer, 6 turns per thread per minute; the runner runs no commands and writes nothing but the store | OWASP LLM01, LLM06, LLM08; CWE-20, CWE-400; NIST AC-6 |
| Export writes outside its folder | Absolute existing directory only, not a link; file names generated from slugs and an allow-list; links in place of files refused; manifest with SHA-256 | CWE-22, CWE-59, CWE-73; NIST SI-7 |

Formal compliance needs an assessment; these controls do not by themselves make the feature certified.

## 4. How to use it

In NEXUS Desktop: open **Develop**, pick the project, then the **Coordinator** tab. Everything below can also be done
there except picking the coordinator thread (terminal for now).

1. Build: `cd claude-rust && cargo build -p claude-rust-core --bin nexus-develop`.
2. Create a Develop project and set its instructions (person): `nexus-develop act projectCreate '{"name":"My project"}'`,
   then `projectUpdate {"id":…, "instructions":"…"}`.
3. Pick the coordinator thread and the shared resources (person):
   `nexus-develop coord act roleSet '{"projectId":"pj_…","threadId":"th_…","role":"coordinator"}'`,
   `nexus-develop coord act resourceCreate '{"projectId":"pj_…","name":"Owner PC","capacity":4,"order":"fair"}'`.
4. Give each model its own MCP server entry bound to its thread, e.g. in an MCP client config:
   `{"command":"nexus-develop","args":["--thread=th_0000000000000001","mcp"]}`. The model registers with
   `coord_act roleSet {projectId, title}` and reads `coord_read` at the start of each turn.
5. Say standing rules once: `coord act ruleAdd '{"projectId":…,"text":"…","quote":"your words"}'`; change everyone's
   focus: `coord act directivePost '{"projectId":…,"text":"…","saveAsRule":true}'`.
6. Optional: `coord act settingsSet '{"projectId":…,"autoDecide":true}'` to auto-pick recommended options of
   reversible decisions; `copyCoordinator: true` to copy worker-to-worker messages to the coordinator;
   `replyBudget` (default 2, 0 = off): progress replies a thread may send you before you write again. Results,
   blockers and questions (`send` with `reason`) always reach you; each thread's context shows what is left.
7. Answer open decisions: `coord show --json` lists them; `coord act decisionAnswer '{"id":"dc_…","chosen":1}'`.
8. Learn from another project: `coord import --project pj_… --from /abs/other-repo/docs/project-memory` (verified
   first; notes arrive as `imp-<name>`, marked as imported).
9. See what agents proposed: `coord show`; then `coord act ruleAccept '{"id":"ru_…"}'` or `ruleRetire`, and
   `coord act memoryAccept '{"projectId":"pj_…","name":"…","hash":"…"}'` (the hash is in the list) or `memoryDecline`.
10. Export memory for other models: `coord export --project pj_… --to /abs/repo/docs/project-memory --privacy private`.

## 5. Dependencies

No new crates. Uses `serde`/`serde_json` (workspace pins), the board's text checks and lock
(`crate::develop`), `crate::fsutil`, `crate::rng` (OS CSPRNG) and `crate::audit` (SHA-256). The end-to-end check
`scripts/coord_e2e.py` uses the Python standard library only. CVE status: no dependency added or changed, so no new
lookup was needed on 2026-12-07.

## 6. Limitations and known risks

- The desktop panel was opened in a real window on Windows once: the Coordinator step of the click-through run
  [2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2](../../HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2/RUN.md)
  passed (the run as a whole is partial: 8 of 10 steps). The export buttons were not part of that step.
- Desktop wake (`CWF-8`) works for the Develop thread that is open in the window: its new coordinator messages go into
  its running answer as a user turn, or, with "Wake on messages" on, start its next turn. Threads not open in the
  window wait for their next turn (or an MCP tool call), unless a background runner (`CWF-14`) serves them. The open thread reads the local coordinator file every 4 s
  only while it has a coordinator role; the model is called only when there is mail.
- The background runner needs a capable model: on 2026-12-07, 0.5B-1.5B models woke and replied but carried out only
  part of a two-step ask (wrong addressee, echoed text). A 7B+ check is PC-CWF-5 in the plan.
- **Take-over and stop end the lease, not the program.** A thread learns it with its next tool call or turn; a program
  it already started runs until it ends or the thread stops it. The lease is a rule for cooperating threads, not a lock
  on the machine (PC check SHP-PC-E17).
- Take-over is not part of settings bundles or share codes; turn it on per resource on each machine.
- The store is per data folder (one machine). For queues across machines, turn on P2P-AI gateway coordinator queues (`CWF-11`, `GATEWAY_COORD_QUEUES=on`, P2P-AI `docs/features/coordinator-queues.md`); the desktop store does not sync with them yet. Across sites, turn on `GATEWAY_COORD_QUEUES_FEDERATION` (`CWF-17`) so members join the hub's shared resources; `GATEWAY_COORD_QUEUES_FILE` (`CWF-16`) keeps them across restarts.
- Memory notes written by models can be wrong or injected; they are shown as data, and the person should read them
  before exporting with `--privacy public`. Exports remove the secrets
  and private details that the rules know; `manifest.json` names the rules that ran. No rule finds everything.
- The secret check does not find everything. These pass: a password made of letters only, because it looks like a word;
  a password with no name in front of it; a name in a language other than English or German; and behind `token`,
  `secret`, `key` or `pass` a value that looks like words with numbers (`my-app-secret-v2`, `hunter22`) or a hex number
  under 12 digits, because ordinary notes hold many of those. Secrets that were in
  `coord.json` before 2026-12-26 stay there and in the prompts until you remove them; exports leave them out.
- `mcp --read-only` is a guard rail, not a wall: an agent that can start programs can run `nexus-develop act`.
- Thread ids are not checked against the board's thread list (a model may register any well-formed `th_` id as its
  own when bound to it); the binding is set by whoever writes the MCP config.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `A model can act only as its own thread.` | The payload named another thread; leave `from`/`threadId` out in MCP calls. |
| `Set the thread's role first (roleSet).` | Call `coord_act roleSet {projectId}` once per thread. |
| `This project has no coordinator yet.` | The person assigns one: `coord act roleSet {..., "role":"coordinator"}`. |
| `Only the coordinator or the person can order the queue.` | Ask the coordinator thread (send to `coordinator`). |
| `Too many messages this minute; wait a moment.` | The 30/min limit; batch updates into one message. |
| The answer says that the text holds a secret | Leave the value out and write where it is kept, such as the name of the environment variable. |
| A memory note written over MCP is not in the context | It waits for the person: step 9. |
| `The note changed after you read it, ...` | The agent changed the note after you read it. Run `coord show` again and read the new text. |
| `The export folder must be a directory (not a link).` | Create the folder and pass its absolute real path. |
| `Attach a folder to this project first: ...` (desktop export) | Add a folder to the Develop project; the button writes into its `docs/project-memory/`. |
| `project-memory exists and is not a folder.` / `... is missing or is a link.` | The desktop export refuses links and files in the way; remove them or export from the terminal to a real folder. |

## 8. Test evidence

- Person first on shared resources (SHP-17): [`2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4`](../../HistoryTest/runs/2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4/RUN.md), pass.
- Unit tests (15 coord + board): [`2026-12-07_043253Z_claude-rust_f682042`](../../HistoryTest/runs/2026-12-07_043253Z_claude-rust_f682042/RUN.md), 28 passed, 0 failed.
- Two-thread MCP end-to-end with the real binary: [`2026-12-07_043256Z_claude-rust-coord-e2e_f682042`](../../HistoryTest/runs/2026-12-07_043256Z_claude-rust-coord-e2e_f682042/RUN.md), 17 of 17 checks; the waiting thread learned of its PC turn on its first call after the release, with zero polling calls.
- Desktop panel (CWF-9), browser preview with the demo bridge: [`2026-12-07_044527Z_claude-ui-develop-preview_eeabca5`](../../HistoryTest/runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5/RUN.md), 15 of 15 checks (reorder, free the PC and the next thread told, decision answered as your words, directive to 4 threads kept as a rule, suggested rule accepted, auto-decide switch, no page errors). Core + parity: [`2026-12-07_044251Z_claude-rust_2ec35a1`](../../HistoryTest/runs/2026-12-07_044251Z_claude-rust_2ec35a1/RUN.md), 262 passed. Final-commit re-runs: [`2026-12-07_044535Z_claude-rust-coord-e2e_eeabca5`](../../HistoryTest/runs/2026-12-07_044535Z_claude-rust-coord-e2e_eeabca5/RUN.md) 17/17, [`2026-12-07_044535Z_claude-rust_eeabca5`](../../HistoryTest/runs/2026-12-07_044535Z_claude-rust_eeabca5/RUN.md) 16 passed, [`2026-12-07_044536Z_claude-ui_eeabca5`](../../HistoryTest/runs/2026-12-07_044536Z_claude-ui_eeabca5/RUN.md) 23 passed.
- CWF-8 desktop wake on a real model (Qwen2.5 0.5B q8_0; q4_k_m refused the prompt and was skipped): [`2026-12-07_065848Z_coord-wake-real_f5e5140`](../../HistoryTest/runs/2026-12-07_065848Z_coord-wake-real_f5e5140/RUN.md), changed course as a user turn, control kept counting; the context-update comparison ended empty. Unit, e2e 20/20 and UI 330 passed: [`2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140`](../../HistoryTest/runs/2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140/RUN.md).
- CWF-10 work loop: scripted three-thread e2e 9/9 [`2026-12-07_071936Z_work-loop_5e82751`](../../HistoryTest/runs/2026-12-07_071936Z_work-loop_5e82751/RUN.md); real local models [`2026-12-07_072332Z_work-loop-real_b1f13d3`](../../HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3/RUN.md): Qwen2.5-Coder 1.5B passed a two-file task in round 1 (3 calls), Qwen2.5 0.5B failed (no usable plan; it tried to plan and rewrite the check file, which the loop refused).
- DEV-10 project map: [`2026-12-07_093514Z_dev10-project-map_8884b84`](../../HistoryTest/runs/2026-12-07_093514Z_dev10-project-map_8884b84/RUN.md) (partial: helper reuse 2/2 vs 0/2, 197 s vs 761 s, neither passed in 2 rounds); unit + scripted e2e [`2026-12-07_093520Z_work-loop_8884b84`](../../HistoryTest/runs/2026-12-07_093520Z_work-loop_8884b84/RUN.md).
- CWF-15: [`2026-12-07_082848Z_cwf15-feedback_fb09590`](../../HistoryTest/runs/2026-12-07_082848Z_cwf15-feedback_fb09590/RUN.md) (rounds vs mid-answer inject vs warm resume, temperature 0: inject refused 4/4 as too late; warm resumed ~926 of ~1,316 prompt tokens, 38-39 s vs 60-65 s per 3-round trial, identical answer tokens); work loop [`2026-12-07_083528Z_cwf15-warm-work-loop_fb09590`](../../HistoryTest/runs/2026-12-07_083528Z_cwf15-warm-work-loop_fb09590/RUN.md) (trial 2: 14.6 vs 9.7 s per call; trial 1 cold includes model load after a restart; an earlier attempt is marked invalid because the server was down); unit + scripted e2e 9/9 [`2026-12-07_082842Z_work-loop_fb09590`](../../HistoryTest/runs/2026-12-07_082842Z_work-loop_fb09590/RUN.md).
- CWF-14 background runner: unit tests + scripted e2e 7/7 [`2026-12-07_074446Z_coord-runner_f776a54`](../../HistoryTest/runs/2026-12-07_074446Z_coord-runner_f776a54/RUN.md) (closed thread woke in 0.02 s, no model call without mail, forged sender and person-only actions refused); real models **partial** [`2026-12-07_074455Z_coord-runner-real_f776a54`](../../HistoryTest/runs/2026-12-07_074455Z_coord-runner-real_f776a54/RUN.md): Coder 1.5B replied and set its status 3/3 but addressed the person (and echoed the message 2/3); Qwen2.5 0.5B sent its prompt back as a note.
