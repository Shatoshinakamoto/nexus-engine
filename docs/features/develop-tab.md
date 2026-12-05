# Develop tab: projects, threads, goals, checks and credits driven by your models

Plan and task ids: [DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) (`DEV-1`..`DEV-12`).
Added 2026-12-05. Status: **Experimental** (badge in the sidebar).

## 1. Overview

The Develop tab is where a project is planned before and while it is built. It is laid out like the Claude
desktop app (2026-12-05 redesign, owner request):

- **A left rail** on every section: **New chat**, search, **Chats / Projects / Artifacts**, **Starred**, every
  project with its chats and subthreads as a tree, **Recents**, and **Archived**. The tree follows the section you
  are in, so under Brainstorm & Research it lists the project's brainstorm and research chats, under Plan its
  planning chats, under Agents & swarm the orchestrators with their subagents.
- **A mode bar** at the top (like Claude desktop's mode switcher) for the sections below.
- **The project page**: "How can I help with …?" composer, **prompt cards**, the project's chats, and a
  **Project knowledge** column: **Instructions** (sent with every chat; only you can change them), **Knowledge**
  (files in the project folders and https links), folders, the board as the project's memory, and recent
  artifacts. Star, Settings and **Archive** sit in the project menu.
- **The open chat**: Claude-style messages (your messages in a bubble, replies in a serif face) with Copy, Retry
  and **Edit and resend**; the **"Context shrank"** notice with **Compact now**; subthreads; prompt cards while
  empty; and an **artifacts pane** on the right for the documents and code the model saved (`noteAdd` with kind
  `artifact`).
- **The composer's environment bar**: model, **Ask / Plan / Auto** mode (Ask never changes the board; Plan lists the
  reply's board changes for you to apply; Auto applies them), run settings (temperature, context size), attached
  folders and knowledge, and a **context ring**. The ring opens the **Context window** panel: what fills the window
  by part (board rules, instructions and knowledge, board summary, compacted summary, messages, reply reserve, free)
  and what would be left out. **Compact** has the model summarise the chat and continues from the summary.
- **Add to the answer**: while a reply is being written, the composer adds your text to it (interrupt now, add as
  context, or after this answer), using NEXUS mid-prompt injection.
- What came from which app, and why, is in the plan's feature map
  ([`DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md`](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) §3a).

It keeps, per project:

- **Chats (threads)** with subagent and swarm threads under their parent.
- **Brainstorm & Research** notes side by side.
- **Plan · Todos · Goals · Roadmap**: a FocusQueue-style queue ("Today's focus", "Rest of queue", "Review",
  "Blocked & triage") over a four-column split view, each item linked to the threads working on it.
- **Checks**: commands that prove a goal is done, including your GitHub Actions steps run locally.
- **Credits**: a scan for borrowed code and ideas, AI review on a local model, and a CREDITS.md export.
- **Routing** (only with a P2P-AI gateway connection or dev-orchestrator mode): routing modes and tier ladders.
- **Project**: name, workspace folders, docs folder, dev-orchestrator switch, terminal and MCP setup.

You never have to click through it: in any Develop thread, text the model ("add a goal to ship X with a checklist and
a test check", "move the CLI roadmap item to now", "save what we found as research notes") and the board updates.

A separate **IDE / ADE** tab (marked "Soon") is reserved for the P2P-AI-IDE.

## 2. How it works

```mermaid
sequenceDiagram
  participant You
  participant UI as Develop tab (claude-ui)
  participant Model as Local model (proxy / runtime)
  participant Core as App core (develop.rs)
  You->>UI: "Add a goal to ship the CLI"
  UI->>Model: system prompt with the board summary + your message
  Model-->>UI: answer ending in a nexus-develop block
  UI->>Core: develop.act(itemAdd, payload, as model)
  Core->>Core: validate, apply model limits, lock, write board.json
  Core-->>UI: new record, revision
  UI-->>You: "Board updated from the reply: itemAdd"
```

- **Board file:** `<NEXUS Desktop data folder>/develop/board.json` (owner-only), see
  [the file reference](../files/develop-board.md).
- **Bridge methods:** `develop.get {projectId?}` and `develop.act {action, payload, as?}`
  (`claude-rust/core/src/develop_bridge.rs`). Four actions need the window: `checkApprove` (native dialog),
  `checkRun`, `creditScan` and `importWorkflows` (need an attached workspace folder).
- **Chat protocol:** a reply may end with

  ````text
  ```nexus-develop
  [{"action":"itemAdd","payload":{"projectId":"pj_…","kind":"goal","title":"Ship the CLI","priority":2,"checklist":["Agent loop","Media commands"]}}]
  ```
  ````

  Only `projectCreate`, `projectUpdate`, `threadCreate`, `threadUpdate`, `noteAdd`, `noteUpdate`, `itemAdd`,
  `itemUpdate`, `itemMove`, `checkAdd`, `checkUpdate`, `creditAdd`, `creditUpdate` are accepted from a reply, at most
  24 per reply, 64 Ki characters per block (`claude-ui/src/lib/develop.ts`).
- **Terminal and MCP:** [`nexus-develop`](../commands/nexus-develop.md) reads and changes the same board; its `mcp`
  mode gives any MCP client two tools, `develop_read` and `develop_act`.

### Queue rules

| Rule | Effect |
|---|---|
| Dependencies | An item whose `dependsOn` items are not done cannot start: moving it to `now` puts it in `blocked`. Finishing the last dependency moves it back to `queued`. Loops are refused. |
| Done needs evidence | An item with linked checks becomes `done` only when every linked check's last run passed with the command you approved. You can still choose "Mark done anyway" (your completion signal). |
| Model claims | A model's "done" without passing checks goes to `review` for you to confirm. |
| Today's focus | Items in `now` first, then the highest-priority queued items, five in total. |

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model (or a prompt-injected file it read) asks for destructive changes | Model actor: cannot remove projects, change routing, approve or run checks, confirm credits or force done; replies are parsed as JSON only, allow-listed, capped | OWASP LLM01/LLM06, NIST AC-6, CWE-95 |
| A check command harms the machine | Runs only after a native dialog shows the exact argv and folder; approval bound to the SHA-256 of argv + folder; any change clears it; argv without a shell unless the approved argv names one; reduced environment (no keys); time limit; one run at a time | CWE-78, CWE-862, CWE-367, CWE-526, NIST CM-7 |
| Path tricks | Work folders are relative, no `..`; the resolved folder must stay inside the attached folder; the credit scan uses the Workspace walker (no links followed, secret files skipped) | CWE-22, CWE-59, CWE-200 |
| Oversized input | Text, list and record caps; 16 MiB board; 64 KiB output tail; scan byte and finding caps | CWE-400, CWE-770 |
| Terminal escape / bidi tricks | Control and bidi characters refused in board text; control characters stripped from check output | CWE-150, CWE-1007, CWE-117 |
| Two writers at once (app and `nexus-develop`) | O_EXCL lock file (stale after 30 s), re-read, revision bump, atomic owner-only write | CWE-362 |
| Links | Only http(s) sources and credit URLs are stored; only github.com links open from the app | CWE-601, CWE-79 |
| A model rewrites the project's standing instructions (persistent prompt injection) or hides work | Project instructions, knowledge and archiving are person-only in the shell; models may star and add artifacts only | OWASP LLM01, NIST AC-6 |
| Artifact content (model output) | Markdown through the safe renderer (no raw HTML); every other format shown as plain text; nothing executed, mermaid shown as source | CWE-79, CWE-94 |
| Knowledge entries | https links, or relative paths without `..`; files are still read only from attached folders | CWE-22 |
| Plan mode's Apply button turns model text into person-level changes | Apply always uses the model actor, so a click never widens what the reply may do; Ask mode ignores blocks | NIST AC-6, OWASP LLM06 |
| A compaction reply carries board actions | Compaction replies are never parsed for actions; the summary is capped in the system prompt | OWASP LLM01, CWE-400 |
| Accountability | Check approvals (approvals log) and runs are written to the hash-chained activity log | NIST AU-2, AU-10 |

This is code written to these controls; it is not an assessment or a compliance claim.

## 4. How to use it

1. Open **Develop** in the sidebar. Under **Projects** in the rail, create a project.
2. On the project page, set **Instructions** and add **Knowledge** (paths like `docs/README.md` or https links).
   Open **Settings** in the project menu to list workspace folders and the docs folder.
3. Type in the project page's composer (pick **Planning** as the kind) or press a prompt card, for example "Plan
   the NEXUS CLI: goals, a roadmap, todos with checklists, and checks for each goal". The chat opens and the board
   fills in. Ask "save that as an artifact" to keep a document beside the chat.
4. In **Checks**, attach the project folder, press **Import GitHub Actions** (optional), then **Review and approve**
   each check you trust and **Run**. Goals with linked checks can now be finished.
5. In **Credits**, choose **AI review** (default) or **Local scan only**, press **Scan**, confirm the suggestions,
   and copy the CREDITS.md table.
6. On a P2P-AI gateway (or with dev-orchestrator mode on), set the **Routing** mode and tier ladder and copy the JSON
   into the gateway's routing config.

## 5. Dependencies

No new third-party dependencies. Uses the pinned workspace crates `serde 1.0.229`, `serde_json 1.0.154`,
`regex` (linear time), `tokio 1.54.1` (`process`), `url`, and the React 19.3.1 UI already in `claude-ui`.
CVE status: `npm audit` for `claude-ui` reported 0 vulnerabilities on 2026-12-05 (`npm ci` output).

## 6. Limitations and known risks

- The routing policy is stored and exported; the P2P-AI gateway does not read it yet (DEV-8, P2P-AI roadmap).
- AI credit review relies on a local model's honesty; suggestions must be confirmed. The scan only finds marked or
  linked borrowings; copied code without a marker needs DEV-12 (fingerprinting).
- Token counts are estimates (four characters per token).
- An approved check runs with your account's rights. Read model-proposed commands before approving.
- On Windows, programs such as `npm` are `.cmd` files; approve `cmd /c npm test` or `npm.cmd test`.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "Attach the project's folder first" | Attach it in Checks / Credits or Chat › Workspace (the app asks before attaching). |
| "Approve this check before it runs." | Press **Review and approve**; a changed command needs a new approval. |
| "The Develop board is busy" | `nexus-develop` held the lock; try again (a lock older than 30 s is taken over). |
| "Check … has not passed with its approved command." | Run the check, or use **Mark done anyway**. |
| A reply did not change the board | The callout lists skipped actions and why (unknown id, not allowed from chat, bad JSON). |

## 8. Test evidence

See the HistoryTest runs linked from the [plan](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) and the
[CHANGELOG entry of 2026-12-05](../CHANGELOG.md).
