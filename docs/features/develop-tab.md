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
- **Claude-style dark theme** (2026-12-06): the page uses a warm dark palette close to Claude desktop's dark theme
  (background `#262624`, rail `#1f1e1d`, clay accent). The sun button in the top-right of the page switches it back
  to the app's own theme; the choice is kept on this computer.
- **Side panels, several at once** (2026-12-06): the chat header has toggles for **Context window**,
  **Subthreads**, **Artifacts**, **Progress** (the project's open todos and checks, those linked to this chat first)
  and **Environment** (model, mode, style, thinking, temperature, Bypass, folders, knowledge, tools). Any number can
  be open; choose **Stack** (one column) or **Side by side** (one column per panel). `Ctrl+Shift+P` hides or brings
  them back.
- **Composer extras** (2026-12-06): **+** attaches pictures (sent as PNG to vision models) and text or code files
  (sent as fenced data blocks, 64 KiB each, 4 at most; drag and drop works too); **Style** (Normal, Concise,
  Explanatory, Formal, Learning); **Think** (extended thinking: the model reasons in a folded *Thinking* block; on a NEXUS runtime model it also sets the runtime thinking budget, at least 1,024 thinking tokens, DEV-18);
  **Stop** (or `Esc`); **slash commands** `/context /compact /clear /mode /model /style /think /panels /export
  /rename /skill /help`; `@` opens the skills-and-files palette (NTI-38, below).
- **Chat actions** (2026-12-06): click the title to rename, export as Markdown, delete (asks once more), thumbs
  up/down on replies (kept on this computer only).
- **Bypass permissions** (2026-12-06): the fourth mode. See [Bypass permissions](#bypass-permissions) below.
- **Shortcuts**: `Ctrl+K` search chats, `Ctrl+Shift+O` new chat, `Ctrl+B` hide the sidebar, `Ctrl+/` list them
  (`Cmd` on macOS).
- What came from which app, and why, is in the plan's feature map
  ([`DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md`](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) §3a).

It keeps, per project:

- **Chats (threads)** with subagent and swarm threads under their parent.
- **Brainstorm & Research** notes side by side.
- **Plan · Todos · Goals · Roadmap**: a FocusQueue-style queue ("Today's focus", "Rest of queue", "Review",
  "Blocked & triage") over a four-column split view, each item linked to the threads working on it.
- **Checks**: commands that prove a goal is done, including your GitHub Actions steps run locally. Since 2026-12-07 Checks, Credits, Docs & summaries and (2026-12-26) [Sheets](nxs-sheets.md#the-sheets-panel) are sub-panels of the **Quality · Security · Speed** tab, next to the security, optimization and latency auditors ([quality hub](quality-hub.md)).
- **Credits**: a scan for borrowed code and ideas, AI review on a local model, and a CREDITS.md export.
- **Compare with an upstream file** (Credits, DEV-12): paste a link to one file on GitHub, GitLab, Codeberg or Gitea;
  the app reads that host's robots.txt, fetches only that file (512 KiB at most) and finds copied code in the
  attached folder with winnowing fingerprints (the MOSS method), even when no link or attribution was left. Matches
  show the file, lines and share of the upstream file, with **Suggest credit**. **Read the page into a Credits
  thread** (AI scraper mode) puts a public page's text into a note for a local model to summarise. Both need
  Connections on and the person's click; a model cannot start them. Limits: whitespace and letter case are ignored,
  but renamed variables hide a copy; only the one file you name is compared.
- **Routing** (only with a P2P-AI gateway connection or dev-orchestrator mode): routing modes and tier ladders.
- **Project**: name, workspace folders, docs folder, dev-orchestrator switch, terminal and MCP setup.

You never have to click through it: in any Develop thread, text the model ("add a goal to ship X with a checklist and
a test check", "move the CLI roadmap item to now", "save what we found as research notes") and the board updates.

The separate **IDE / ADE** tab chooses and opens an IDE and shares a project with it: [Choose your IDE](ide-chooser.md).
Below that it shows the attached folders, the local addresses and the command for the `nexus` command-line tool. The
proxy address on it is the one in Settings (port 11435 by default).

### Bypass permissions

Like Claude Code's *bypass permissions* mode, for the Develop board. Pick **Bypass** in the composer, choose 15, 30
or 60 minutes and press **Turn on**; NEXUS Desktop then asks once more in its own native dialog. While the window is
open, models in **this project's** chats may also `checkApprove` and `checkRun` its checks (and scan credits or
import workflows) without a dialog per command. A red banner shows the time left; **Stop bypass** ends it at once
(no dialog). When the time is up the chat works as Auto again.

Still refused inside the window: shell interpreters (`bash`, `sh`, `pwsh`, `cmd`, `env`, `xargs`, `wsl`, `busybox`,
...), inline code (`python -c`, `node -e`, ...), privilege raising (`sudo`, `su`, `doas`, `runas`, ...), commands that
delete, overwrite, rewrite history or publish (`rm -r` outside build folders, `git push --force`, `reset --hard`,
`clean -f`, SQL drops, cloud deletes, `npm publish`, ...; NTI-81, see [command-risk.md](command-risk.md)), checks that
came from an imported file (v1 text or [hand-off folder](handoff-folder.md)), and every
person-only action
(routing, project instructions and knowledge, removing projects, confirming credits, forcing done). Runs keep the
usual limits: inside the attached folder, reduced environment without keys, time limit, one at a time. Each model
approval and run is logged with decision `bypass`. The MCP server (`nexus-develop mcp`) never gets these powers.

### Connectors: GitHub, web search, Research, other services, Share

All of these use **Connections** (sidebar), which is off by default. Switch it on there first.

- **GitHub** (like Claude's "Add from GitHub"). On the project page, type `owner/name` (or paste the github.com
  address) under **GitHub** and press **Link**; the app checks the repository exists. In a chat, open **Connectors**
  (the lightning button next to **+**), press **Add files**, filter, tick up to 4 files and press **Add**. They go
  with the next message as fenced data. Public repositories need nothing; for private ones add a read-only
  fine-grained token as the key `GITHUB_TOKEN` under **Settings › Keys**. Only you can link repositories.
- **Web search.** Under Connections add a search service: a **SearXNG** instance with JSON output turned on, or
  **Brave Search** (address prefilled; add your key under Settings › Keys and pick it). Then turn **Web search** on
  in the Connectors menu. Each message you send is searched first, and the results go with it, numbered, so the model
  cites [1], [2]. A **Web** chip in the environment bar shows it is on; click it to turn it off.
- **Research.** Also reads the top 3 result pages (text only) and tells the model to answer as a short cited report.
- **Models on other services.** Each P2P-AI gateway or OpenAI-compatible provider under Connections adds its models
  to the model picker as `model · connection name`. The first message to a connection in each app run asks you in a
  native dialog. A **remote** chip shows the chat leaves this computer. Pictures never go to a connection.
- **Share.** The **Share** button in the chat header saves the chat as one HTML page (no scripts, no remote loads,
  attachments and web text left out) that you can send to anyone.

The user message shows only what you typed; attachments and web sources fold under **Attachments and web sources**.

### Providers and connectors (2026-12-06, DEV-30..32)

- **Browse providers** (Connections). 32 well-known providers (every API-key provider 9router lists that speaks the
  OpenAI API, plus OpenAI, Anthropic, Gemini, Groq, xAI, Mistral and others) and 262 more from the community
  models.dev catalog. **Use** fills the Add form with the address and the usual key name; you still press Save (the
  app asks) and store the key under Settings › Keys. Subscription logins (Claude Code, Codex, Copilot, Cursor, Kiro,
  Antigravity) are not offered: they reuse another app's sign-in outside its terms. Up to 64 connections.
- **Browse connectors** (Connections). Claude's default connectors first (GitHub, Slack, Microsoft Learn; Google
  Drive, Gmail and Google Calendar are shown but cannot be added, because Anthropic runs them for Claude only and
  there is no public address), then 22 vendors' own remote MCP servers from the official MCP Registry (Notion,
  Linear, Atlassian, Stripe, Sentry, Vercel, Figma, Canva, Airtable, GitLab, Supabase, Hugging Face, monday.com,
  PayPal, Postman, Webflow, Zapier, Cloudflare, DeepWiki, Exa). Any other remote MCP server can be added by hand
  with kind **Connector**.
- **Sign in.** A connector row has **Sign in…**: the app asks first, opens the service's sign-in page in your
  browser (OAuth 2.1 with PKCE), and keeps the tokens in its key store. **Sign out** forgets them. Connectors that use
  a key (GitHub, monday.com, Postman) take it from Settings › Keys instead. **Test** shows the number of tools.
- **Tools in chats.** In a Develop chat open **Connectors** and switch a connector on (per chat). The model sees the
  tool names and asks for a call in a `nexus-tool` block; the app asks you in a dialog that shows the tool and its
  arguments **every time**, then sends the result back folded under **Attachments** as data. At most 3 calls per
  reply and 4 rounds per message you send; declining every call stops the round.

### Local servers, GitHub alternatives and more connectors (2026-12-06, DEV-33..35)

- **Local model servers.** Browse providers starts with servers on this computer: LM Studio, Ollama, llama.cpp
  server, LocalAI, KoboldCpp, Jan, vLLM, text-generation-webui, GPT4All and AnythingLLM (each on its usual port).
  They are saved with kind **Local model server**, which may use plain http, but only to this computer or a
  private-network address (10.x, 172.16-31.x, 192.168.x). A key over plain http may only go to this computer. Their
  models appear in Develop's model picker like other connections.
- **GitHub alternatives.** The project page's **Repositories** card takes `owner/name` (GitHub) or
  `host/owner/name`: `gitlab.com/...` (subgroups allowed), `codeberg.org/...` and `gitea.com/...` work right away;
  a self-hosted GitLab, Gitea or Forgejo is added under Connections as a **Code server** first. Private repositories
  use the keys `GITLAB_TOKEN`, `CODEBERG_TOKEN`, `GITEA_TOKEN`, or the code server's own key.
- **More connectors.** 31 more vendors' own servers, each checked to answer on 2026-12-06, including the ones
  Antigravity and LM Studio offer (Neon, Netlify, Heroku, Google developer docs; Linear, Notion, Atlassian,
  Sentry), marked "also in ...". Browse providers also features 24 more providers from 9router's list
  (`registry/router9-providers.json`), 56 in all.

### Where connector tools run, and your limit on it (2026-12-26, TRC-5)

Every connector in the **Connectors** menu carries a badge. The app works it out from how the connector is started; a
server's own description never decides it.

| Badge | Meaning |
|---|---|
| This computer, in a sandbox | A local connector that this app starts under bubblewrap (Linux) or Seatbelt (macOS) |
| This computer | A local connector with no such sandbox, which is every one on Windows: it can read what you can read |
| Another service | A remote connector; the arguments of a call leave this computer |

**Where tools may run** sets a limit for that chat: *Anywhere* (the default), *On this computer only*, *On this computer, in
a sandbox only*, or *Not on this computer*. A connector outside the limit is switched off, and the model is not told
about its tools. The limit also goes with every request: the desktop core (`claude-rust/core/src/tool_place.rs`) works the
place out again and refuses with a reason before it starts a program, contacts a service or opens a dialog. An unknown
limit is refused. The approval dialog, the running line and the finished call name the place too.

What it does not do:

- It is a limit you put on your own chat, not a defence against a changed app window. The approval of each call stays.
- Each chat keeps its own limit until the app closes. After a restart it is *Anywhere* again.
- "Sandbox" here means the sandbox around local connectors. It is not a virtual machine: the program shares your kernel, and
  has the network if you allowed it. For containers and virtual machines see
  [contained-mcp-servers.md](contained-mcp-servers.md); those are servers of the MCP gateway, not of this menu.
- Tools that run on another person's machine are chosen in the P2P-AI network, not here.

### Local connectors: npx and uvx servers on this computer (2026-12-06, DEV-36)

Claude Desktop, LM Studio, AnythingLLM and Antigravity also run MCP servers as programs on the computer
(`npx -y @modelcontextprotocol/server-filesystem ...`, `uvx mcp-server-fetch`). NEXUS Desktop now does too:

- **Connections › Local connectors** adds one from nine pinned presets (Files, Memory, Sequential thinking,
  Everything, Playwright browser, Context7 docs, Fetch web pages, Git, Time) or a typed command line. The form shows
  the exact arguments, lets you share one folder (a full path; `/`, a whole drive such as `C:\` and a whole network
  share are refused), hand over keys from Settings › Keys as variables (for example
  `GITHUB_TOKEN`), and switch the network off. The sandbox carries out that switch, so on Windows and on Linux without
  bubblewrap it blocks nothing; the form, the list and the native dialog then say "not blocked".
- **Save** asks in a native dialog that shows every argument, key name, the shared folder, the network setting and
  the isolation. The first start in each app run asks again (unless you just saved it); **Check tools** starts it and
  lists its tools. Each tool call asks, like a remote connector's.
- In a Develop chat the local connector appears in the Connectors menu ("you approve each call"), with
  a badge that says where it runs.
- **Isolation.** On Linux with bubblewrap (`/usr/bin/bwrap`) the program sees the system read-only, a home
  folder that is empty but for the program folders on your PATH (read-only, for example `~/.cargo`, without its
  credential files) and a fresh `/tmp`; it can change only its own folder (`<data>/local-connectors/<id>`) and the folder you
  shared; it gets its own process, IPC and host-name namespaces, the network only when allowed, and it dies with the
  app. On macOS the program runs under the built-in sandbox (`/usr/bin/sandbox-exec`, Seatbelt): it cannot read
  your home folder except its own folder, the shared folder and its toolchain folders, can write only to its own
  folder and the shared folder, and gets the network only when allowed. On Windows each connector gets its own Job
  Object: the program and everything it starts end together (when stopped, idle or when the app quits), at most 64
  processes and 4 GiB of memory, but it can still read and change your files; the card and the dialog say so.
  **Low-integrity mode (DEV-36c, opt-in test mode):** set `NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1` before starting
  NEXUS Desktop. Each program then starts suspended with a restricted token (no admin rights) at low integrity, joins
  its Job Object, and only then runs. Windows refuses its writes to your files and registry; only its own folder
  (labelled low by the app) is writable. It can still read your files and use the network. Batch files are not
  started (cmd.exe re-parses their arguments); `npx` runs as `node.exe` plus npm's `npx-cli.js` from the same folder.
  Code: `claude-rust/core/src/win_sandbox.rs`.
  **Check on the owner's Windows PC (PRC-05, 2026-12-21, reported as 8 of 8 passed):** this run is not archived in
  `HistoryTest/`, so it cannot be looked up again here and should be repeated and archived. Reported result —
  the child runs at Low Mandatory Level with Administrators deny-only; a write inside its own folder succeeds while a
  write to another folder or to `Documents` is refused (the same write at normal integrity works); closing the Job
  Object ends a running program in ~50 ms; a missing program gives a plain error. **Known setup requirement:** the
  app labels the program's own folder writable-at-low by adding a low-integrity mandatory label (SACL) to it, which
  needs `WRITE_OWNER`/`WRITE_DAC` on that folder. A folder that only *inherits* Modify rights (how fixed-drive
  folders such as `A:\…` are commonly set up) makes the label step fail with Windows error 5 (access denied); the
  app's error text already explains this. Fix: give your account Full Control of that folder, or point the test at a
  folder you own outright.
- Programs are started directly, never through a shell. Shells, `sudo` and inline code (`node -e`, `python -c`) are
  refused, as are variables that change how programs load code (`PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`,
  `PYTHONPATH`, ...). At most 12 are saved and 4 run at once; idle ones stop after 15 minutes.

### Claude desktop parity (2026-12-06)

| Claude desktop / Claude Code | Develop |
|---|---|
| Sidebar: New chat, search, projects, starred, recents, collapse | Yes (rail; `Ctrl+B` hides it) |
| Projects: description, instructions, knowledge, archive | Yes (person-only instructions/knowledge) |
| Artifacts beside the chat | Yes (Artifacts panel; text only, nothing executed) |
| Context indicator, `/context`, `/compact` | Yes (ring, Context window panel, Compact) |
| Permission modes Ask / Plan / Auto / Bypass permissions | Yes (Bypass is time-limited and person-opened) |
| Several side views at once | Yes (stack or side by side) |
| Model picker, styles, extended thinking | Yes (thinking is prompt-based; see limits) |
| Attach pictures and files, drag and drop | Yes (pictures as PNG; text/code files) |
| Copy, retry, edit and resend, stop, feedback | Yes (feedback stays local) |
| Rename, delete, export chat | Yes (Markdown export) |
| Slash commands, keyboard shortcuts | Yes (list above) |
| Subagents / subthreads | Yes (Subthreads panel, Agents & swarm) |
| Web search and Research | Yes (DEV-26): through your own SearXNG or Brave Search connection; Research also reads the top 3 pages |
| Connectors menu | Yes (DEV-28): Web search, Research, GitHub, Develop board, Connections. Picking other MCP servers per chat is not built |
| Add from GitHub | Yes (DEV-25): link repositories on the project page, pick up to 4 files per message |
| Models on other services | Yes (DEV-27): models on saved P2P-AI gateways and OpenAI-compatible providers appear in the model picker |
| Share | Yes as a file (DEV-28): a standalone page with no scripts; no cloud link by design |
| Voice dictation | **Dictate** button in the Develop composer (DEV-29): speech is turned into text by the local runtime and added to the message box for you to check and send. **Read aloud** on each answer (DEV-29b) speaks it through the local runtime's text-to-speech; code blocks are skipped. |
| Compare models | **Compare** on the last answer (DEV-17, like Google AI Studio's compare mode and Arena): pick another local model; it answers the same prompt with the same earlier messages; both answers show side by side with their receipts (tokens in and out, time, tokens saved); **Use this one** puts that answer in the chat and switches the chat to that model, **Keep this one** closes the pane. Local models only. |
| Task cards with diffs | With a folder attached, a model may propose whole files in ```nexus-file path="…"``` blocks (DEV-19, like Codex task cards). The answer shows a **Changes** card: each file as a diff against the folder, **Keep** (saved through the reviewed save, which asks in a native dialog showing the diff), **Discard**, **Undo** after Keep, and **Run checks** for the checks linked to the chat's board items, so the item can only be marked done once they pass. |
| Memory across chats | The project board is the memory; no separate personal memory |

### Import from the P2P-AI IDE (G-20, 2026-12-08)

The IDE's Agent workspace and Develop keep the same kinds of records. In the IDE press **Share with NEXUS Develop**,
type the Develop project id and copy the JSON; in Develop open the project's **Settings** and paste it under
**Import from the P2P-AI IDE** (or run `nexus-develop act boardImport - < file`). Ids keep their 16 hex characters,
so a run or artifact naming an item in one app names the same item in the other, and importing again updates the
records. Check approvals and results never come along: approve each check again here. Items done in the IDE arrive in
review until their checks pass here. Code: `claude-rust/core/src/develop_import.rs`.

### Editable boards (G-17, D25/D26)

Plan has four boards (Planning, Todos, Goals, Roadmap) over the board store, laid out after FocusQueue (credited in
[CREDITS.md](../../CREDITS.md)). Tick **Edit boards** (opt-in, off at each start) to Move up/down within a column, edit a
card's title and detail, and **Move to board**. Same `itemUpdate`/`itemMove` actions, same gates; no new route.
Tests: `claude-ui/tests/develop.test.ts` (`reorderValue`, demo `itemMove` order).

### Project view marks and footer (NTI-38 part 1, 2026-12-13)

Ideas from LM Studio Bionic's session list and footer (public screenshots only, no code):

- **Rail marks.** Each chat row in the left rail shows a spinner while its model is answering and a dot when an answer
  arrived that you have not opened yet (also in Starred and Recents). Opening the chat clears the dot. Chats that
  already had answers when the window opened count as read. The "seen" state lives in memory only
  (`claude-ui/src/lib/thread-activity.ts`); nothing is saved and no message text is read for it. An exclamation mark
  means that the chat waits for your decision (next section).
- **Footer.** Next to the attached-folder and knowledge counts, the chat footer shows the **branch** of the first
  attached folder and the chat's **role** (its kind, plus "coordinator" or "worker" when the coordinator gave it a
  role). The branch comes from the read-only `quality.head` bridge method, which now also returns `branch`: the shell
  reads `.git/HEAD` only (`audit_kit::git_branch`), runs no git, refuses a linked HEAD and shows only names made of
  letters, digits and `._/-` (no `..`, at most 200 bytes). A detached HEAD or a folder that is not a git checkout shows
  no branch chip.

### Answers that end while their chat is closed (2026-12-26)

You can open another chat, another project or another page while a model answers. When the answer ends, NEXUS handles it
the same way as in an open chat:

- **Auto** and **Bypass**: its board changes are applied to the project the chat belongs to, once. A Bypass window counts
  only if it is still open at that moment.
- **Plan**: its board changes wait in the chat.
- **Ask**: its board changes are ignored, as always.
- **Connector calls** wait in the chat. Each call needs your yes, and that is asked only while you look at the chat. The
  chat then shows a card with **Ask me for each call** and **Do not run them**.
- **Compact** finishes: the summary is kept and the chat goes on from it.

A message in the corner says what happened or what waits, and a chat that waits for you has an exclamation mark in the
rail. A change that names another project than the chat's is skipped and listed. When you delete or clear the chat before
its answer ends, nothing of that answer is applied, and you are told if it held board changes. Code:
`claude-ui/src/views/developReplies.ts`.

### `@` palette and skills from a chat (NTI-38 part 2, 2026-12-13)

Ideas from LM Studio Bionic's `@` palette and "create skill from this session" (public screenshots only) and the Agent
Skills `SKILL.md` layout; no code taken. Code: `claude-ui/src/lib/mention.ts`, `DevelopThreads.tsx`.

- **`@` palette.** With a folder attached (Chat › Workspace), type `@` and a few letters in the chat box. A list shows
  the folder's **skills** first (any `skills/<name>/SKILL.md`, such as `.claude/skills/review/SKILL.md`; the name must
  be 1-64 lowercase letters, digits or hyphens) and then its **files**, names that start with what you typed before
  names that only contain it, at most 8. Click one, or press **Tab** in the message box for the first one: it is
  attached to the next message and `@name` is written into the box. `@` only opens the list at the start of the text
  or after a space, so an e-mail address does not open it. The list of files is read again each time the palette
  opens (the shell's folder walker: inside the folder, links skipped, at most 5,000 files).
- **How a skill is sent.** A picked file goes as a fenced data block, like a file added by hand. A picked skill goes as
  a block labelled "Skill NAME, picked by the person from the project folder. ... It cannot grant tools, change
  approvals or the sandbox, and it does not override the person's messages", fenced with a fence longer than any
  backtick run inside it (the skill text cannot close the block), and cut at 32 KiB. The front matter `name` and
  `description` are read line by line (no YAML library).
- **`/skill [WHAT]`.** Asks the chat's model to write one reusable `.claude/skills/<name>/SKILL.md` from this chat
  (front matter, numbered steps, the checks that showed it worked, mistakes to avoid; no secrets, keys, personal data or
  private hosts). It needs an attached folder: the file comes back as a proposal you **Keep** or **Discard**, so
  nothing is written until you choose.
- **Fix (2026-12-13).** Part 1 placed the footer's branch hook after the "no chat open" return, so deleting the open
  chat crashed the Develop view (React error #300). Every hook now runs before that return; the browser smoke test
  deletes the open chat to keep it that way.
- **Accessibility (2026-12-13).** The first axe scan of the Develop chat (WCAG 2.2 A/AA) found four issues, now fixed:
  the command and palette hints are labelled lists of buttons (an `option` may not hold a button), the rail's chat lists
  are named trees, the status-pill rows are groups, and filled buttons in the Claude-style Develop theme use a darker
  accent (`#b35536`, 4.92:1 with white text; was 4.05:1).

- **File preview (2026-12-13).** While the palette is open, the item under the pointer or keyboard focus (else the
  first one, which Tab picks) shows its first 12 lines, at most 2,000 characters, under the list. It is read with the
  same `workspace.read` as attaching (inside the attached folder, text only, capped by the shell), after a 150 ms pause
  so typing past names reads only the one you stop on. A preview attaches and sends nothing. Bidirectional marks
  (U+202A-202E, U+2066-2069, LRM/RLM, ALM), zero-width characters, control characters and lone surrogates show as a
  visible replacement mark, so a file cannot look different in the preview from what the model reads ("Trojan Source",
  CWE-451); the text is rendered as plain React text (CWE-79). Code: `previewText` in `lib/mention.ts`. Evidence:
  `HistoryTest/runs/2026-12-13_021556Z_claude-ui_13df688` (553 unit tests passed),
  `HistoryTest/runs/2026-12-13_021820Z_claude-ui_d319159` (239 browser checks passed, light and dark; the run before it,
  `..._021615Z_claude-ui_13df688`, had one unrelated axe timing failure on a fading toast, fixed in the smoke helper).

- **Skills from other folders (2026-12-13).** Skills made for other apps, such as Claude Code's `~/.claude/skills`, can
  be used in a chat: attach that folder to the chat too (Chat › Workspace › attach; attaching is the consent, and
  detaching withdraws it). The palette then lists the first attached folder's skills and files, and only the **skills**
  of every other attached folder (any `skills/<name>/SKILL.md`, or `<name>/SKILL.md` when the folder itself is named
  `skills`), each marked "from FOLDER". Plain files from the other folders are never listed, so attaching a skills
  folder does not put its other files in reach of `@` (least functionality, NIST CM-7). A picked skill is read from its
  own folder with the same `workspace.read` (inside that folder, text only, capped) and sent in the same fenced
  "picked by the person" block as above, so it cannot grant tools or change approvals. Nothing is scanned outside the
  folders you attached. Code: `paletteFrom` and `skillNameIn` in `lib/mention.ts`. Evidence:
  `HistoryTest/runs/2026-12-13_023832Z_claude-ui_3a7079f` (556 unit tests passed),
  `HistoryTest/runs/2026-12-13_023851Z_claude-ui_3a7079f` (245 browser checks passed: the smoke test attaches a
  `skills` folder, checks "review from skills" in the palette with axe, and Tab attaches "skill review").
- **A skill from the community (CSH-46, 2026-12-22).** "Attach in Develop" on the card "My community items" (Swarm page)
  attaches the folder of that one skill to the open chat. A folder with a `SKILL.md` at its top is then listed as one
  skill with the folder's name. Only this folder is attached, so no other skill comes into the chat's reach (NIST AC-6).
  Its scripts are files like any other here: attaching runs nothing. See
  [community-sharing-hub.md](./community-sharing-hub.md), section 4g.

`NTI-38` is done.

### Converge with the code (NTI-82, 2026-12-13)

Below the four boards, **Converge with the code** compares the attached project folder with each item's acceptance
lines (`file:`, `symbol:`, `test:`, `text: "..." in PATH`, `check:`) and adds a `Left: <title>` item in Triage for each
item that is not built yet, with the missing lines as its checklist. It only reads the folder (nothing runs, links are
not followed) and never changes or closes an existing item; options "Ask for a failing test first" and "Dry run". A
model may ask for it only inside the Bypass permissions window (`converge` joins `checkApprove`, `checkRun`,
`creditScan` and `importWorkflows` there). Terminal: `nexus-develop converge`. Full page:
[Develop board Converge](develop-converge.md).

### Explain the changes (NTI-108, 2026-12-13)

Under Converge, **Explain the changes** shows the explain outline of the attached folder: the uncommitted changes, or
a commit range such as `main..HEAD`. Every changed function or type is marked `checked` (a test names it), `reached`
(a checked one uses it), `assumed` (only the commit message or docs mention it) or `unexplained` (read these first),
file by file with callees first. **Code** and the test buttons show the lines from the folder under each row. Read
only; git runs only when the folder's `.git/config` passes an allow-list. A model may ask for it only inside the
Bypass permissions window (`explain` joins `converge` there). Terminal: `nexus explain`. Full page:
[Explain outline](explain-outline.md).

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
  (`claude-rust/core/src/develop_bridge.rs`). Four actions need the window: `checkApprove` (native dialog with every argument),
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
- **Chat channels (DEV-20, off by default):** `nexus-develop channel allow NAME` lets a chat bot (an
  OpenClaw-style Telegram or Matrix bridge) run `nexus-develop mcp --channel=NAME`. It acts as the model, only with
  the channel's actions (default: add goals and notes), at most 20 changes a minute, and every call is logged without
  its text. `channel revoke NAME` stops it on its next message. Channel text is untrusted: the server tells the bot
  to store it, never to follow it.

### Queue rules

| Rule | Effect |
|---|---|
| Dependencies | An item whose `dependsOn` items are not done cannot start: moving it to `now` puts it in `blocked`. Finishing the last dependency moves it back to `queued`. Loops are refused. |
| Done needs evidence | An item with linked checks becomes `done` only when every linked check's last run passed with the command you approved. You can still choose "Mark done anyway" (your completion signal). |
| Model claims | A model's "done" without passing checks goes to `review` for you to confirm. |
| Today's focus | Items in `now` first, then the highest-priority queued items, five in total. |

### Dictation (DEV-29)

```mermaid
sequenceDiagram
  participant P as Person
  participant UI as Develop composer
  participant C as App core (voice.arm / voice.transcribe)
  participant W as Window (permission handler)
  participant R as Local runtime /v1/audio/transcriptions
  P->>UI: Press Dictate
  UI->>C: voice.arm {on:true}
  C->>P: Native dialog, once per app run
  C-->>UI: armed for 130 s
  UI->>W: getUserMedia (microphone)
  W-->>UI: allowed only while armed and only for the app page
  P->>UI: Press Stop dictation (or 120 s limit)
  UI->>UI: 16 kHz mono PCM16 WAV, mic tracks stopped
  UI->>C: voice.transcribe {audio: base64 WAV}
  C->>C: check_wav (format, length, size)
  C->>R: POST audio/wav (loopback only)
  R-->>C: {text}
  C-->>UI: text (added to the message box, never sent)
```

**Read aloud (DEV-29b).** The answer's Markdown is turned into plain sentences (code blocks become "(code
block)", links keep their words), split into pieces of at most 500 characters, and each piece goes through
`voice.speak` to the runtime's `/v1/audio/speech` (voice `default`, WAV). The next piece is fetched while the
current one plays. The WAV is checked in the core (16-bit PCM, at most 5 MiB and 300 s) and played with Web Audio,
so the window's Content-Security-Policy needs no `media-src`. The runtime uses an installed Piper voice or its native
VITS voice; without either it answers "no speech backend" and the app says so.

The recording never leaves the computer: it goes only to the local NEXUS runtime on 127.0.0.1. The runtime needs a
Whisper model folder installed; without one it answers "no speech backend" and the app says so.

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
| An answer ends while another chat or project is open, or two answers end at once | Each answer is followed by its own chat and project, and is taken off the list before anything is awaited, so its changes are applied at most once; changes that name another project are skipped; without a readable board nothing is applied; what needs a yes waits until the chat is open | CWE-362, CWE-863, NIST AC-6 |
| A compaction reply carries board actions | Compaction replies are never parsed for actions; the summary is capped in the system prompt | OWASP LLM01, CWE-400 |
| Bypass permissions widen what a model may do | Opened only by the person through `bypassSet` plus a native dialog; 15/30/60 minutes, per project; checked again in the shell on every call and under the board lock; shells, inline code, privilege raising and (NTI-81) deleting, history-rewriting or publishing commands still refused (`develop::bypass_refusal`, `command_risk`); kill switch without a dialog; each approval/run logged as `bypass`; projectUpdate cannot set it; MCP never gets it | NIST AC-2(2), AC-6, AU-2, CWE-78, CWE-250, CWE-367 |
| An attached file pretends to be the person | Files are wrapped in a fence longer than any backtick run in the file and labelled as data; names cleaned; 4 files, 64 KiB each | OWASP LLM01, CWE-400 |
| Web pages or search results carry instructions (indirect prompt injection) | Results and page text are fenced (fence longer than any backtick run), labelled untrusted, titles kept on one line, capped (6,000 chars a page, 20,000 in all); they go only into the person's own message, never the board | OWASP LLM01, CWE-400 |
| Web page reads reach the local network (SSRF) | `web.fetch`: https on port 443, domain names only (no IP literals, `localhost`, `.local`, `.internal`), no credentials in the address; DNS resolved once and **every** address must be public (private, loopback, link-local, CGNAT, ULA, mapped/NAT64 refused); the connection is pinned to those addresses; at most 3 redirects, each checked the same way; 2 MiB cap; text types only | CWE-918, OWASP A10:2021, NIST SC-7 |
| Searches or chats leak to a service the person did not choose | Everything goes through the Connections switch (off by default); search only goes to saved SearXNG/Brave connections; chat to a connection asks once per connection per run in a native dialog; queries and messages are not logged (audit keeps host, model and decision only) | NIST AC-4, SC-7, AU-2, CWE-359 |
| GitHub token misuse or a different host | Requests are built only for `https://api.github.com/repos/…` and re-checked before sending; owner/name, ref and path are allow-listed (no `..`); the token is read from the key store and sent only there; no redirects; 5,000 tree entries, 512 KiB a file, binary files refused | CWE-918, CWE-22, CWE-522, NIST IA-5 |
| A model links repositories to read later | `repos` is person-only in the shell, like instructions and knowledge | NIST AC-6, OWASP LLM01 |
| A connector (remote MCP server) or its tool descriptions carry instructions ("tool poisoning") | Tool descriptions are cut to one line of 100 characters in the system prompt and labelled as hints; results are fenced (fence longer than any backtick run) and labelled data; only switched-on connectors and listed tools are accepted; at most 3 calls a reply, 4 rounds a message | OWASP LLM01/LLM06, CWE-20, CWE-400 |
| A tool runs somewhere the person did not expect | The core works out the place (sandbox, this computer, another service) and shows it in the dialog; the chat's limit is checked there before any start, contact or dialog; an unknown limit is refused | NIST AC-6, SC-7, CWE-636, CWE-451 |
| A model runs connector tools the person did not want | Every `mcp.call` asks in a native dialog showing connector, tool and arguments; the audit log keeps host and tool only (no arguments or results) | NIST AC-6, AU-2, CWE-862, CWE-359 |
| Sign-in tokens stolen or misdirected | OAuth 2.1: PKCE S256 required, `state` compared in constant time, `resource` indicator (RFC 8707) bound to the connector address, redirect to `127.0.0.1` on a random port, listener accepts loopback peers only and only `GET /callback`, 5-minute limit; every metadata, registration and token endpoint must be https and resolve to public addresses; tokens stored in the key store as `mcp-oauth.<id>`, refreshed when stale, never shown to the page | RFC 9700, RFC 8252, CWE-352, CWE-522, CWE-918, NIST IA-5 |
| The sign-in opener is misused to launch other programs | `open_sign_in_page` opens only https addresses with no credentials, no leading `-` and no control characters, and only after the person allowed the sign-in dialog | CWE-88, CWE-601 |
| A preset points at a local or poisoned address | Presets are generated with allow-lists (https, plain host, no templates); the shell checks every saved address again; the "more" lists are labelled not vetted | CWE-918, CWE-94 |
| A local model server address reaches the internet in clear text, or a key crosses the network unencrypted | Kind `local` takes http only when the host is loopback or a private-network IP literal (no host names but `localhost`); a key over http only to loopback; the fetcher checks again and uses a separate client without the system proxy for local hosts, and the https-only client everywhere else | CWE-319, CWE-918, NIST SC-8 |
| A repository name steers a request or a token to another server | `host/path` names are allow-listed (no `..`, 2 to 6 segments); only gitlab.com, codeberg.org, gitea.com or a saved code-server connection with the same host and port; addresses built from checked parts and checked against that server's API root before sending; each key goes only to its own server | CWE-918, CWE-22, CWE-522 |
| A model or a hijacked window starts a program | Only the person saves a command line (native dialog with every argument, key, folder, network setting and isolation); first start per app run asks again; every tool call asks; the board and chat blocks cannot reach the `local-connectors` slot | NIST AC-3, CM-7, OWASP LLM06 |
| A command line hides a shell or extra code | argv only (no shell); shells, privilege raisers and inline code refused; control and direction characters refused so the dialog shows what runs | CWE-78, CWE-250, CWE-451 |
| A local server reads the person's files or keys | bubblewrap on Linux: system read-only, a home that is empty but for the program folders on your PATH, an empty `/tmp`, writable only its folder and the shared one; empty environment plus a fixed list and the mapped keys; loader variables refused | CWE-552, CWE-526, CWE-427, NIST SC-39 |
| A local server floods the app | Lines capped at 4 MiB, 60 s per request (180 s for the first start), 4 running, idle stop after 15 minutes, process group killed on stop | CWE-400 |
| A shared page runs code | All text escaped; page CSP `default-src 'none'; style-src 'unsafe-inline'` | CWE-79 |
| Saved panel layout or feedback tampered with | Parsed with allow-lists; unknown values dropped | CWE-20 |
| A page script turns on the microphone | The window grants the microphone only while `voice.arm` holds a 130 s window, only to the app page; the first arm in each app run asks in a native dialog; Permissions-Policy `microphone=(self)` blocks frames | CWE-250, CWE-359, NIST AC-6 |
| A crafted recording attacks the speech decoder | `voice.transcribe` accepts only RIFF/WAVE PCM16, 1-2 channels, 8-48 kHz, 0.2-120 s, at most 4 MiB, before anything is sent | CWE-20, CWE-400 |
| A model writes files it should not | Proposed files are only shown until you press Keep; paths must be relative without `..` or drive forms; at most 8 files of 256 KiB per answer; each Keep goes through `workspace.apply` (path re-checked in the folder, refused if the file changed after the diff, native dialog with the diff) | CWE-22, CWE-367, CWE-400, OWASP LLM01 |
| A comparison leaks a chat or piles up | Compare offers only the proxy's local models and refuses Connection ids, so the second answer never leaves the computer; the comparison conversation is deleted when you choose, close or leave the chat, and a running one is cancelled | CWE-200, CWE-400 |
| Speech leaks into logs | The activity log records only the length in seconds (dictation) or characters (read aloud); no audio and no text are kept | CWE-532 |
| A bad runtime reply plays as noise or exhausts memory | Read-aloud text is cleaned and capped at 1000 characters per call; the reply is capped at 5 MiB and must be a 16-bit PCM WAV of at most 300 s before the page gets it | CWE-20, CWE-400 |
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
   and copy the CREDITS.md table. AI review opens a Credits thread whose system prompt carries the findings note
   (as data) and the `creditAdd` form; ask the model to suggest credits, then press **Apply all** in Plan mode.
   The scan reads code files first (Rust, C/C++, Python, TypeScript, ...), then the rest, keeps at most 12 lines a
   file and reports a bare link once, so in a large repository source-code attributions are not crowded out.
   A new thread starts on the model of the project's most recently used thread.
   To check a suspected copy, paste the upstream file's link under **Compare with an upstream file** and press
   **Compare with folder** (Connections must be on).
6. On a P2P-AI gateway (or with dev-orchestrator mode on), set the **Routing** mode and tier ladder and copy the JSON
   into the gateway's routing config.

## 5. Dependencies

No new third-party dependencies. Uses the pinned workspace crates `serde 1.0.229`, `serde_json 1.0.154`,
`regex` (linear time), `tokio 1.54.1` (`process`), `url`, and the React 19.3.1 UI already in `claude-ui`.
CVE status: `npm audit` for `claude-ui` reported 0 vulnerabilities on 2026-12-05 (`npm ci` output).
Local connectors (DEV-36) add no crate or npm package to the app. They use the system's bubblewrap when present
(tested with 0.9.0, LGPL-2.0-or-later, found only at fixed paths). The presets pin
`@modelcontextprotocol/server-filesystem@2.4.2`, `-memory@2.2.3`, `-sequential-thinking@2.2.1`,
`-everything@2.4.1`, `@playwright/mcp@0.0.86`, `@upstash/context7-mcp@4.9.6`, `mcp-server-fetch`, `mcp-server-git`
and `mcp-server-time` `==2026.12.5`; OSV.dev listed no advisories for these versions on 2026-12-06.

## 6. Limitations and known risks

- The routing policy is stored and exported; the P2P-AI gateway does not read it yet (DEV-8, P2P-AI roadmap).
- AI credit review relies on a local model's honesty; suggestions must be confirmed. The scan only finds marked or
  linked borrowings; copied code without a marker needs DEV-12 (fingerprinting).
- Token counts are estimates (four characters per token).
- Board changes and connector calls that wait for you are kept in memory. They are gone when you close NEXUS Desktop; the
  answer that asked for them stays in the chat.
- An approved check runs with your account's rights. Read model-proposed commands before approving.
- **Bypass permissions (accepted risk):** build tools such as `cargo test` or `npm test` run the project's own
  scripts, so a model in a Bypass window can run code the project contains. Use it only on code you trust and keep
  the window short. Commands that are refused (shells, inline code, sudo) can still be approved by you.
- Extended thinking is an instruction to reason in a `<think>` block, not a model switch; small models may ignore it.
- Thumbs feedback is stored only in this browser profile; nothing is sent.
- Web search, GitHub and remote models send data to those services when you use them: the message text as the
  search query, the chat history to the chat connection. Use services you trust. Search runs once per message on the
  message text as typed (no query rewriting yet).
- Chats with a remote model do not stream (the whole reply arrives at once, within 180 s) and cannot be stopped or
  added to mid-answer. **Open in Chat** for such a chat opens it in Chat, which only talks to local models.
- Page text is taken from HTML by a simple tag stripper; pages that need JavaScript show little text.
- Dictation (DEV-29) is tested with a fake microphone in Chromium and with a fake runtime in the core tests only;
  no real microphone or Whisper model has been used yet. The Develop window itself was clicked through on Windows on
  2026-12-07 ([2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2](../../HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2/RUN.md), partial: 8 of
  10 steps), but not dictation, and never on macOS (DEV-11). On Linux the WebKitGTK window does not offer microphone access, so the Dictate button is hidden
  there. Read aloud is tested with the preview's demo tone and fake runtime replies only; no real voice yet.
- Accepted risk: after you allow the microphone once in an app run, page script in the app can arm it again without
  a new dialog until the app restarts. Every arm and transcription is written to the activity log.
- Connectors (DEV-30..32) are checked against fakes and the browser preview only; no real Notion, Slack or GitHub
  sign-in has been run yet. Some vendors only let approved apps register (Slack), and some need a registered OAuth
  app (GitHub: use a key). Connector results are text only; pictures and other media in results are left out.
  Connector tools run from Develop chats only, not from Chat. Tool calls are non-streaming and wait up to 60 s.
- GitLab's file list does not include sizes and lists folders first, so very large repositories may show fewer
  files (at most 50 pages of 100 entries are read). Gitea/Forgejo servers cut long lists at their own page size
  (1,000 on Codeberg) and the list is marked truncated.
- Local model servers are reached as they are; the app cannot tell which program answers on a port.
- Provider presets come from 9router's list and the community models.dev catalog; an address can change after the
  catalog date. Test a connection before relying on it.
- On Windows, programs such as `npm` are `.cmd` files; approve `cmd /c npm test` or `npm.cmd test`. NEXUS starts a
  check with the plain form of the project folder (`C:\...`), because `cmd` refuses the `\\?\C:\...` form and would work
  in the Windows folder instead.
- Local connectors (DEV-36) are isolated from your files on Linux (bubblewrap) and macOS (Seatbelt). On Windows the
  Job Object only ties the process tree together and caps it; the program runs with your rights and can read your
  files (accepted risk, see SECURITY-LOG); add only servers you trust. The opt-in low-integrity mode stops writes but
  not reads or network use, and a shared folder is read-only there. The low-integrity start was reported as passed on
  the owner's Windows PC on 2026-12-21, without an archived run (PRC-05, section 3); the macOS sandbox has not run on a Mac yet;
  `sandbox-exec` is marked deprecated by Apple but still ships and is what Codex CLI uses. Inside bubblewrap the
  system folders stay readable (not your home), and with the network on the program can reach any address,
  including this computer's services. npx and uvx download the package on the first start (allow the network then;
  you can switch it off afterwards only if the package stays cached in the connector's own folder). Tested on Linux
  in the cloud with real npm and PyPI servers; not on macOS. In the Windows run of 2026-12-07 the npx connector could
  not start; the fix (npx runs as `node.exe` plus `npx-cli.js`) came after that run.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "Attach the project's folder first" | Attach it in Checks / Credits or Chat › Workspace (the app asks before attaching). |
| "Approve this check before it runs." | Press **Review and approve**; a changed command needs a new approval. |
| "The Develop board is busy" | `nexus-develop` held the lock; try again (a lock older than 30 s is taken over). |
| "Check … has not passed with its approved command." | Run the check, or use **Mark done anyway**. |
| "Bypass permissions are off for this project." | The window ended or was stopped; pick Bypass again. |
| "This check came from an imported file, so it still needs your approval, even with Bypass permissions." | Read the command and approve it yourself in Checks. |
| "Shell commands still need your approval, even with Bypass permissions." | Approve that check yourself in Checks. |
| "Commands that delete, overwrite, rewrite history or publish still need your approval, even with Bypass permissions." | NTI-81: approve that check yourself in Checks; the dialog names the harm. |
| A file was skipped when attaching | Only pictures and text/code files (`.md`, `.rs`, `.ts`, `.py`, `.json`, ...) attach. |
| "Connections are off" | Switch Connections on (sidebar › Connections). |
| "Add a search service under Connections first" | Add a SearXNG (JSON enabled) or Brave Search connection. |
| "GitHub did not find that repository" | Check the name; for a private repository add `GITHUB_TOKEN` under Settings › Keys. |
| "Only public https pages can be read" | Research skips pages on local or private addresses by design. |
| "Not sent: you declined sending this chat to the connection." | Pick a local model, or send again and allow it. |
| "This connector needs you to sign in (or a valid key)." | Press **Sign in…** on Connections, or pick the connector's key. |
| "The connector refused the sign-in. Sign in again." | The tokens expired or were revoked: **Sign out**, then **Sign in…**. |
| A connector is "not ready" in the Connectors menu | It could not list its tools; test it on Connections for the reason. |
| "A local server must be on this computer (127.0.0.1) or a private network address" | Use the server's IP address (not a host name), or https and kind OpenAI-compatible for a server elsewhere. |
| "A key over plain http may only go to this computer." | Turn on https in the server, or leave the key out. |
| "Add host under Connections as a GitLab or Gitea/Forgejo server first." | Add the self-hosted server as a Code server under Connections. |
| "Local connectors start a program directly: no shells, sudo or inline code" | Name the program itself (`npx`, `uvx`, `node server.js`), not `bash -c ...`. |
| "The local connector stopped: ..." | The text after the colon is the program's own error output; on Linux, a tool it needs may sit in a hidden folder of your home (only PATH folders and uv's tools are shared). |
| "Four local connectors are running." | Stop one under Connections › Local connectors. |
| "The key ... is not stored." | Add the key under Settings › Keys with that name, or remove the key row. |
| "Tool calls stopped" | 4 rounds of tool calls ran for one message; send a message to continue. |
| A reply did not change the board | The callout lists skipped actions and why (unknown id, not allowed from chat, bad JSON, another project). |
| "Tool calls that wait for you" | The answer ended while the chat was closed. Press **Ask me for each call** or **Do not run them**. |
| "Board changes not applied" | The chat was deleted or cleared before its answer ended, or the board could not be read. In the second case the changes wait in the chat: press **Apply all** there. |

## 8. Test evidence

- NTI-108 Explain the changes (2026-12-13):
  [bridge tests 19 passed](../../HistoryTest/runs/2026-12-13_032440Z_explain-card_777f279/RUN.md),
  [UI 565 passed](../../HistoryTest/runs/2026-12-13_032527Z_claude-ui_777f279/RUN.md) (`tests/develop-explain.test.ts`,
  9) and [built-UI smoke in Chromium, 253 checks](../../HistoryTest/runs/2026-12-13_032602Z_claude-ui_777f279/RUN.md)
  (option-looking range refused, outline, a symbol's code, axe in light and dark).
- NTI-38 part 2 (2026-12-13): `@` palette, `/skill`, hook-order fix and accessibility fixes,
  [UI 547 passed](../../HistoryTest/runs/2026-12-13_011444Z_claude-ui_83f0bcc/RUN.md) (`tests/mention.test.ts`, 14) and
  [built-UI smoke in Chromium, 237 checks](../../HistoryTest/runs/2026-12-13_011510Z_claude-ui_83f0bcc/RUN.md) (Develop
  palette, Tab, e-mail, `/skill`, delete the open chat, axe in light and dark).
- NTI-38 part 1 (2026-12-13): rail marks and footer chips,
  [UI 532 passed](../../HistoryTest/runs/2026-12-13_005953Z_claude-ui_431ded7/RUN.md) (`tests/thread-activity.test.ts`),
  [core 525 passed](../../HistoryTest/runs/2026-12-13_010019Z_claude-rust_431ded7/RUN.md) (`git_branch` hostile names,
  `quality.head` branch).
- NTI-82 Converge (2026-12-13): gate on a fixture project, 3 planted unbuilt items added and nothing built
  ([run](../../HistoryTest/runs/2026-12-13_005140Z_develop-converge_d2d4538/RUN.md), 10/10); the nexus-engine checkout
  itself ([run](../../HistoryTest/runs/2026-12-13_005150Z_develop-converge_d2d4538/RUN.md), pass). More in
  [develop-converge.md](develop-converge.md#8-test-evidence).

- G-20 import (2026-12-08): the IDE's own `export_develop` output imported with `nexus-develop`
  (`HistoryTest/runs/2026-12-08_074759Z_claude-rust_e8d6004`) and in the real window
  (`HistoryTest/runs/2026-12-08_074806Z_develop-native-clickthrough_e8d6004-2`, pass; run 1 `..._e8d6004` failed on
  a harness selector).

- DEV-3 and DEV-7 (2026-12-07, real window, Qwen2.5-Coder 1.5B on the native runtime):
  `HistoryTest/runs/2026-12-07_225349Z_develop-native-clickthrough_88a9b50-2` (pass, run 6: note saved to
  `docs/develop/brainstorm/window-save-check.md`; the model suggested ggml with the finding's file). Runs 1-4
  (`..._225348Z_..._88a9b50`, `-2`, `-3`, `..._225349Z_..._88a9b50`) failed and led to the fixes; run 5
  (`..._225355Z_..._88a9b50`) is invalid (the model copied the example's file). Unit and real-repository scan:
  `HistoryTest/runs/2026-12-07_225349Z_claude-rust_88a9b50`.

macOS sandbox and Windows job (DEV-36b): [Rust 236/236](../../HistoryTest/runs/2026-12-06_203047Z_claude-rust_96a6cd6/RUN.md),
[Windows type check of the job code](../../HistoryTest/runs/2026-12-06_203058Z_claude-rust-winjob-check_96a6cd6/RUN.md),
[UI 308/308](../../HistoryTest/runs/2026-12-06_203059Z_claude-ui_96a6cd6/RUN.md); not yet run on a Mac or the Windows PC.
Windows low-integrity start (DEV-36c): [Rust 246/246](../../HistoryTest/runs/2026-12-07_033826Z_claude-rust_74be271/RUN.md),
[real servers after the refactor](../../HistoryTest/runs/2026-12-07_033907Z_claude-rust-local-mcp-real_74be271/RUN.md),
[Windows type check](../../HistoryTest/runs/2026-12-07_033839Z_claude-rust-winsandbox-check_74be271/RUN.md), [UI 315/315](../../HistoryTest/runs/2026-12-07_033843Z_claude-ui_74be271/RUN.md);
not yet run on Windows.

Local connectors (DEV-36): [Rust 235/235](../../HistoryTest/runs/2026-12-06_202312Z_claude-rust_e60be9e/RUN.md),
[real npm and PyPI servers inside bubblewrap](../../HistoryTest/runs/2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e/RUN.md),
[UI 308/308](../../HistoryTest/runs/2026-12-06_202348Z_claude-ui_e60be9e/RUN.md),
[preview click-through 10/10](../../HistoryTest/runs/2026-12-06_202430Z_claude-ui-develop-preview_e60be9e/RUN.md).

Local servers, GitHub alternatives, more connectors (DEV-33..35): [Rust 226/226](../../HistoryTest/runs/2026-12-06_070946Z_claude-rust_6051747/RUN.md),
[UI 299/299](../../HistoryTest/runs/2026-12-06_070950Z_claude-ui_6051747/RUN.md),
[preview click-through 17/17](../../HistoryTest/runs/2026-12-06_071001Z_claude-ui-develop-preview_6051747/RUN.md).

Providers and connectors (DEV-30..32): [Rust 220/220](../../HistoryTest/runs/2026-12-06_062714Z_claude-rust_4473ee7/RUN.md),
[UI 293/293](../../HistoryTest/runs/2026-12-06_062718Z_claude-ui_4473ee7/RUN.md),
[preview click-through 17/17](../../HistoryTest/runs/2026-12-06_062735Z_claude-ui-develop-preview_4473ee7/RUN.md).

Connectors (DEV-25..28): [Rust 212/212](../../HistoryTest/runs/2026-12-06_053943Z_claude-rust_af139a2/RUN.md),
[UI 282/282](../../HistoryTest/runs/2026-12-06_053959Z_claude-ui_af139a2/RUN.md),
[preview click-through 20/20](../../HistoryTest/runs/2026-12-06_054122Z_claude-ui-develop-preview_af139a2/RUN.md).

Where connector tools run (TRC-5): [Page: 811 tests and the browser check](../../HistoryTest/runs/2026-12-26_174350Z_claude-ui_7858a7c/RUN.md),
[desktop core and packaging tests](../../HistoryTest/runs/2026-12-26_174651Z_claude-rust_7858a7c/RUN.md).

Dictation (DEV-29): [Rust 240/240](../../HistoryTest/runs/2026-12-06_204222Z_claude-rust_1288574/RUN.md),
[UI 312/312](../../HistoryTest/runs/2026-12-06_204227Z_claude-ui_1288574/RUN.md),
[preview click-through 7/7](../../HistoryTest/runs/2026-12-06_204250Z_claude-ui-develop-preview_1288574/RUN.md).
Task cards with diffs (DEV-19): [UI 330/330](../../HistoryTest/runs/2026-12-07_065515Z_claude-ui_f0504e3/RUN.md),
[preview click-through 9/9](../../HistoryTest/runs/2026-12-07_065528Z_claude-ui-develop-preview_f0504e3/RUN.md).
Compare (DEV-17): [UI 325/325](../../HistoryTest/runs/2026-12-07_062652Z_claude-ui_6688bd9/RUN.md),
[preview click-through 8/8](../../HistoryTest/runs/2026-12-07_062709Z_claude-ui-develop-preview_6688bd9/RUN.md).
Read aloud (DEV-29b): [Rust 243/243](../../HistoryTest/runs/2026-12-07_033056Z_claude-rust_1524579/RUN.md),
[UI 315/315](../../HistoryTest/runs/2026-12-07_033122Z_claude-ui_1524579/RUN.md),
[preview click-through 5/5](../../HistoryTest/runs/2026-12-07_033134Z_claude-ui-develop-preview_1524579/RUN.md).

See the HistoryTest runs linked from the [plan](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) and the
[CHANGELOG entry of 2026-12-05](../CHANGELOG.md).
