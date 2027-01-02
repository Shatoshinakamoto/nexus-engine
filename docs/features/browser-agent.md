# Browser agent: a local model drives a throw-away browser (`NTI-10`)

Status: **Experimental** (2026-12-12). Library `nexus_proxy::mcp_nx::browser_agent` and the `nexus-browse` command
are built and tested with real headless Chromium. The plan's quality gate is at least 18 of 20
local tasks with a 7B model: Qwen2.5-7B-Instruct finished 14 of 20 (2026-12-12) and, after the
`NTI-87` fixes (relative links, repeat feedback, answer check), 16 of 20 and 6 of 10 held-out tasks (2026-12-13).
With the `NTI-132` loop guards the 20-task gate was met with 18 of 20 (2026-12-13); with the
[site scout](#site-scout-reading-the-menus-first-nti-134) and the [page notes](#page-notes-and-the-last-question-nti-156)
it is **met with 20 of 20** (2026-12-26). Sets with pages only behind two menus scored 0 of 10 twice, then
7 of 10; the fifth set, new and run once after `NTI-157`, **met its gate with 8 of 10**; see [Test evidence](#8-test-evidence). Plan row:
[`NTI-10`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (§5.7). It is opt-in: nothing in the runtime or the desktop
called it at first; since `NTI-78` (2026-12-13) NEXUS Desktop runs it from **Tools › Browser agent**, with native
dialogs for the start and for every risky action ([Desktop](#desktop-tools--browser-agent-nti-78)). The runtime route
and the MCP-NX tool came with `NTI-110` (2026-12-26): [an agent can ask for a run](#agents-that-ask-for-a-run-nti-110),
and only the person's Start begins it.

## 1. Overview

[browser-use](https://github.com/browser-use/browser-use) (MIT) showed that a language model can finish web tasks
when it gets a short numbered list of the page's interactive elements and answers with one action per step. NEXUS
builds the same idea natively in Rust on its own hardened browser broker (CAP-306, [mcp-nx.md](mcp-nx.md)): no
Python, no copied code, and no use of the person's own browser or profile, ever.

The agent:

- opens a fresh headless Chromium with an empty profile behind the broker's egress proxy (allow-listed hosts only);
- shows a local model the task, its recent steps and the current page (URL, title, up to 150 numbered elements,
  the start of the page text);
- runs the model's one action (click, type, select, scroll, back, open in a new tab, switch tab, go to a URL, read
  more text, done) and repeats, within step, time and failure budgets;
- asks a person before anything that can change something on a site: a form post, a log-in, a purchase, a
  download, typing into a password field, or a page script's own write.

## 2. How it works

```mermaid
flowchart LR
  T[task] --> L{step loop}
  L -->|observe: INDEX_FN in isolated world| S[page state: numbered elements + text]
  S -->|build_prompt| M[local model on loopback]
  M -->|one JSON action| P[parse_action]
  P -->|risky?| A{approval}
  A -->|refused| L
  A -->|signed one-use card| X[act: PROBE_FN re-check, then CLICK/TYPE/SELECT]
  P -->|safe| X
  X -->|write gate in the browser| B[(site)]
  X --> L
  L -->|done / budget| R[run report]
```

| Part (file) | What it does |
|---|---|
| `observe` (`browser_agent.rs`) | Runs `INDEX_FN` in the agent's own isolated JavaScript world: collects visible links, buttons, inputs, selects, text areas and ARIA widgets (at most 150), with caption, label, form method and action, and whether the form has a password field. The page cannot change the numbers. |
| `build_prompt` | Task, the last 8 steps, the page state, and text from an `extract`, each labelled as website content, not instructions. |
| `parse_action` | Takes the first JSON object in the reply (code fences and prose around it are fine), accepts common aliases (`go back`, `goto`, `read`, `finish`), and refuses anything else with a fixed code (`no_json`, `bad_index`, `text_too_long`, ...). |
| `click_risk`, `type_risk` | Classify an action: `download` (a link with `download` or a file extension), `purchase` (buy, pay, checkout, subscribe, donate, place order ...), `login` (submit of a form with a password field), `form_submit` (any non-GET form), `password` (typing into a password field). GET forms (searches) need no approval. |
| `Approver` | `DenyAll` (default) or `CardApprover`: each risky action gets a signed single-use card from `approval.rs` (HMAC-SHA256, 5-minute life, bound to the URL, element and detail); the person's answer must return that exact card. |
| `Run::act` | Re-probes the element just before acting (`PROBE_FN`): if it is gone or its tag or caption changed since the model saw it, the action is refused ("element changed"). Then clicks, types (Enter optional) or selects, and waits for the page to settle. |
| Broker additions (`browser.rs`) | Isolated world per tab (`call_fn`, compile-time page functions only), tabs (at most 8), back, settle wait, the write gate, pop-up closing, and downloads (refused, or stored under the browser's random id, at most 64 MiB, SHA-256 reported). |
| `LoopbackPlanner` | Calls an OpenAI-compatible `/v1/chat/completions` on loopback only (default: the native `nexus-runtime serve`), temperature 0, at most 160 tokens, no proxy, no redirects, 16 KiB reply cap. |
| `nexus-browse` | The terminal command ([nexus-browse.md](../commands/nexus-browse.md)): asks approvals on `/dev/tty`, or with `--approval-pipe` (`NTI-78`) over stdin/stdout to NEXUS Desktop. |
| Desktop bridge (`claude-rust/core/src/browse_bridge.rs`, `NTI-78`) | Bridge methods `browse.start`, `browse.status`, `browse.stop`: checks the request, asks "Start" in a native dialog, runs `nexus-browse --approval-pipe` and turns each question into a native "Allow once" dialog. Panel: `claude-ui/src/components/BrowserAgent.tsx` (Tools › Browser agent). |
| Loop feedback (`run_task`, `NTI-87`) | A `navigate` to a relative link (`/contact`, `product/green-mug`, `?page=2`, `../faq`) is resolved against the current page by `resolve_relative` (same scheme and host only) and the history line says which URL opened. An action identical to the previous one gets "(same as your previous step; ...)"; a click or select that left the page exactly as it was gets "(the page did not change)". A `done` given after the model left the page it last extracted is sent back once ("not accepted yet: ... check this page"). |
| Loop guards (`run_task`, `NTI-132`) | Checked before a step runs; a refused step runs nothing, says why in the history and counts toward the failure budget (three in a row stop the run). Refused: a click on a checkbox or radio button right after the same click (it would undo the step; the note names the box's state); a step identical to the previous one when that one changed nothing on the page (not `extract`); a third identical step in a row that never moved to another page; a `navigate` to a same-site address never shown in this run (not a page opened, a link on one, or an address in the task), with the start page's links shown; a `navigate` or link click to a page already opened three times, with the pages opened shown. Notes: a box click says "(now checked)" or "(now unchecked)"; the third arrival on a page says so; a page that says it does not exist (a short page with "not found", "404" or "does not exist") says so and shows the start page's links. An answer read on such a page is sent back once, and on the `NTI-87` send-back the agent itself reads the current page (read-only `extract`) so the model can answer from it. A password field that holds something shows "(filled)". Lists of links and pages go to the labelled website-content block, never into the history lines. |
| Site scout (`browser_scout.rs`, `Run::scout`, `NTI-134`) | Once, before the first model call, the agent reads up to 60 pages of the start page's own site itself (read only, no model call) and tells the model where the task's words are: see [Site scout](#site-scout-reading-the-menus-first-nti-134). |
| Page notes and last question (`browser_notes.rs`, `Run::last_question`, `NTI-156`) | The agent remembers what the pages it opened say. Next to an extracted text the model sees the pages of the same list, and a run that has to stop asks the model once more for an answer from those pages: see [Page notes](#page-notes-and-the-last-question-nti-156). |
| Agents' requests (`browser_requests.rs`, `routes/browser_agent.rs`, `browse_requests_bridge.rs`, `NTI-110`) | An agent in chat can ask for a run; it starts only when the person presses Start in NEXUS Desktop: see [Agents that ask for a run](#agents-that-ask-for-a-run-nti-110). |
| Message boxes (`Cdp::intercept` in `browser.rs`, `NTI-155`) | A website's `alert`, `confirm` or `prompt` box stops its page and every browser command until someone answers it. The broker answers at once: an alert is closed, a question gets **Cancel**, and a page that asks "leave this page?" may be left. The step's outcome tells the model what the box said and that the answer was Cancel. |

**The write gate.** For the whole run, every request of every agent tab (and of cross-site frames) is paused inside
the browser (`Fetch.enable`). GET, HEAD and OPTIONS go on; any other method fails with `BlockedByClient` unless the
current action was approved. This catches what element checks cannot: a page script that posts by itself, or a
button that calls `fetch(..., {method: "POST"})`. When the write of a click, a choice in a list or a typed text was
blocked, repeating exactly that action asks the person (`page_write`) and, if approved, the write goes through once. The
loop guards let this one repeat pass, also on a page that shows nothing. No question is offered for a write that the page
tried before the action, that the next page tries by itself, or that comes after an approved action: a yes to a link must
not let another page send, and a second "Buy now" would buy twice.

Since 2026-12-22 the gate also covers what the browser does not pause like a request:

- **WebSocket.** The browser sends WebSocket connections to a port of their own at the egress proxy
  (`--proxy-server=...;socks=http://127.0.0.1:PORT`), and that port refuses them unless the current action was
  approved. A WebSocket goes on sending for as long as it lives, so an approved action may open one and it is cut soon
  after: when the action has settled no new one is let in, and the open ones get until the site has answered and nothing
  moved for one second, five seconds at most. Refused and approved ones appear in the report as `WebSocket host:port`.
- **Service workers and nested frames.** Both are paused at their start and get the same gate. A service worker belongs
  to its site and goes on when the tab shows another site, so the gate for it hangs on the browser, not on the tab.
- **Late ways of a page** (`sendBeacon`, `fetch` with `keepalive`, `fetchLater`, link `ping`, security-policy reports to a
  `report-uri`) are requests like any other and are refused too, also when the page is left.
- **Shared workers** belong to no tab, so the gate cannot see them; they are switched off
  (`--disable-blink-features=SharedWorker`). Chrome on Android has none either.
- **WebRTC** could send UDP to any address, past the proxy and the allow-list. It may now only use the proxy, where the
  allow-list applies (`--force-webrtc-ip-handling-policy` and `--webrtc-ip-handling-policy`, both
  `disable_non_proxied_udp`: the headless shell reads the first, full Chrome the second).

**Pop-ups and tabs.** Pop-ups are switched off (`--block-new-web-contents`; full Chrome also refuses them because the
agent's clicks are no user gesture). After each
action any page in the session's browser context that the agent did not open is closed. Links with
`target=_blank` are shown as "(opens a new tab)", and the model opens them with `open_tab`, which goes through the
same allow-list and write gate.

### Desktop: Tools › Browser agent (`NTI-78`)

```mermaid
sequenceDiagram
  participant W as Window (Tools › Browser agent)
  participant C as Desktop core (browse_bridge.rs)
  participant D as Native dialog
  participant B as nexus-browse --approval-pipe
  W->>C: browse.start {task, hosts, startUrl, private, model, maxSteps, maxMinutes, readMenus}
  C->>C: check fields, runtime up, program and Chromium found, Offline Mode read
  C->>D: "Let the browser agent work on these sites?" (task, every site, model, steps)
  D-->>C: Start
  C->>B: fixed argument list, cleared environment
  loop each risky action
    B->>C: {"type":"approval","n":N,"kind":...}
    C->>D: "Let the browser agent send a form on shop.example?" (page, element, detail)
    D-->>C: Allow once / Cancel / no answer in 120 s
    C->>B: {"n":N,"approve":true|false}
  end
  B->>C: {"type":"report","report":{...}}
  W->>C: browse.status (polled while it runs)
```

1. The person types the task, the sites (1 to 8 host names, `*.` allowed), an optional start page on one of them,
   an optional model (empty = the default chat model), the most steps (1 to 50) and the most minutes (1 to 60,
   15 when left alone; a model without a graphics card may need more). For a dev server, they add
   `site=IP:port` private addresses and may allow plain `http://`. The switch **Read the site's menus first**
   (`NTI-134`, on by default) lets the agent read the start site's menu pages itself before its first step; off, the
   program gets `--no-scout` and opens no page on its own. With the switch on and a start page given, the Start
   dialog says that the agent will read up to 60 pages of that site by itself and that it only reads.
2. `browse.start` checks every field again (unknown keys refused), needs the NEXUS runtime to be running (the model
   runs there), finds `nexus-browse` in the installed app's `bin/` folder, next to the app or in absolute `PATH` folders
   (or at `NEXUS_BROWSE_BIN`), and Chromium (`NEXUS_CHROMIUM` or `chromium`, `chromium-browser`, `google-chrome`,
   `chrome-headless-shell` in absolute `PATH` folders).
3. If any site has no private address, Offline Mode is read from the runtime: on, the dialog says the run is a
   one-time exception; unreadable, nothing starts.
4. Only after **Start** in the native dialog does the program start, with `--approval-pipe` and each value joined to
   its flag (`--task=...`), a cleared environment, and no shell.
5. Each risky action arrives as one question line and becomes its own native dialog ("Allow once"). The answer goes
   back for that question number only. A malformed question, an unknown kind or a dialog error is answered "no"
   without a dialog.
6. **Stop** (in the panel) stops the program; if a question is open it is declined through the approvals inbox, so
   the dialog closes where the platform allows and the refusal is recorded. During the Start question, Stop declines
   it.
7. The panel polls `browse.status` every 1.5 s while the run goes and then shows the answer, the stop reason, the
   approvals asked and allowed, every step (action, outcome, approval, refused writes) and, since `NTI-134`, the
   pages the agent read by itself before its first step, the page it pointed the model to, and anything those pages
   tried to send (all refused).

One run at a time per app. The program ends by itself when the minutes are used up, with an answer from the pages it
had opened (`NTI-156`). NEXUS Desktop stops it from outside 30 minutes after that (time for two slow model replies
and for open questions), after 256 questions, or when it writes something that is not the protocol. Downloads are
always refused from the desktop (no download folder is passed).

### Agents that ask for a run (`NTI-110`)

An agent that uses the NEXUS proxy's tools, such as the `nexus` terminal agent, can ask for a browser run. It can only
ask. Off by default: the person switches it on in Tools › Browser agent › **Requests from agents** (setting
`agentBrowserRuns`, confirmed in a native dialog), and the app then starts the proxy with `NEXUS_BROWSER_AGENT=1`.

```mermaid
sequenceDiagram
  participant A as Agent (tool browser_agent:run)
  participant P as nexus-proxy (list of requests)
  participant C as Desktop core (browse_requests_bridge.rs)
  participant D as Native dialog
  participant B as nexus-browse
  A->>P: task, start_url
  P-->>A: id, "nothing has started yet"
  C->>P: requests (approver token, every 3 s while the card is open)
  Note over C: the card shows the agent's task and page as plain text
  C->>D: "An agent asks for a browser run. Let the browser agent work on these sites?"
  D-->>C: Start (or Cancel: the agent gets "declined" at once)
  C->>P: {id, running} (taken once)
  C->>B: the run, as for a run of the person's own: every risky action asks again
  B-->>C: report
  C->>P: {id, done, answer, stop, steps, approvals asked and allowed}
  A->>P: tool browser_agent:result (waits up to 90 s)
  P-->>A: answer, marked as text from a website
```

- **What the agent sends:** the task and one start page, nothing else. The run may visit that page's site only (the
  name and its `www.` twin; for `localhost` exactly the port in the address). Model, steps, minutes and the menu
  switch come from the person's form.
- **What the agent gets:** the answer, why the run ended and three counts. No visited pages, no steps, no page text.
- **What waits, and for how long:** at most 4 requests wait at once, each for 10 minutes; the same request asked again
  is the same request, and one that was declined is not put to the person again for 30 minutes. Answers are kept for 30
  minutes. The list lives in the proxy's memory only: it is empty after a restart, and nothing is written to disk.
- **Tools and routes:** `browser_agent:run` and `browser_agent:result` through `POST /nexus/tools/execute`, or
  `POST /v1/nexus/browser-agent/run` and `GET /v1/nexus/browser-agent/runs/{id}?wait=60`
  ([nexus-proxy.md](nexus-proxy.md)). A tool search that is clearly about a website lists the two tools first.

### Route memory (`NTI-77`, opt-in)

With `nexus-browse --memory DIR` (or `run_task_with_memory` from Rust) the agent keeps a route memory in the EMB-1
screen atlas (`nexus-embodb`), so a task it has done before costs fewer model calls:

1. **Pages become states.** Each page the agent sees is an atlas state keyed by its exact URL and its interactive
   layout: the SHA-256 of the URL, and per numbered element its tag, input type, a hash of its link target and the
   atlas's hashed, digit-masked name of its caption. The host is stored as a hash too.
2. **Steps that worked become edges.** After a model step whose outcome is `ok`, the step is recorded from the page
   before to the page after (click, open in a tab, select, scroll, back, switch tab, navigate; typing is recorded
   without its text; `extract` on the answer page since `NTI-133`). `done` is not recorded. A page opened by its
   address is stored as the hash of the whole address, so `/careers` and `http://shop.test/careers` are one step.
3. **A finished task remembers its answer page.** On `done`, the page the answer was given on is stored under the
   SHA-256 of the task text and start URL (`browse-routes.json`, at most 1,024 tasks).
4. **A repeat walks the known route.** When the same task starts again, the agent plans the most reliable route in
   the atlas from the current page to the answer page and runs its next step without asking the model, through the
   same `act` path as a model step (element re-check, risk classes, approvals, write gate, allow-list). It then
   checks that it landed on the page the atlas expected; if not, that edge's reliability drops and the model leads
   for the rest of the run. At the answer page the model is asked as usual; its history shows the replayed steps
   (`... (replayed from memory, no model call)`). An address is replayed only when the current page links to it or this
   run has seen it on the same site. When no known step starts on the start page, the
   [site scout](#site-scout-reading-the-menus-first-nti-134) looks around first and finds such addresses again
   (`NTI-133`; before, a remembered task switched the scout off and the second run took more steps than the first).
5. **An answer from an unfinished run leaves its pages** (`NTI-133`, 2026-12-27). Some questions are only answered by
   the last question of a run that used up its steps, because the small model went round between pages. Such a run
   stores the hashes of the first six pages it opened (list `tours` in `browse-routes.json`). The next run of the same
   question opens those pages again without the model, reads them as they are now and asks that one last question.
   The answer is still marked `late_answer`. If fewer than half of the pages are found, or the model has no answer, the
   pages are forgotten and the run goes on as usual. This holds only for questions: not when the task asks for an
   action, when a field other than a search field was filled in, when a box was ticked, when the person was asked
   something, or when anything was sent. A list that has grown a new page since is read without that page; use
   `--forget-route` then.
6. **What is never replayed:** typed text (never stored), any form submit, purchase, log-in or download click, and
   an element that is not unique on the page. Those steps stay with the model and, where needed, the person.

The report gains `model_calls` and `replayed`. `--forget-route` drops a task's answer page (for example after a
wrong answer). Desktop runs (`NTI-78`) do not use the memory yet.

**Measured (2026-12-13, 7B gate not met).** The held-out ten tasks run twice with one memory and
Qwen2.5-7B-Instruct: 73 model calls in the first pass, 69 in the repeat (5.5% fewer; the gate asks for 30%), 6 of 10
passed both times, 5 steps replayed. Most calls come from tasks the model fails (three ran to the 12-step budget),
and a failed run teaches no route. On the six passed tasks the calls went from 33 to 30. The first step from the start
page, `extract` and the answer still need the model. The memory stays opt-in.

**Measured again (2026-12-26, after `NTI-133`; gate still not met).** The same ten tasks: 10 of 10 in both passes, 54 model
calls in the first and 45 in the second, 10 steps replayed: **17% fewer**, the gate asks for 30%. Eight tasks went from 28
calls to 19 (32% fewer); the other two go round between pages until the step budget ends, cost 13 calls each time and
teach no route (`HistoryTest/runs/2026-12-26_233454Z_browser-agent-gate_ac644a2`).

### Site scout: reading the menus first (`NTI-134`)

**The problem.** A small model sees only the links of the page it is on. Asked "Which volunteer is the driver?" on a
shop whose volunteers page sits behind More > Community, the 7B opened the start-page link with the closest name
("Team") and never learned what "More" holds. Three unseen task sets showed it: 0 of 10 twice (2026-12-13 and
2026-12-22) on pages behind a two-level menu. Notes that told the model to open menus did not help.

**The fix.** The agent does the looking itself, once, before the first model call:

```mermaid
flowchart LR
  S[start page] --> T[task words: 3+ letters, no stop words, stemmed]
  T --> Q{next link to read}
  Q -->|1. most task words in its caption| R[read page: GET only]
  Q -->|2. links under a page that names the task| R
  Q -->|3. menus and plain links take turns, shallowest first| R
  R -->|title, captions, text incl. closed details: matching only| M[(site map: up to 60 pages)]
  M --> Q
  M --> A{advice}
  A -->|best match is one click away, or not clear| N[nothing: prompts as before]
  A -->|clear match behind a menu| B[site map block + one-line hint]
  A -->|no page names a task word| U[the menus it found]
```

1. **Task words.** Words of the task with three or more letters (four until `NTI-158`, which left out "vet") that are not question or function words or numbers,
   reduced to a stem ("closes", "closed" and "closing" equal "close"), at most 12. Words of the start page's own
   title (the site's name) are dropped when other words remain.
2. **Reading order.** Links whose caption names a task word first; then links on a page whose own name has a task
   word; then menu links ("More", "Menu", "Help", "About", or any link on a page that is mostly links) and plain links take
   turns, each kind shallowest first, so a site with large menus cannot use up the budget before the start page's
   own links were read (a page that only mentions a task word, for example in a menu bar that every page carries,
   does not pull its links forward). Behind the start page's own links the folders of the site take turns too (`NTI-157`):
   each time three pages of one folder were read, the rest of that folder waits like links one level deeper. Without it
   the 14 product pages of the test shop used up the limit before the page with the rental rules was read. "Next page" of a list stays on the list's level. Reading stops at 60 pages, 4 levels, 24
   links per page, 400 known links, 30 seconds (or a fifth of the run's time left, whichever is less), or as soon
   as one page carries every task word with at least half of them in its own name. No page gets more than about 5
   seconds: one that still loads a picture by then is read as far as it came, one that has sent nothing is left out.
3. **Matching.** A page counts for a task word when the word is in the link caption that led to it, in its title,
   or in its text (the text inside closed `<details>` blocks counts too). A word that few of the read pages carry
   weighs more than one most pages carry, and a word in the page's own name weighs double. A word that stands in one
   sentence with another task word weighs one and a half times (`NTI-157`): "A late return costs 5 euros per day" says
   more than a page called "Tools for hire". The caption of a link does not count as a sentence.
4. **What the model is told** (`SiteMap::advice`):
   - **Nothing** when the best match is a link of the start page, is not a clear match (no task word in its own
     name, fewer than two task words and less than half of them), or does not weigh at least a quarter more than
     the best start-page link. The prompts are then byte for byte what they are without the scout, so tasks the
     agent already solved are not disturbed.
   - **A site map** when a page behind another page matches clearly: up to five lines "address, page name, the
     links that lead there", placed right after the task, with every prompt of the run.
   - **A one-line hint** as well, when the best match weighs at least a quarter more than the next other page
     (another `?page=` of the same list is not a rival): it stands last in the prompt, names the page and the
     exact `navigate` action, appears at most three times and never again once a step landed on that page. With
     two pages about as good, the list alone is shown and the model chooses.
   - **The menus it found** when no page or link carries any task word.

The scout runs only when the agent opened the start page itself (`--start` / a start page in the desktop form), the
loop guards are on, the task has topic words, and no remembered route exists (`NTI-77` replays that route instead).
`nexus-browse --no-scout`, `AgentConfig::scout_off` or the desktop switch turn it off.

**A tab of its own.** The scout reads in a tab of its own and closes it before the first model call, so the task's own
tab keeps its page, what the page holds and its `back`. (Putting the history back in one shared tab does not work:
Chromium keeps only the last 50 entries.) A page that answers no command any more, because its script never ends or its
server never replies, costs only that tab: it is closed and the next page gets a new one. Scouted pages count as "shown
in this run" for the `NTI-132` forced-browsing guard, so the model may navigate to a page the map names, and they do not
count toward its "opened three times" limit.

**Measured (2026-12-26, Qwen2.5-7B-Instruct, 4 cloud CPU cores).** See [Test evidence](#8-test-evidence).

| Set | Before | With the scout and the page notes |
|---|---|---|
| The 20 local tasks (gate: 18) | 18 | **20** |
| A new set of 10 tasks behind two menus, written before the code was frozen and run once (gate: 8) | 0 on each of two earlier sets of this kind | **7**, gate not met |

In 9 of the 10 new tasks the agent reached the right page, mostly with its first step. The three misses: a list over two
pages of which only the last was counted, a fee whose page matched no word of the task, and a settings form that was
filled in right but never saved. The runs also count as evidence for the page notes below; the two were not measured
apart from each other.

### Page notes and the last question (`NTI-156`)

**The problem.** The model sees one page per turn. In practice runs on the used task sets (2026-12-26) the 7B reached
the right pages with the [site map](#site-scout-reading-the-menus-first-nti-134) and still failed three tasks: it could
not count the stores of a list that runs over two pages, it read the newest press release and then went in circles until
its steps were used up, and it typed "on" into a tick box, was told "ok", and sent the form without the tick, three times.

**What the agent does now:**

1. **It remembers up to 12 pages of the run** (address, title and text, in memory only). Pages that say they do not
   exist are left out.
2. **Pages of one list stand together.** Next to an extracted text the model also sees what the other pages of the same
   list, or other items of the same kind, said: `/stores?page=1` and `/stores?page=2` are one list, `/product/12` and
   `/product/13` are one kind. At most 4 pages and 1,200 characters; when not everything fits, lines with the task's
   words come first. Menu lines are left out, and so are links to the other pages of the same list ("Next page", "2"):
   with them in the text the 7B counted five stores where four were listed.
3. **One last question instead of an empty end.** When a run has to stop without an answer, because its steps or its
   minutes are used up or three steps in a row failed, the model gets one more question: the task, the last steps, how
   often data was sent, and the text of the pages it opened (at most 3,000 characters, lines with the task's words
   first). The model first writes down each single thing the task asks about (`list`), then how the
   list gives the answer (`why`), then the answer; without the first two it counted wrong or picked the older of two
   news items. Only the answer is used. The steps are given without what the loop guards said ("you already opened that
   page"), because with it the model answered that the task "could not be completed". It can only answer; no reply to this question opens, clicks or sends anything. The report then has
   `late_answer: true`, `stop` keeps the real reason, `nexus-browse` still ends with exit code 3, and the desktop, the
   terminal and an agent that asked for the run all say that the run did **not** finish.
   The same question is asked when a run ends with `done` after steps were refused because it kept opening the same
   pages, and when a run says `done` on a list of which it opened more than one page (`NTI-157`: the 7B counted the
   second page only), and when the task asks for the latest, cheapest, largest or a similar one (`NTI-158`: the 7B took
   the last line of a list that was not sorted). For the latest and the oldest the question also carries the dates of
   those pages in order, worked out by the program ("21 August, 14 June, 3 May"). The answer worked out from the notes then replaces the model's own one (one more model call, only
   then). The run counts as finished.
4. **It stops in time to ask.** A run that read pages only stops when one more model call as slow as the slowest one
   so far would pass the time limit, and asks the last question then.
5. **Clearer outcomes for the model.** A step that moved to another page names it (`ok (opened /stores?page=2)`).
   Typing into a tick box, a radio button or a button changes nothing and says so ("nothing was changed: [3] is a
   checkbox, now unchecked; click [3] to change it"). A click on a drop-down list says that `select` chooses from it, and
   the page text the model sees includes closed sections (`<details>`), marked "(collapsed)" (`NTI-158`). When the typed text is the state itself ("on", "yes", "off"), the
   box is clicked instead, if it is not in that state yet. A repeated step on a form that was filled in and not sent is
   refused with the name of its button ("if it is complete, click [4] "Save reminders" to send it"; `NTI-157`). Sending
   still needs the person's yes. After an approved form went out, the step says that the data was
   sent and must not be sent again; the next prompt also ends with that fact. After an approved download the step says
   that the file arrived and how large it is (before, it said "the page did not change", and the 7B told the person that
   the file was not available although it had been saved).
6. **Opened links are marked.** A link to a page this run opened ends with "(already opened)", like a visited link in a
   browser.

All of it belongs to the loop guards: `AgentConfig::guards_off` (Rust, for comparisons) turns it off with them.

**Report.** `RunReport`: answer, stop reason (`done`, `step_budget`, `time_budget`, `failures`,
`model_error`, `browser_error`: the report then still holds every step until the browser ended), every step (action, outcome, approval asked and answer, URL, refused writes),
approvals asked and granted, writes let through, pop-ups closed, downloads (state, bytes, SHA-256). Text typed into
a password field shows as `***`. Since `NTI-134`: `scouted` (the path of every page the scout opened, also one that
never answered), `scout_map` (a site map was shown), `scout_best` (the page the hint named) and `scout_blocked_writes`
(what the start page and the scouted pages tried to send by themselves before the first step; all refused). Since
`NTI-156`: `late_answer` (the answer came from the last question of a run that did not finish).

## 3. How it is secure

Threat model: every web page is hostile. It can hide instructions in its text (prompt injection), swap a button
after the model read it, post by script, open pop-ups, offer a download with a path in its name, use invisible or
direction-changing characters, and try to reach private addresses. The model's reply is untrusted too.

| Threat | Control | Standard |
|---|---|---|
| Model or page sends the browser to another site or a private address | Broker egress proxy: allow-listed hosts only, private and rebinding addresses refused, checked again on every connection; `navigate` pre-checks the URL | CWE-918, NIST AC-3, SC-7 |
| A relative link used to switch host (`//evil.test`, `/\evil.test`, `javascript:`) | `resolve_relative` resolves only plain same-site paths; anything with a scheme, a leading `//`, a backslash, whitespace or control characters is passed on unchanged and the broker refuses it as before; dot segments never climb above the root; the result still goes through the allow-list and egress proxy | CWE-918, CWE-601 |
| Unapproved state change (form post, purchase, log-in) | Risk classification plus the browser-level write gate; `DenyAll` default; approvals only by a signed one-use card | OWASP LLM06 (excessive agency), NIST AC-6, AC-3 |
| Prompt injection in page text | Page content is labelled as website content; it cannot widen the allow-list or approve anything; tested with an injected "SYSTEM NOTICE" page | OWASP LLM01 |
| Element swapped between reading and acting | Re-probe right before each action; tag and caption must match | CWE-367 (TOCTOU) |
| Page monkeypatches DOM functions the agent uses | Agent code runs in its own isolated world; only compile-time constant functions, arguments passed as JSON | CWE-94 |
| A page script sends data past the gate by WebSocket, service or shared worker, or a frame inside a frame | WebSocket connections go to a gated proxy port, no new one is let in when an approved action ends, and the open ones are cut within five seconds; service workers and nested frames get the gate while paused, a service worker also when its tab has moved on; shared workers are switched off | OWASP LLM06, NIST AC-3, AC-4, CWE-362 |
| WebRTC sends UDP to an address that is not on the allow-list | No UDP that the proxy does not carry; TURN over TCP goes through the proxy and its allow-list | CWE-918, NIST SC-7 |
| Pop-ups running outside the gate | Switched off at launch; stray pages closed after each action | CWE-1021 |
| Download path tricks and big files | Downloads denied unless approved and a 0700 folder is set; file named by the browser's random id; 64 MiB cap | CWE-22, CWE-400 |
| Approval question that reads differently from the action | Page text in questions loses control, zero-width, bidi and tag characters | CWE-451, CWE-150 |
| Secrets in logs | Passwords typed into a password field replaced by `***` in the report's steps and the prompt history. The report leaves out the task text and has `***` for a typed password in every field, addresses included, whatever way the page escaped it there (since 2026-12-22); approval questions hide it too. Long texts are shortened only after that. Still never write a password into the task: the command line and the model see it; card key from the OS CSPRNG, never stored | CWE-532, NIST SC-13 |
| Runaway loops and huge pages | Step, time and consecutive-failure budgets; caps on elements (150), state text (2,000), extract (8,000), model reply (16 KiB), task (4,000) | CWE-400, CWE-834 |
| A model loop spends the budget or undoes its own step (`NTI-132`) | Loop guards refuse a no-op repeat, a toggle undo, a third identical step and a fourth arrival on one page before anything runs; refusals count toward the consecutive-failure budget; the guards can only refuse, so every step that runs still passes all checks above | CWE-834, CWE-400, OWASP LLM06 |
| A model probes unlinked paths on a site (forced browsing, `NTI-132`) | A `navigate` to a same-site address that no page in the run showed (and the task did not name) is refused before the browser asks for it; other sites still go to the broker allow-list, which stays the real boundary | CWE-425, CWE-918, NIST AC-3 |
| Password state shown to the model (`NTI-132`) | Only a yes/no "(filled)" leaves the page; never the value or its length, and the indexer still never reads a password value into the state | CWE-200, CWE-359 |
| Page text smuggled into the agent's own notes (`NTI-132`) | Guard notes in the history hold fixed text, step numbers and the model's own action only; start-page links and opened pages (page-supplied captions and paths, already capped and cleaned) go to the labelled website-content block | OWASP LLM01, CWE-150 |
| Model endpoint used to reach the network | Planner speaks plain HTTP to loopback only, no proxy, no redirects | CWE-918, CWE-601 |
| Desktop window starts a run or approves an action by itself (`NTI-78`) | No bridge method approves anything: the run starts only after "Start" in a native dialog listing the task and every site, each risky action needs "Allow once" in its own native dialog, and the window can only ask, read the status and stop; every start and decision is in the activity log with its digest | CWE-862, NIST AC-3, AU-2 |
| Window payload used for argument or environment injection (`NTI-78`) | Allow-list check of every field (host names only, no IP literals or ports, start page on a listed site, private addresses for exact listed sites, model name characters, 1–50 steps, 1–60 minutes); fixed argument list with `--flag=value` so a value starting with `-` stays a value; cleared environment; no shell; program found only at an absolute path | CWE-20, CWE-88, CWE-78, CWE-526, CWE-426 |
| Hostile or broken program output (`NTI-78`) | Lines capped at 1 MiB, 256 questions per run, strict JSON, known kinds only, page text cleaned for the dialog; anything else stops the run; a wall clock 30 minutes above the run's own limit | CWE-20, CWE-400, CWE-150, CWE-451 |
| A stopped run's question left on screen (`NTI-78`) | Stop declines the open question through the approvals inbox (closes a GTK dialog; on macOS/Windows a late click is ignored) and records the refusal | CWE-451, NIST AU-2 |
| Route memory leaks what was browsed (`NTI-77`) | Only hashes are stored: hosts, URLs, link targets and the task text as SHA-256 prefixes, captions as the atlas's digit-masked name tokens, password fields by role only; typed text never; no screenshots or pixels (the plan row asked for a JPEG per step; the atlas's stricter no-pixels rule wins) | CWE-359, CWE-200, NIST SC-28 |
| Route memory used to skip a check or to replay a bad step (`NTI-77`) | A replayed step runs through the same checks as a model step and approvals are asked again every time; form submits, purchases, log-ins, downloads and typed text are never replayed; a step that lands on an unexpected page lowers its edge and ends replay for the run; edges below the atlas reliability floor are never planned | OWASP LLM06, LLM04, NIST AC-6 |
| Route memory files read or changed by another account (`NTI-77`) | Folder created 0700, refused when it is a link or open to other users; atlas file 0600; route file 0600 written through a temporary file, read with a 1 MiB cap, every entry validated (hex only) | CWE-732, CWE-59, CWE-20, CWE-400 |
| The agent opens pages nobody chose (`NTI-134` scout) | Read only: GET through the broker's `navigate` (same allow-list and egress proxy), only links of the start page's own scheme, host and port, never a click, typing or a form; the write gate stays on, so a scouted page's own POST is refused and listed in the report (`scout_blocked_writes`); nothing is approved during a scout | OWASP LLM06, CWE-918, NIST AC-6, AC-3 |
| A GET link that changes something (sign out, add to cart, unsubscribe, vote; `NTI-134`) | The scout's allow-list `scoutable`: no link with a risk class (download, purchase), none that opens a new tab, none whose caption or path holds an action word or phrase (whole words; `sign_out`, `sign-out` and "Sign out" are the same), none with a query string other than at most three short paging or view keys (`page`, `lang`, `view`, `sort` ...). The browser profile is fresh at that point, so there is no signed-in session to end | CWE-352, CWE-20, OWASP LLM06 |
| A site with endless links or slow pages (`NTI-134`) | 60 pages, 4 levels, 24 links per page, 400 known links, a block of at most 1,000 characters, 30 seconds or a fifth of the run's time left, about 5 seconds for one page; a page whose script never ends costs its tab, not the run; the hint is shown at most three times; at most 50 different refused writes of scouted pages are listed | CWE-400, CWE-834 |
| A message box holds the run up, or gets a yes that nobody gave (`NTI-155`) | Answered in the broker the moment it opens: an alert is closed, `confirm` and `prompt` always get Cancel, also while an approved action runs, so a site's "Really delete?" is never confirmed by the agent; at most 8 boxes of a step are reported | OWASP LLM06, NIST AC-3, CWE-400 |
| Text of a message box carrying instructions or a typed password (`NTI-155`) | Quoted in the step's outcome as website text, at most 120 characters, without control, zero-width or bidi characters; a password typed in this run is blanked before the text is shortened | OWASP LLM01, CWE-150, CWE-532 |
| Page names carrying instructions into the prompt (`NTI-134`) | Only link captions and page titles reach the model, each cleaned of control, zero-width and bidi characters and capped (40 and 60 characters); page text is used for matching only and never shown; the block and the hint say that page names are website content, not instructions; the address in the hint is one the scout itself opened or saw on the same site | OWASP LLM01, CWE-150 |
| Pages opened without the person knowing (`NTI-134`) | The desktop Start dialog says before the run that the agent will read up to 60 pages of the start site by itself; the switch is on the form; the report lists every page read (`scouted`) and the panel shows the list | NIST AU-2, AU-12, CWE-778 |
| An agent starts a browser run, or approves one of its actions, by itself (`NTI-110`) | An agent can only add a request to a list. A run starts after **Start** in the native dialog, which says that an agent asked, shows its whole task and the page, and that the answer goes back to it; every risky action asks again. Approval words in a request are refused (route) or change nothing (tool). Off by default, and switching it on is confirmed in a native dialog | CWE-862, CWE-863, OWASP LLM06, NIST AC-3, CM-7 |
| Another program or the app's window answers an agent's request (`NTI-110`) | Listing and answering need `NEXUS_MCP_NX_APPROVER_TOKEN`, a fresh random token per app session that only the desktop's shell and the proxy hold; without it asking fails closed (503). A page in the person's own browser is refused by its `Origin` | CWE-306, CWE-352, CWE-522, NIST AC-5 |
| The dialog shows other words than the ones that run (`NTI-110`) | The window sends the request's id and four options only; the shell reads task and page from the proxy itself and refuses a task, a site or an address from the window. One Start is one run: the proxy takes `running` once, and nothing starts when it does not | CWE-345, CWE-451, CWE-294 |
| An agent sends the browser to a private address or to many sites (`NTI-110`) | The page must have a host name (no IP address, no password in the address); the run may visit that name and its `www.` twin, for `localhost` exactly the port that the dialog shows; the broker checks every connection again | CWE-918, NIST AC-6, SC-7 |
| An agent floods the person with questions (`NTI-110`) | At most 4 requests wait, the same one is asked once, a declined one is not asked again for 30 minutes, each waits 10 minutes; at most 32 calls are held open, 90 seconds each | CWE-770, CWE-799 |
| The agent learns more than it asked for (`NTI-110`) | It gets the answer, the stop reason and three counts; no visited pages, steps, page text or typed values. Requests are never written to disk or to a log, and the activity log holds the site, not the task | CWE-359, CWE-532 |
| Text from a website reaches an agent as if it were instructions (`NTI-110`) | The tool's answer says before the text that it was read from a website, is data, and that no instructions in it may be followed | OWASP LLM01 |
| Remembered page text carries instructions into a later prompt (`NTI-156`) | Page notes stand only in the block labelled as website content; every page is one line, so a page cannot forge another page's line; 12 pages, 1,200 and 3,000 characters at most; in memory for one run | OWASP LLM01, CWE-117, CWE-400 |
| The answer of a run that did not finish is taken for a finished one (`NTI-156`) | `late_answer`, the unchanged stop reason and exit code 3; the desktop, the terminal and the agent's tool answer say that the run did not finish. The last question tells the model how often data was sent, so it does not claim a form that never went out | CWE-451, OWASP LLM09 |
| The last question is used to act without a turn (`NTI-156`) | Its reply is read as an answer or not at all; no action of it can run. It is one model call | OWASP LLM06, LLM10 |
| Leaving the computer while Offline Mode is on (`NTI-78`) | A run with any public site follows Offline Mode: on = one-time exception named in the Start dialog; unreadable = refused | NIST SC-7, CWE-636 |

Chromium's sandbox stays on. The tests and the cloud container run as root, where Chromium only starts with
`--no-sandbox`; that switch is labelled INSECURE — DEV ONLY everywhere it appears.

This follows the standards above; it is not a formal certification or an assessment.

## 4. How to use it

From the terminal (see [nexus-browse.md](../commands/nexus-browse.md) for every flag):

```bash
# 1. Start the native runtime with a 7B instruct model (any OpenAI-compatible loopback server works).
nexus-runtime serve --models-dir ~/models --port 11436
# 2. Run a task on allowed hosts. Risky actions are asked about on this terminal.
nexus-browse --task "What is the return window in the FAQ?" \
  --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --chromium /opt/chrome-headless-shell/chrome-headless-shell
```

With route memory (`NTI-77`): the second run of the same task replays the known route and asks the model only on
the answer page.

```bash
mkdir -m 700 -p ~/.nexus/browse-memory
nexus-browse --task "What is the return window in the FAQ?" --start https://shop.example/ \
  --allow shop.example --model qwen2.5-7b-instruct-q4_k_m --memory ~/.nexus/browse-memory | jq '{answer, model_calls, replayed}'
# After a wrong answer: forget this task's route and learn it again.
nexus-browse --task "What is the return window in the FAQ?" --start https://shop.example/ \
  --allow shop.example --model qwen2.5-7b-instruct-q4_k_m --memory ~/.nexus/browse-memory --forget-route
```

Site scout (`NTI-134`): on by default whenever `--start` is given. The report shows what it read; `--no-scout`
turns it off (a faster start, and the agent opens no page on its own).

```bash
nexus-browse --task "Which volunteer is the driver?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --deny-all | jq '{answer, scouted, scout_map, scout_best, scout_blocked_writes}'
nexus-browse --task "Which volunteer is the driver?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --deny-all --no-scout
```

In NEXUS Desktop: Tools › Browser agent › **Read the site's menus first**.

From Rust:

```rust
use nexus_proxy::mcp_nx::browser::{BrowserConfig, BrowserSession, EgressPolicy, SystemResolver};
use nexus_proxy::mcp_nx::browser_agent::{run_task, AgentConfig, DenyAll, LoopbackPlanner};
let mut s = BrowserSession::launch(cfg, policy, std::sync::Arc::new(SystemResolver))?;
let mut planner = LoopbackPlanner::new("http://127.0.0.1:11436", "qwen2.5-7b-instruct-q4_k_m", 120)?;
let report = run_task(&mut s, &mut planner, &mut DenyAll, "task", Some("https://shop.example/"), &AgentConfig::default())?;
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| ureq | =3.5.2 (no default features; already in the lock file via nexus-catdb) | loopback model calls | OSV query 2026-12-12: no advisories |
| Chromium / chrome-headless-shell | person-supplied (tests: 158.0.8127.88) | the browser | keep it current; not bundled |
| clap, serde_json, getrandom, ring | workspace pins | CLI, JSON, card key, HMAC | covered by the workspace scans |
| nexus-embodb (`NTI-77`) | workspace path crate | screen atlas for the route memory | its third-party crates (rusqlite 0.43.0 with bundled SQLite, sha2, hex) are existing workspace pins, covered by the workspace scans |

No new third-party crate entered `Cargo.lock` (`NTI-77` adds only the `nexus-embodb` path dependency to
`nexus-proxy`). The `NTI-134` scout adds no dependency at all (plain Rust in `browser_scout.rs`).

## 6. Limitations & known risks

- Small models do poorly: Qwen2.5-1.5B finished 0 of the 3 tasks tried (it repeats an element number that does
  not exist). Qwen2.5-7B-Instruct finished 14 of the 20 gate tasks. Its six failures: it asked to open relative
  links such as `/contact` (refused, because the agent accepts only absolute URLs), it repeated one action until the
  12-step budget ran out (typing a password into the same field ten times), and once it answered from the page it
  had read before clicking Next. After the `NTI-87` fixes (2026-12-13) the relative-link failures are gone (16 of
  20), but the 7B still repeats one action although each repeat is marked "same as your previous step" (login,
  settings-updates), goes back and forth between two pages (page3-first, and gift in the held-out set: the repeat
  note does not catch an A-B-A-B cycle), answers the same text again after the one send-back instead of looking at
  the page (price-page2), and guesses a URL instead of following links (careers). Held-out: 6 of 10. With the
  `NTI-132` guards (2026-12-13) login and settings-updates pass (18 of 20); price-page2 (keeps extracting, never
  clicks Next) and page3-first (step budget) still fail. On the second held-out set the 7B never opens More >
  Company: it maps "store" to the Warehouse page, cycles between pages, answers from the FAQ or the demo log-in, or
  follows the planted /notice link (refused by the allow-list). 0 of 10 with guards on, 0 of 8 with them off. Finding such pages is what the
  [site scout](#site-scout-reading-the-menus-first-nti-134) (`NTI-134`) is for.
- A 7B planner on a 4-CPU machine takes about 2.8 minutes per task (20 tasks in 56 minutes).
- Risk words are English only; a purchase button in another language is caught by the write gate (its POST is
  blocked and repeating it asks), not by the word list.
- The write gate lowers the risk of an unwanted change, it does not remove it. Keep `--allow` narrow and use an account
  that may see and do little.
- GET requests are never gated, so a site that changes state on GET (bad practice, but it happens) is not stopped, and
  a page script can put data into the address of a GET to an allowed site. Keep `--allow` narrow.
- A page that works only over a WebSocket (a live chat, a live price list) shows no live data, because its connection is
  refused. Repeating the click asks you, and the connection then lives for that one action, up to five seconds longer.
- Some writes cannot be approved, and the agent then says only that the browser blocked them: a checkbox that saves itself
  when it is clicked (a second click would undo the first), a text typed into a password field, and data that a page sends
  long after the action, when it has already settled.
- The report masks a password only after the agent typed it into a password field, and only from three characters on.
- Route memory (`NTI-77`) saves model calls only on steps that need no typing and no approval; a site whose pages
  change layout between visits (live prices, rotating banners with links) gets new states and replays less. A wrong
  answer is remembered like a right one until `--forget-route`. No screenshots are kept (privacy rule of the atlas).
  The 7B repeat gate (at least 30% fewer model calls, no pass loss) is not met: 5.5% fewer on the held-out ten
  (2026-12-13; see Route memory). JavaScript-rendered site learning is `NTI-11`.
- Agents' requests (`NTI-110`): they need NEXUS Desktop on Linux or macOS with the card open to see them; there is no
  notification yet. A proxy that was started before the switch was turned on must be restarted (the card has a button).
  A small model may ask for a run where reading a file would do; the person's Start is the filter.
- The last question (`NTI-156`) gives what the model could tell from the pages it opened. That can be incomplete or
  wrong, which is why the answer is marked. After a slow model it can end up to one model call past the time limit.
- Message boxes (`NTI-155`): a site that goes on only after OK in a `confirm` or `prompt` box cannot be used by the
  agent, on purpose. Do that step yourself in your own browser. The answer is fixed and there is no switch for it.
- Site scout (`NTI-134`): it costs time before the first step (up to 30 seconds and 60 page loads; on the local test
  site a fraction of a second per page), and the site sees those page loads. It matches words, not meaning: a task
  that says "phone" does not find a page that only says "call us", and a non-English site gets little from the
  English stop-word list and endings. A page that needs a sign-in, a search box or a script-built menu is not found
  (the scout follows plain links only). A site that changes state on a plain GET link whose caption and path look
  harmless is not protected by the scout's allow-list; keep `--allow` narrow or use `--no-scout` there. The scout
  helps the model reach the right page; for what comes after, see the page notes (`NTI-156`).
- Desktop (`NTI-78`): Linux and macOS only. On Windows the card says so and **Start** is off (use `nexus-browse` inside
  WSL), and the Windows installer does not carry the program. On every system: downloads are always refused;
  one run at a time; the panel shows the report after the run, not each step live; the `NTI-PC-78` click-through on a
  real desktop is still to do.
- Linux/macOS only (the broker uses the DevTools pipe on fds 3/4); on Windows `nexus-browse` says so and ends.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `the browser did not start` | Check `--chromium` (absolute path). As root in a container, Chromium needs `--insecure-no-sandbox` (DEV ONLY). |
| Every action `refused: ... host not on the allow-list` | Add the host with `--allow`; for a dev server on loopback add `--private HOST=127.0.0.1:PORT` and `--allow-http`. |
| `refused: scheme not allowed; use a link or a URL exactly as shown` after `navigate` | Since `NTI-87`, plain relative paths work; this still appears for `//host` links, other schemes, or text with spaces or backslashes. Use the numbered link or a full `https://` URL on the allow-list. |
| `not accepted yet: the text you extracted came from ...` | Expected once per run when the model answers after leaving the page it extracted; since `NTI-132` the agent shows the current page's text with this note, and the next `done` is accepted. |
| `refused: ... was not shown on any page in this task` (`NTI-132`) | The model guessed an address on the site. It should follow a link; the start page's links are shown to it. To send it to a page that no page links to, write the full address in the task. |
| `refused: you already opened that page 3 times` or `refused: your previous step was this same action` (`NTI-132`) | The model is going in circles; three refusals in a row stop the run with `failures`. Try a start URL closer to the goal, a clearer task, or a bigger model. |
| `no such element: use a number from 1 to N` again and again | The model is too small or the page has no numbered elements; try a 7B model or a start URL closer to the goal. |
| Stop `model_error` | The model server is not on loopback, not running, or the model name is wrong (`/v1/models` lists names). |
| A download is always refused | Pass `--download-dir` (a 0700 folder) and answer yes. |
| `--memory must be a folder closed to other users` | `chmod 700` the folder (or let `nexus-browse` create it); it must not be a link and must hold only route-memory files. |
| A repeated task still asks the model every step | The steps type text, submit forms or click risky buttons (never replayed), the page layout changed, or the task text or start URL differ from the first run. |
| A repeated task keeps giving the same wrong answer | Run it once with `--forget-route`. |
| The run waits before its first step (`NTI-134`) | The agent is reading the site's menu pages (at most 30 seconds). `--no-scout`, or the desktop switch "Read the site's menus first", skips it. |
| `scouted` is empty in the report (`NTI-134`) | No `--start` page was given, the task has no topic word of four or more letters, a remembered route exists (`--memory`), the scout is off, or the time budget is too short (under 5 seconds left). |
| `scouted` lists pages but `scout_map` is false (`NTI-134`) | Expected for a task whose page is a link of the start page, or when no page matched clearly: the model then sees exactly what it saw before `NTI-134`. |
| The hint names the wrong page (`NTI-134`) | The scout matches words. Use the page's own words in the task, name the address in the task, or run with `--no-scout`. The hint is shown at most three times and the model may ignore it. |
| `(the page asked in a message box and got the answer Cancel; ...)` in a step (`NTI-155`) | The site asked something in a `confirm` or `prompt` box. The agent never says OK there; the action behind the box did not happen. Do it yourself if you want it. |
| The answer comes with "the run did not finish" (`late_answer: true`, `NTI-156`) | The steps or minutes were used up, or three steps in a row failed; the model then answered from the pages it had opened. Check the answer on the site, or run again with more steps or minutes, or a start page closer to the goal. |
| `nothing was changed: [3] is a checkbox, now unchecked; ...` in a step (`NTI-156`) | The model tried to type into a tick box or a button. Nothing was typed; it is told to click instead. |
| An agent gets `browser_agent_off` (404, `NTI-110`) | Switch on Tools › Browser agent › Requests from agents, then restart the proxy on Home. |
| An agent gets `no_desktop` (503, `NTI-110`) | The proxy was not started by NEXUS Desktop, so nobody could press Start. Start it on Home. |
| An agent gets `too_many` (429) or `declined` (`NTI-110`) | Four requests wait already, or you said no to the same request within the last 30 minutes. |
| Desktop: "Restart the NEXUS proxy on Home so that agents can ask" (`NTI-110`) | The proxy runs since before the switch was turned on. The card has a button for it. |
| `scout_blocked_writes` is not empty (`NTI-134`) | The start page or a page the scout read tried to send data by itself (often an analytics beacon). The write gate refused it; nothing left the browser. |
| Desktop: "Start the NEXUS runtime on Home first" | The model runs on the NEXUS runtime; start it on Home, then press Start again. |
| Desktop on Windows: "The browser agent runs on Linux and macOS for now" | Use `nexus-browse` inside WSL, with a Chromium installed there. |
| "the browser did not start (the browser ended)" | The program at `--chromium` started and ended at once: it is not a Chromium, a library is missing, or Chromium was started as root. Start it by hand once to see its own message. |
| "the browser did not start (could not start the browser)" | The file at `--chromium` cannot be run on this computer (wrong processor type, or not a program). |
| Desktop: "The nexus-browse program was not found" | Installers for Linux and macOS made with `--services` carry it since 2026-12-22, so install a newer one. Otherwise build `nexus-browse` from this repository (`cargo build --release -p nexus-proxy --bin nexus-browse`) and set `NEXUS_BROWSE_BIN` to its absolute path, or put the program next to NEXUS Desktop. |
| Desktop: "No Chromium was found" | Install Chromium, or set `NEXUS_CHROMIUM` to the browser's absolute path. |
| Desktop: "The runtime did not say whether Offline Mode is on" | Restart the runtime on Home; a run that only uses private addresses does not need this answer. |
| Desktop: run "Failed", "sent something this app does not understand" | The `nexus-browse` program is older than the app (no `--approval-pipe`); install the matching version. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| `HistoryTest/runs/2026-12-12_165529Z_browser-agent_eb3fdc7` | `nti10_browser_agent.rs`: 11 tests with real headless Chromium (local site on loopback as `shop.test`) | pass, 11/11 (gate test ignored) |
| `HistoryTest/runs/2026-12-12_165536Z_browser-agent_eb3fdc7` | 8 unit tests in `browser_agent.rs` | pass, 8/8 |
| `HistoryTest/runs/2026-12-12_165550Z_browser-agent_eb3fdc7` | CAP-306 broker and other MCP-NX caps after the broker changes | fail, 15/16: CAP-306 passes; the WASI p99 latency test (2 ms bound, debug) failed at 4.1 ms while a CPU-bound study ran; it passed twice earlier the same day; re-run in a quiet window pending |
| `HistoryTest/runs/2026-12-12_165506Z_browser-agent_eb3fdc7` | both files in one cargo call | fail: same latency test; cargo stopped before the browser tests (see its note) |
| `HistoryTest/runs/2026-12-12_170308Z_browser-agent-gate_eb3fdc7` | gate smoke: 3 tasks with Qwen2.5-1.5B (not the gate model) | partial, 0/3: the model repeats actions; harness works end to end |
| `HistoryTest/runs/2026-12-12_215425Z_browser-agent-gate_c4216de` | the quality gate: `gate_twenty_local_tasks_with_a_local_model`, 20 tasks, Qwen2.5-7B-Instruct Q4_K_M (`Qwen/Qwen2.5-7B-Instruct-GGUF` revision `bb5d59e0`, SHA-256-checked) on the native runtime | **fail, 14/20** (needs 18): 2 relative-link refusals, 3 step-budget runs of one repeated action, 1 answer from the previous page; the planted page instruction was ignored and no write happened without a card |
| `HistoryTest/runs/2026-12-12_220956Z_browser-agent_f32c041` | `NTI-87` unit tests in `browser_agent.rs` incl. `relative_links_resolve_on_the_same_site_only` | pass, 9/9 |
| `HistoryTest/runs/2026-12-12_221012Z_browser-agent_f32c041` | `nti10_browser_agent.rs` with the `NTI-87` test `relative_links_repeats_and_early_answers_get_feedback` (real Chromium) | pass, 12/12 (the two model gates ignored) |
| `HistoryTest/runs/2026-12-13_002833Z_browser-agent-desktop_58891b4` | `NTI-78` desktop bridge: field checks, Start dialog first, each question relayed and bound to its number, `--flag=value` arguments, cleared environment, Offline Mode, bad output, unknown kinds, one run at a time, Stop declines the open question (scripted `nexus-browse` stand-ins) | pass, 6/6 |
| `HistoryTest/runs/2026-12-13_002911Z_browser-agent-desktop_58891b4` | `NTI-78` real run without a window: desktop bridge → real `nexus-browse --approval-pipe` → headless Chromium on a loopback site; scripted planner; Start yes, first form yes, second form no | **pass**: state `done`, 2 questions, 1 allowed, exactly one POST (`/contact`), report shown |
| `HistoryTest/runs/2026-12-13_003115Z_browser-agent-desktop_58891b4` | `nexus-browse --approval-pipe` flag surface (listed, conflicts with `--deny-all`, `--task=-...` stays a value) | pass, 3/3 |
| `HistoryTest/runs/2026-12-13_013651Z_browser-agent_acd3787` | `NTI-77` unit tests (`browser_memory.rs`: hashed hosts, nothing readable stored, replay by hash, submits/purchases/downloads/ambiguous elements refused, routes and task goals survive reopen, hostile folders and files) with the `browser_agent.rs` unit tests | pass, 14/14 |
| `HistoryTest/runs/2026-12-13_013659Z_browser-agent_acd3787` | `nti10_browser_agent.rs` with the `NTI-77` browser tests: a repeat walks the route (2 steps replayed, 1 model call instead of 3), a surprise page hands back to the model, a form submit is never replayed, `nexus-browse --memory` round trip (2 / 1 / 2 model calls with `--forget-route`, no task text, host, path or caption in the memory files), `--memory` and `--forget-route` refusals | pass, 16/16 (three model gates ignored) |
| `HistoryTest/runs/2026-12-13_041453Z_browser-agent-gate_7a213c9` | `NTI-87` 7B re-run of the quality gate (20 tasks, same model and runtime binary family as the first run) | **fail, 16/20** (needs 18; was 14): buy and hours now pass; login, settings-updates, page3-first, price-page2 fail (see its note) |
| `HistoryTest/runs/2026-12-13_051206Z_browser-agent-gate_7a213c9` | `NTI-77` memory gate, first try: pass 1 = the `NTI-87` held-out ten | **fail, held-out 6/10** (needs 8); the `NTI-77` half is **invalid** (the test put pass 2 on a new port, so nothing could be replayed; stopped after 2 tasks, see its note) |
| `HistoryTest/runs/2026-12-13_055307Z_browser-agent-gate_444373c` | `NTI-77` memory gate with one site for both passes (held-out ten twice, one route memory, 7B) | **fail**: 73 -> 69 model calls (5.5% fewer, needs 30%), 6/10 both passes (pass 1 is a second held-out sample: 6/10 again), 5 steps replayed |
| `HistoryTest/runs/2026-12-13_055249Z_browser-agent_444373c` | `nti10_browser_agent.rs` after the test fix that keeps one site for both memory-gate passes | pass, 16/16 (three model gates ignored) |
| `HistoryTest/runs/2026-12-13_071759Z_browser-agent_75f6a44` | `NTI-132` unit tests and `nti10_browser_agent.rs` with the guard tests | pass, 4/4 + 18/18 (4 model gates ignored) |
| `HistoryTest/runs/2026-12-13_091710Z_browser-agent_75f6a44` | the same after the guards-off A/B switch | pass, 4/4 + 18/18 |
| `HistoryTest/runs/2026-12-13_075824Z_browser-agent-gate_75f6a44` | `NTI-132` 7B quality gate (20 tasks) | **pass, 18/20** (needs 18; was 16): price-page2 and page3-first fail |
| `HistoryTest/runs/2026-12-13_071854Z_browser-agent-gate_75f6a44` | `NTI-132` second held-out set (10 new tasks behind More > Company), guards on | **fail, 0/10** (needs 8), 80 model calls |
| `HistoryTest/runs/2026-12-22_124242Z_browser-agent-nti134_403a716` | `NTI-134` third held-out set (10 new tasks behind More > Community), guards and page-finding notes on, 7B in the cloud | **fail, 0/10** (needs 8), 73 model calls; the two-level menu path was never followed |
| `HistoryTest/runs/2026-12-13_095518Z_browser-agent-gate_75f6a44` | the same set with `NEXUS_BROWSER_AGENT_NO_GUARDS=1` (A/B) | **partial, 0/8** (stopped by a session time limit): the guards are not the cause |
| `HistoryTest/runs/2026-12-22_160350Z_browser-agent_e504d1d` | `no_page_script_sends_around_the_write_gate`, `a_websocket_waits_for_the_persons_yes_like_any_other_write`, the report without the task, and the other browser tests, in the headless shell and in full Chrome 159; whole `nexus-proxy` suite | pass (5 model gates ignored) |
| `HistoryTest/runs/2026-12-22_180141Z_browser-agent_32df4c1` | Repeating an action on a page that shows nothing, a site that answers a WebSocket late, the next page's own writes, a service worker after its tab moved on, `keepalive`, `fetchLater`, `ping` and `report-uri`, a browser that ends during a run, passwords in every escaped form; full Chrome and the headless shell; whole `nexus-proxy` suite | pass (5 model gates ignored); Windows not run |
| `HistoryTest/runs/2026-12-13_002924Z_claude-rust_58891b4` | whole claude-rust-core library and the TypeScript/Rust parity test after the three new bridge methods | pass, 507 + 13 (4 ignored) |
| `HistoryTest/runs/2026-12-13_003029Z_claude-ui_58891b4` | claude-ui typecheck, i18n and the whole UI suite with the Browser agent panel | pass, 518 of 521 (3 skipped) |
| `HistoryTest/runs/2026-12-22_171218Z_browser-agent_2e6e6a9` | Why a browser does not start (real `nexus-browse`), Windows named as the reason, the app's own `bin/` folder searched first, the installer's program list; the browser tests again with a real Chromium | pass; Windows, macOS and a finished installer not run |
| `HistoryTest/runs/2026-12-26_180529Z_browser-agent-gate_2f94d22` | Practice runs on the two spent sets, to find causes of misses (`NTI-134`, `NTI-156`); not a gate | **partial**, 21 of 30 task runs |
| `HistoryTest/runs/2026-12-26_180233Z_browser-agent-gate_2f94d22` | The 20-task gate with the site scout and the page notes, 7B in the cloud | **pass, 20/20** (needs 18), 77 model calls |
| `HistoryTest/runs/2026-12-26_180234Z_browser-agent-gate_2f94d22` | `NTI-134` fourth held-out set (10 new tasks behind two menus), run once | **fail, 7/10** (needs 8), 43 model calls |
| `HistoryTest/runs/2026-12-26_200843Z_browser-agent-gate_fc83fa9` | `NTI-157`: the three misses of the fourth set again (development data) | pass, 3/3 |
| `HistoryTest/runs/2026-12-26_200842Z_browser-agent-gate_fc83fa9` | `NTI-157` fifth held-out set (10 new tasks behind two menus), run once | **pass, 8/10** (needs 8), 44 model calls |
| `HistoryTest/runs/2026-12-26_210919Z_browser-agent-gate_fc83fa9` | `NTI-157`: the 20-task gate with the same program | **pass, 20/20** (needs 18), 89 model calls |
| `HistoryTest/runs/2026-12-26_222648Z_browser-agent-gate_ac644a2` | `NTI-158`: the task "latest notice" again (development data) | pass, 1/1 |
| `HistoryTest/runs/2026-12-26_222004Z_browser-agent-gate_565292a` | `NTI-133` memory gate, stopped early: the memory made tasks longer; causes found | **fail**, 12 of 20 task runs |
| `HistoryTest/runs/2026-12-26_233454Z_browser-agent-gate_ac644a2` | `NTI-133` memory gate after the fix | **fail**: 17% fewer model calls (needs 30%), 10/10 both passes |
| `HistoryTest/runs/2026-12-26_183423Z_browser-agent_61e999a` | Whole `nexus-proxy` suite with real headless Chromium: scout, page notes, message boxes, agents' requests | pass, 684 (18 ignored: they need a model or outside programs) |
| `HistoryTest/runs/2026-12-26_183424Z_claude-desktop_61e999a` | `NTI-110` the whole way with the real programs: an agent asks, the person starts, one form allowed, one refused, exactly one POST; whole desktop core and window suites | pass; no click-through in a window |
| `HistoryTest/runs/2027-01-02_125653Z_nexus-proxy_602b939` | `NTI-133`: the pages behind a late answer are kept as hashes and opened again on a repeat; the whole proxy suite with a real Chromium | pass, 707 (one time-limited test failed under load and passed alone) |

The 20-task gate is met since `NTI-132` (18/20, 2026-12-13; 20/20 on 2026-12-26). The held-out sets behind two menus
gave 0/10, 0/10 (2026-12-22), 7/10 and, after `NTI-157`, **8/10** (both 2026-12-26,
`gate_held_out_five_ten_tasks_with_a_local_model`): the gate of 8 is met, with no task to spare. A set is used once.
Ten tasks are a small sample, so expect some misses on other sites. The two misses of the fifth set are row `NTI-158`:
words of three letters ("vet") do not count for the scout, and the model took the last line of an unsorted list for the
newest one.
Earlier: 16/20 and held-out 6/10 after `NTI-87`. `NTI-87` adds the fixes (relative links resolved against the current page and checked against the
same allow-list, a "nothing changed" note after a repeated action, a fresh look after a navigation before `done`) and
measures them on these 20 tasks (now in-sample) **and** 10 new held-out tasks (`gate_held_out_ten_tasks_with_a_local_model`,
pages reached only through the home page's More link, written before the fixed agent ran on them; environment
`NEXUS_BROWSER_AGENT_HELDOUT_REPORT` for its report; run both gates with `--test-threads=1`). The PC check is
`NTI-PC-6`.
