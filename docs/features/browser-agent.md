# Browser agent: a local model drives a throw-away browser (`NTI-10`)

Status: **Experimental** (2026-12-12). Library `nexus_proxy::mcp_nx::browser_agent` and the `nexus-browse` command
are built and tested with real headless Chromium (11 deterministic tests). The plan's quality gate (at least 18 of 20
local tasks with a 7B model) is **not met yet**: Qwen2.5-7B-Instruct finished 14 of 20 (2026-12-12); see
[Test evidence](#8-test-evidence) and the fixes planned in `NTI-87`. Plan row:
[`NTI-10`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (§5.7). It is opt-in: nothing in the runtime or the desktop
calls it yet (`NTI-78`).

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
| `nexus-browse` | The terminal command ([nexus-browse.md](../commands/nexus-browse.md)): asks approvals on `/dev/tty`. |

**The write gate.** For the whole run, every request of every agent tab (and of cross-site frames) is paused inside
the browser (`Fetch.enable`). GET, HEAD and OPTIONS go on; any other method fails with `BlockedByClient` unless the
current action was approved. This catches what element checks cannot: a page script that posts by itself, or a
button that calls `fetch(..., {method: "POST"})`. When a click's write was blocked, repeating that click asks the
person (`page_write`) and, if approved, the write goes through once.

**Pop-ups and tabs.** New windows a page opens are attached paused and closed before they run a line; after each
action any page in the session's browser context that the agent did not open is closed. Links with
`target=_blank` are shown as "(opens a new tab)", and the model opens them with `open_tab`, which goes through the
same allow-list and write gate.

**Report.** `RunReport`: task, answer, stop reason (`done`, `step_budget`, `time_budget`, `failures`,
`model_error`, `browser_error`), every step (action, outcome, approval asked and answer, URL, refused writes),
approvals asked and granted, writes let through, pop-ups closed, downloads (state, bytes, SHA-256). Text typed into
a password field shows as `***`.

## 3. How it is secure

Threat model: every web page is hostile. It can hide instructions in its text (prompt injection), swap a button
after the model read it, post by script, open pop-ups, offer a download with a path in its name, use invisible or
direction-changing characters, and try to reach private addresses. The model's reply is untrusted too.

| Threat | Control | Standard |
|---|---|---|
| Model or page sends the browser to another site or a private address | Broker egress proxy: allow-listed hosts only, private and rebinding addresses refused, checked again on every connection; `navigate` pre-checks the URL | CWE-918, NIST AC-3, SC-7 |
| Unapproved state change (form post, purchase, log-in) | Risk classification plus the browser-level write gate; `DenyAll` default; approvals only by a signed one-use card | OWASP LLM06 (excessive agency), NIST AC-6, AC-3 |
| Prompt injection in page text | Page content is labelled as website content; it cannot widen the allow-list or approve anything; tested with an injected "SYSTEM NOTICE" page | OWASP LLM01 |
| Element swapped between reading and acting | Re-probe right before each action; tag and caption must match | CWE-367 (TOCTOU) |
| Page monkeypatches DOM functions the agent uses | Agent code runs in its own isolated world; only compile-time constant functions, arguments passed as JSON | CWE-94 |
| Pop-ups running outside the gate | Closed while paused; stray pages closed after each action | CWE-1021 |
| Download path tricks and big files | Downloads denied unless approved and a 0700 folder is set; file named by the browser's random id; 64 MiB cap | CWE-22, CWE-400 |
| Approval question that reads differently from the action | Page text in questions loses control, zero-width, bidi and tag characters | CWE-451, CWE-150 |
| Secrets in logs | Typed passwords replaced by `***` in the report and the prompt history; card key from the OS CSPRNG, never stored | CWE-532, NIST SC-13 |
| Runaway loops and huge pages | Step, time and consecutive-failure budgets; caps on elements (150), state text (2,000), extract (8,000), model reply (16 KiB), task (4,000) | CWE-400, CWE-834 |
| Model endpoint used to reach the network | Planner speaks plain HTTP to loopback only, no proxy, no redirects | CWE-918, CWE-601 |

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

No new crate entered `Cargo.lock`.

## 6. Limitations & known risks

- Small models do poorly: Qwen2.5-1.5B finished 0 of the 3 tasks tried (it repeats an element number that does
  not exist). Qwen2.5-7B-Instruct finished 14 of the 20 gate tasks. Its six failures: it asked to open relative
  links such as `/contact` (refused, because the agent accepts only absolute URLs), it repeated one action until the
  12-step budget ran out (typing a password into the same field ten times), and once it answered from the page it
  had read before clicking Next. Planned fixes are row `NTI-87`.
- A 7B planner on a 4-CPU machine takes about 2.8 minutes per task (20 tasks in 56 minutes).
- Risk words are English only; a purchase button in another language is caught by the write gate (its POST is
  blocked and repeating it asks), not by the word list.
- GET requests are never gated, so a site that changes state on GET (bad practice, but it happens) is not stopped.
  Keep `--allow` narrow.
- No screenshots and no screen atlas storage yet (`NTI-77`); no runtime route, MCP tool or desktop approval cards
  yet (`NTI-78`). JavaScript-rendered site learning is `NTI-11`.
- Linux/macOS only (the broker uses the DevTools pipe on fds 3/4); Windows is refused.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `the browser did not start` | Check `--chromium` (absolute path). As root in a container, Chromium needs `--insecure-no-sandbox` (DEV ONLY). |
| Every action `refused: ... host not on the allow-list` | Add the host with `--allow`; for a dev server on loopback add `--private HOST=127.0.0.1:PORT` and `--allow-http`. |
| `refused: scheme not allowed; use a link or a URL exactly as shown` after `navigate /path` | The model wrote a relative link. Until `NTI-87`, the agent needs an absolute `http(s)://` URL; a start URL on the right page or clicking the numbered link avoids it. |
| `no such element: use a number from 1 to N` again and again | The model is too small or the page has no numbered elements; try a 7B model or a start URL closer to the goal. |
| Stop `model_error` | The model server is not on loopback, not running, or the model name is wrong (`/v1/models` lists names). |
| A download is always refused | Pass `--download-dir` (a 0700 folder) and answer yes. |

## 8. Test evidence

| Run | What | Result |
|---|---|---|
| `HistoryTest/runs/2026-12-12_165529Z_browser-agent_eb3fdc7` | `nti10_browser_agent.rs`: 11 tests with real headless Chromium (local site on loopback as `shop.test`) | pass, 11/11 (gate test ignored) |
| `HistoryTest/runs/2026-12-12_165536Z_browser-agent_eb3fdc7` | 8 unit tests in `browser_agent.rs` | pass, 8/8 |
| `HistoryTest/runs/2026-12-12_165550Z_browser-agent_eb3fdc7` | CAP-306 broker and other MCP-NX caps after the broker changes | fail, 15/16: CAP-306 passes; the WASI p99 latency test (2 ms bound, debug) failed at 4.1 ms while a CPU-bound study ran; it passed twice earlier the same day; re-run in a quiet window pending |
| `HistoryTest/runs/2026-12-12_165506Z_browser-agent_eb3fdc7` | both files in one cargo call | fail: same latency test; cargo stopped before the browser tests (see its note) |
| `HistoryTest/runs/2026-12-12_170308Z_browser-agent-gate_eb3fdc7` | gate smoke: 3 tasks with Qwen2.5-1.5B (not the gate model) | partial, 0/3: the model repeats actions; harness works end to end |

| `HistoryTest/runs/2026-12-12_215425Z_browser-agent-gate_c4216de` | the quality gate: `gate_twenty_local_tasks_with_a_local_model`, 20 tasks, Qwen2.5-7B-Instruct Q4_K_M (`Qwen/Qwen2.5-7B-Instruct-GGUF` revision `bb5d59e0`, SHA-256-checked) on the native runtime | **fail, 14/20** (needs 18): 2 relative-link refusals, 3 step-budget runs of one repeated action, 1 answer from the previous page; the planted page instruction was ignored and no write happened without a card |

The gate is open. `NTI-87` adds the fixes (relative links resolved against the current page and checked against the
same allow-list, a "nothing changed" note after a repeated action, a fresh look after a navigation before `done`) and
measures them on these 20 tasks (now in-sample) **and** 10 new held-out tasks. The PC check is `NTI-PC-6`.
