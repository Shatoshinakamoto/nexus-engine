# `nexus-browse` — run the native browser agent from the terminal (`NTI-10`)

`nexus-browse` gives a task to the [browser agent](../features/browser-agent.md): a local model drives a fresh,
throw-away headless Chromium on the hosts you allow, one action per step, and every action that can change
something on a site waits for you to type `yes`. It prints the run report as JSON.

**Required privileges:** none. Run it as your normal user. Root is not needed and not recommended: as root,
Chromium refuses to start unless its sandbox is turned off (`--insecure-no-sandbox`, dev containers only).

**Platforms:** Linux and macOS. NEXUS controls Chromium over the DevTools pipe (file descriptors 3 and 4), which it has
on these systems only. On Windows the program says so and ends with code 4, also when flags are missing or wrong
(`--help` and `--version` work); run it inside WSL, with a Chromium installed there.

**Where it comes from:** installers of NEXUS Desktop for Linux and macOS that were made with `--services` carry it
(since 2026-12-22; [packaging](claude-rust-package.md)). To build it: `cargo build --release -p nexus-proxy --bin
nexus-browse`.

## Synopsis

```
nexus-browse --task TEXT --allow HOST [--allow HOST ...] --model NAME --chromium PATH [options]
```

## Flags

| Flag | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `--task` | text | required | 1–4,000 characters | What to do, in plain words. | Shown to the model only. |
| `--start` | URL | none | `https://` (or `http://` with `--allow-http`) on an allowed host | First page to open. | Checked against the allow-list before the browser sees it. |
| `--allow` | host | required, repeatable | `example.com` or `*.example.com`; lower-case DNS names; no IP literals, ports or paths | Hosts the browser may reach (pages, scripts, images, redirects). | Keep it narrow: every allowed host can receive what the agent types once you approve a submit. |
| `--allow-http` | switch | off | — | Also allow plain `http://`. | Plain HTTP can be read or changed on the way; use it for local dev servers only. |
| `--private` | `HOST=IP:PORT` | none, repeatable | HOST must also be given exactly with `--allow` (no wildcard) | Lets one allowed host reach one private address (for example a dev server on `127.0.0.1:8000`). The host resolves to exactly that address. | An operator exception to the private-address refusal; another name on the same address is still refused (DNS rebinding). |
| `--endpoint` | URL | `http://127.0.0.1:11436` | plain `http://` on a loopback address | The OpenAI-compatible model server (default port: `nexus-runtime serve`). | Loopback only, no proxy, no redirects. |
| `--model` | name | required | letters, digits and `_ . : / -`, ≤ 128 | Model name on that server (`GET /v1/models` lists them). | — |
| `--chromium` | path | required (or `NEXUS_CHROMIUM`) | absolute path | Chromium or chrome-headless-shell binary. | Use a current build; the browser is the main attack surface. |
| `--max-steps` | integer | 15 | 1–50 | Most model calls. | Bounds cost and loops (CWE-834). |
| `--max-seconds` | integer | 900 (300 until 2026-12-26) | 10–3600 | Most seconds for the whole run. A run that only read pages stops as soon as one more model call as slow as the slowest one so far would pass the limit, and asks the model one last question instead (`NTI-156`). A model call that is under way is not cut off, so a run can end later than this by one call. | Bounds cost and time (CWE-400). |
| `--model-timeout` | integer | 600 (120 until 2026-12-26) | 5–1800 | Most seconds for one model reply. A 7B model without a graphics card needs up to a minute or two for a long page. | — |
| `--download-dir` | path | none | a folder you own, mode 0700 (created 0700 if missing); not a link | Where approved downloads go. Without it every download is refused. | Files are named by the browser's random id, never by the site (CWE-22); 64 MiB cap. |
| `--report` | path | none | a path that does not exist yet | Also write the JSON report to this file (0600). | Never overwrites or follows an existing path. |
| `--deny-all` | switch | off | — | Refuse every risky action without asking (unattended runs). | The safe choice for scripts. |
| `--approval-pipe` | switch | off | not with `--deny-all` | `NTI-78`: ask approvals over stdin/stdout instead of the terminal. NEXUS Desktop starts the program this way and shows each question in a native dialog (see [Pipe protocol](#pipe-protocol---approval-pipe)). | The program trusts its parent with the answers: use it only from NEXUS Desktop or another program that asks a person. |
| `--insecure-no-sandbox` | switch | off | — | Turn off Chromium's sandbox. | **INSECURE — DEV ONLY.** Only for root in a throw-away container. Prints a warning. |
| `--memory` | path | none | a folder you own, mode 0700 (created 0700 if missing); not a link | `NTI-77` route memory: pages and steps are kept as hashes in a screen atlas (`browse-atlas.sqlite`) and each finished task's answer page in `browse-routes.json`. A repeated task walks its known route without model calls; the model answers on the remembered page. Since `NTI-133` a question answered by an unfinished run also leaves the hashes of up to six pages; the next run opens them again and asks once. | Stores no page text, URLs, host names, typed text or task text (hashes only). Replayed steps pass the same approval checks; form submits, purchases, log-ins, downloads and typing are never replayed. |
| `--no-scout` | switch | off | — | `NTI-134`: do not let the agent read the start site's menu pages itself before the first model call. By default (with `--start`) it reads up to 60 same-site pages, read only, in at most 30 seconds, in a tab of its own that it closes afterwards, and shows the model a short site map when a page behind a menu matches the task. | Off = the agent opens no page on its own. On, the scout only sends GET requests to same-site links that pass its allow-list (no downloads, purchases, new tabs, action words or odd query strings), the write gate stays on, and every page it opened is listed in the report (`scouted`). |
| `--forget-route` | switch | off | needs `--memory` | Forget this task's remembered answer page before the run (for example after a wrong answer); the run then learns it again. | — |
| `-h`, `--help` / `-V`, `--version` | — | — | — | Help and version. | — |

## Approvals

When the model picks a risky action (`form_submit`, `login`, `purchase`, `download`, `password`, `page_write`), the
command prints the page, the element as the model saw it and the form or request details on your terminal
(`/dev/tty`, not stdin, so a pipe or file cannot answer for you) and waits for one line. Type `yes` (or `y`) to allow
that one action; anything else refuses it, and the model is told it was refused. Each answer is tied to a signed
card that works once, for that exact action, for 5 minutes. With no terminal (cron, CI) every risky action is
refused and a note is printed.

### Pipe protocol (`--approval-pipe`)

Added by `NTI-78` for NEXUS Desktop (Tools › Browser agent). Every line is one JSON object.

- **Question** (stdout): `{"type":"approval","n":N,"kind":K,"url":U,"element":E,"detail":D,"card":C}`. `n` counts
  from 1 in this run; `kind` is one of `form_submit`, `login`, `purchase`, `download`, `password`, `page_write`;
  `url`, `element` and `detail` are page-derived text, cleaned of control, separator and bidi characters and capped
  (300, 200 and 300 characters); `card` is the first 8 characters of the signed card id (the card itself never
  leaves the process).
- **Answer** (stdin): `{"n":N,"approve":true}` allows that one action. Anything else refuses it: `approve` false, a
  different `n`, a line that is not JSON, a line longer than 256 bytes, or a closed pipe (fail closed, NIST AC-3).
- **Report** (stdout, last line): `{"type":"report","report":{...}}` with the same report as without the flag.

The parent must answer each question before the next one comes; the program waits on stdin meanwhile. In NEXUS
Desktop a question that gets no answer within 120 seconds is refused.

## Environment variables

| Variable | Meaning |
|---|---|
| `NEXUS_CHROMIUM` | Default for `--chromium`. |

The browser runs with a cleaned environment (no inherited secrets).

## Output and exit codes

stdout: the run report as pretty JSON (`answer`, `stop`, `steps[]` with `action`, `outcome`, `approval`,
`url`, `blocked_writes`, then `approvals_asked`, `approvals_granted`, `writes_passed`, `popups_closed`,
`downloads[]` as `[state, bytes, sha256]`, `model_calls`, `replayed` = steps taken from `--memory` without a
model call, since `NTI-156` `late_answer` = the run did not finish and `answer` is the model's reply to one last question
with the pages opened so far, and since `NTI-134` `scouted[]` = the path of every page the agent opened by itself before the first model
call, also one that never answered, `scout_map` = a site map was shown to the model, `scout_best` = the page the
one-line hint named or `null`, `scout_blocked_writes[]` = what the start page and the scouted pages tried to send by
themselves before the first step, all refused). An entry of `writes_passed`,
`blocked_writes` and `scout_blocked_writes` is `METHOD url`, or `WebSocket host:port`, at most 300
characters. `blocked_writes` holds what was refused since the step before, also what the page tried by itself.
When a website shows a message box, the step's `outcome` quotes its text (since `NTI-155`): an alert is closed, and a
question (`confirm`, `prompt`) always gets the answer Cancel, so the action behind it does not happen.
The report does not repeat the task (since 2026-12-22), because a task may hold a password. A text of three or more
characters that was typed into a password field is `***` in every field of the report, the answer and the addresses
included, and in the approval questions. Still, do not write a password into the task: other programs of your account can read this command line while
it runs, the model reads the task, and the answer could repeat a password that was never typed.
With `--approval-pipe` the report is one line instead, wrapped as `{"type":"report","report":{...}}`, after the
question lines.

| Code | Meaning |
|---|---|
| 0 | The model finished with `done`. |
| 1 | The run could not begin (start URL refused, browser lost before the first step), or the `--report` path exists. |
| 2 | Bad arguments (refused before any browser starts). |
| 3 | Stopped by a budget (`step_budget`, `time_budget`, `failures`). The report may still hold an answer, marked `late_answer: true`; a line on stderr says so. |
| 4 | Model or browser error (`model_error`, `browser_error`; the report is printed), Windows, or a browser that did not start. |

A browser that did not start gives the reason and what to check, for example `the browser did not start (the browser
ended); check that --chromium ...`. As root with Chromium's sandbox on, the message says to run it as your normal user,
because Chromium refuses to start as root that way. The browser's own output is not shown (CWE-209).

## Examples

Basic: read something.

```bash
nexus-browse --task "What is the return window in the FAQ?" \
  --start https://shop.example/faq --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --chromium "$HOME/chrome-headless-shell/chrome-headless-shell"
```

Common: fill a form on your own dev server, approving the submit at the prompt, and keep the report.

```bash
nexus-browse --task "Send the contact form with name Ada and message Hello" \
  --start http://shop.local:8000/contact --allow shop.local --allow-http \
  --private shop.local=127.0.0.1:8000 \
  --model qwen2.5-7b-instruct-q4_k_m --report ./run.json
```

Advanced: unattended, nothing risky allowed, tight budgets, downloads refused.

```bash
NEXUS_CHROMIUM=/opt/chrome-headless-shell/chrome-headless-shell \
nexus-browse --task "List the product names on page 2" --start https://shop.example/products \
  --allow shop.example --allow '*.cdn.shop.example' --model qwen2.5-7b-instruct-q4_k_m \
  --deny-all --max-steps 8 --max-seconds 120 | jq -r .answer
```

Route memory (`NTI-77`): run a task twice; the second run replays the known route and asks the model on the answer
page only.

```bash
nexus-browse --task "What is the price of the Wool Rug?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --memory ~/.nexus/browse-memory --deny-all | jq '{answer, model_calls, replayed}'
```

Site scout (`NTI-134`): see what the agent read by itself, or turn that off.

```bash
nexus-browse --task "Which volunteer is the driver?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --deny-all | jq '{answer, scouted, scout_best}'
nexus-browse --task "Which volunteer is the driver?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --deny-all --no-scout | jq '{answer, model_calls}'
```

A run that did not finish (`NTI-156`): take the answer only when it is a finished one.

```bash
nexus-browse --task "How many stores are there?" --start https://shop.example/ --allow shop.example \
  --model qwen2.5-7b-instruct-q4_k_m --deny-all > run.json \
  || jq -r 'if .late_answer then "not finished, so far: \(.answer)" else "no answer (\(.stop))" end' run.json
```

## See also

- Feature page: [browser-agent.md](../features/browser-agent.md)
- Broker: [mcp-nx.md](../features/mcp-nx.md) (CAP-306)
- Plan: [`NTI-10`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)
