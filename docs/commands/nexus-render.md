# `nexus-render` - render one web page with JavaScript for site learning

Feature page: [`features/site-learning.md`](../features/site-learning.md) section 2.5. Plan row `NTI-11`. Code:
`crates/nexus-proxy/src/bin/nexus-render.rs` (helper) and `crates/nexus-sitelearn/src/render.rs` (the runner site
learning uses). Browser broker: [`features/browser-agent.md`](../features/browser-agent.md) (CAP-306).

## Purpose

Renders ONE page in a throw-away headless browser and returns the page's address and its HTML after its scripts
ran. Site learning starts it for each page of a site learned with "render JavaScript"; people do not normally run it
by hand. It runs as a normal user and needs no privileges. As root (a throw-away container only) Chromium needs
`no_sandbox`, which is INSECURE — DEV ONLY.

## Synopsis

```text
nexus-render --render-v1 < request.json > answer.json
```

`--render-v1` is the only argument (the protocol version). Anything else prints a usage line on stderr and exits 2.

## Request (stdin)

One JSON object, at most 64 KiB. Unknown fields are refused.

| Field | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `url` | string | required | `https://...` (or `http://...` with `plain_http`), at most 2,048 characters, no control characters | The page to render |
| `allow` | string list | required | 1 to 8 lower-case DNS names or `*.suffix`; no IP literals, no ports | Hosts the page may reach (site learning sends the site's own host only) |
| `plain_http` | bool | `false` | | Allow `http://` (site learning sets it only for an `http://` site with `https_only` off) |
| `private` | list of `{host, addr}` | `[]` | at most 4; `host` must be in `allow`; `addr` is one exact `ip:port` | Operator-approved private addresses (`insecure_allow_private_hosts`), bound to one name and one address. INSECURE — DEV ONLY outside tests and intranets |
| `chromium` | string | required | an absolute path to a file | The Chromium, Chrome or chrome-headless-shell program |
| `no_sandbox` | bool | `false` | honoured only as root | SECURITY-WARNING: starts Chromium without its sandbox. As any other user the answer is `render-no-sandbox-refused`. INSECURE — DEV ONLY |
| `timeout_ms` | int | required | 1,000..=120,000 | Whole budget for the page; a watchdog ends the program 5 s after it |
| `max_chars` | int | required | 1..=2,097,152 | Most characters of HTML returned |

## Answer (stdout)

```json
{"ok": true, "final_url": "https://docs.example/guide/", "html": "<html>...</html>", "writes_refused": 1, "hosts_refused": 0}
{"ok": false, "code": "render-timeout"}
```

- `final_url`: the address after scripts ran (a script may have navigated). `html`: `outerHTML` of the root element,
  read in an isolated world. Both are untrusted page content.
- `writes_refused`: requests other than GET/HEAD/OPTIONS and WebSocket connections the page tried (all refused). `hosts_refused`: connections
  the egress proxy refused (host not allowed, or not a public address).
- Refusal codes: `render-bad-request`, `render-no-browser` (no browser at that path, or it did not start),
  `render-no-sandbox-refused`, `render-refused` (the broker refused the address or the navigation), `render-timeout`,
  `render-failed` (also a browser that ended by itself), `render-unavailable-platform` (not Unix).

Exit codes: `0` an answer was written (ok or a refusal), `1` the answer could not be written, `2` bad argument or
request, `3` the watchdog ended a run that went past its budget (a `render-timeout` answer is written first).

## Environment

The helper reads no environment variables; site learning clears its environment before starting it (CWE-214). Site
learning finds it and the browser with:

| Variable | Read by | Meaning |
|---|---|---|
| `NEXUS_RENDER_BIN` | nexus-runtime, `nexus-sitelearn` | Absolute path of `nexus-render`; unset = next to the running program. `PATH` is never searched |
| `NEXUS_CHROMIUM` | same | Absolute path of the browser; unset = "render JavaScript" unavailable |
| `NEXUS_RENDER_NO_SANDBOX` | same | `1` sets `no_sandbox` in the request (root containers only; INSECURE — DEV ONLY) |

## Security

- The page can reach only the `allow` hosts at public addresses (or an exact private exception), for the page, its
  redirects, scripts, images and data requests alike, through the broker's egress proxy (CWE-918, NIST SC-7).
- Writes, downloads and pop-ups are refused; the profile and browser context are new and deleted afterwards (NIST
  AC-6, CWE-359).
- The page is read by constant functions in an isolated world; nothing from the request or the page becomes code
  (CWE-94).
- Bounded input, time and output (CWE-400); fixed refusal codes, nothing from the page on stderr (CWE-209, CWE-532).
- When the program ends, the DevTools pipe closes and the browser (its own process group) shuts down; after the
  test run no browser process was left (checked by hand with `ps`).

## Examples

Basic (a public page; the browser path is an example):

```sh
printf '%s' '{"url":"https://docs.example/guide/","allow":["docs.example"],"chromium":"/usr/bin/chromium","timeout_ms":30000,"max_chars":1048576}' \
  | nexus-render --render-v1
```

Common: through site learning, which builds the request itself:

```sh
NEXUS_CHROMIUM=/usr/bin/chromium nexus-sitelearn --dir models/.nexus-catdb learn https://docs.example/guide/ \
  --catdb research --render-javascript
nexus-sitelearn --dir models/.nexus-catdb run
```

Advanced (tests and intranets only): a private host bound to one address, plain HTTP. INSECURE — DEV ONLY.

```sh
printf '%s' '{"url":"http://wiki.corp:8080/","allow":["wiki.corp"],"plain_http":true,"private":[{"host":"wiki.corp","addr":"192.0.2.1:8080"}],"chromium":"/usr/bin/chromium","timeout_ms":30000,"max_chars":1048576}' \
  | nexus-render --render-v1
```

## Test evidence

[`2026-12-12_231353Z_render-javascript_75d4ebb`](../../HistoryTest/runs/2026-12-12_231353Z_render-javascript_75d4ebb/RUN.md):
the helper's request checks, and the site-learning gate on a JavaScript-only site with the real helper and Chromium
(53 passed, 0 failed with the `nexus-sitelearn` suite).
