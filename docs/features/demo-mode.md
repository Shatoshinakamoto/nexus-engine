# Demo mode (SHP-23)

Plan row SHP-23 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied.

## 1. Overview

You want to show the app, learn it, or take screenshots, without a wrong click that starts a service or changes a
project. The demo has every screen with made-up data and tells you what each click would have done.

## 2. How it works

1. "Start the demo" sets a flag for this window and loads the page again.
2. Before anything else runs, `bridge/demoStart.ts` builds the wall: localStorage becomes memory, connections are refused.
3. The app gets the preview's in-memory backend in place of the desktop's. A wrapper notes each call in the journal.
4. A script makes the agents move: after 6 seconds one asks a question, then one finishes, then a decision is open.
5. "Leave the demo" removes the flag and loads the page again. What you did in the demo is gone.

The journal groups what would have happened: start a service, send to a model, contact another computer, change the Develop
data, save, run a program. The same thing again only counts up; it keeps 200 lines. Calls that only look at this
computer are not listed. A method the journal does not know is listed.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The demo changes something real | The desktop's bridge is not loaded in the page; storage is memory | NIST AC-4 |
| The demo contacts something | `fetch`, XMLHttpRequest, sockets, WebRTC, beacons and `window.open` are refused, besides the content policy | NIST SC-7 |
| The wall is not complete | Each part is checked after it is set; if one fails, the app does not start | CWE-636 |
| You take the real app for the demo, or the other way round | The label depends on the backend that runs, is on every screen and in the page title | CWE-451 |
| A link switches the demo on in the desktop | `?demo` counts only in a plain browser | CWE-451 |
| A key you typed is in the journal | Keys and saved chats are left out, secret-looking names are hidden, the rest is redacted; memory only | CWE-532, CWE-200 |

## 4. How to use it

Desktop: **Settings**, the card "Try it without consequences"; or Ctrl/Cmd+K, "Start the demo".

Browser preview, for a click-through or screenshots:

```bash
cd claude-ui && npm run build && npm run preview
# http://127.0.0.1:4173/?demo          with the script
# http://127.0.0.1:4173/?demo=still    nothing moves by itself
```

A test finds the label with `[data-testid="demo-label"]` and the open journal with `[data-testid="demo-journal"]`.

There is no terminal command: the demo is a state of the window. `nexus-develop --nexus-data-dir=DIR` with an empty folder
is the way to try the terminal without touching your data.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- Your real services keep running during the demo, and you do not see their questions. Leave the demo to answer.
- The fake backend is not a copy of every rule of the real one. Some buttons say that the preview does not do that.
- A message that you are writing when you start the demo is lost; saved chats are not touched.
- Browser storage only: a page that a future version loads outside this app would need its own wall.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "NEXUS Desktop could not start its interface" after starting the demo | The wall could not be built. Close and open the window: the flag is gone with it |
| The demo is back after a reload | That is meant; press "Leave the demo" |

## 8. Test evidence

`claude-ui/tests/demo-mode.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md). Windows is not tested yet (SHP-PC-E23).
