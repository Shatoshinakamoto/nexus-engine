# `claude-ui` - build and test the shared NEXUS Desktop interface

**Purpose.** The npm scripts in `claude-ui/package.json` build the React interface that both redesigned desktop apps
show (`claude-rust/`; the Electron shell was removed on 2026-11-24), type check and test it, and run it in a browser for
development with a demo bridge (made-up data, a "Demo data" banner, nothing reaches a real service). Feature page:
[`docs/features/claude-desktop.md`](../features/claude-desktop.md).

**Synopsis.**

```
cd claude-ui
npm ci
npm run dev                              # http://127.0.0.1:5173, demo bridge
npm run build                            # type check, then build into dist/
npm run typecheck
npm test
npm run preview                          # serve dist/ on http://127.0.0.1:4173
npm run ui-smoke [-- --out <folder>] [-- --shots] [-- --only <part>]
npm run contrast
```

**Privileges.** An ordinary user. No root, no network once `npm ci` has installed the pinned packages. The dev and
preview servers bind to 127.0.0.1 only and fail when their port is taken (`strictPort`), so they are never reachable
from other machines and never move to a surprise port. Node.js 22.13 or newer (in the 23 line 23.4 or newer).

## Scripts

| Script | Runs | What it does | Exit code |
|---|---|---|---|
| `dev` | `vite` | Development server on `127.0.0.1:5173` with hot reload and the demo bridge. It may read files outside `claude-ui/` only from `docs/` (help pages) and `registry/` (toolkit registry). SECURITY-WARNING: INSECURE — DEV ONLY: this server alone uses a relaxed Content-Security-Policy that allows inline scripts and styles, because hot reload needs them. That policy is never written into `dist/`. | 0 on Ctrl+C, non-zero when the port is taken |
| `build` | `npm run typecheck && vite build` | Builds `dist/` with relative asset paths (so the same files load from Tauri's protocol and the preview server), no source maps, and the strict CSP written into `index.html`. The build fails when `index.html` lost its CSP placeholder. | 0 when built |
| `typecheck` | `tsc -p tsconfig.json --noEmit` | Strict TypeScript check. Writes nothing. | 0 clean |
| `test` | `tsx --import ./tests/support/register.mjs --test tests/*.test.ts` | The unit tests (Node's test runner): settings validation, the endpoint table, the stream parser, redaction, catalog normalising, audit hashing, the settings diff, links, Markdown rendering, launch plans, views, read-only mission runs and the bridge contract. `register.mjs` adds the `?raw` import that bundled help pages use. | 0 when all pass, 1 otherwise |
| `preview` | `vite preview --host 127.0.0.1 --port 4173 --strictPort` | Serves the built `dist/` with its real strict CSP. Run `build` first. | 0 on Ctrl+C |
| `ui-smoke` | `node tests/ui-smoke.mjs` | Browser smoke test of `dist/` with Playwright's Chromium against the demo bridge. See [UI smoke test](#ui-smoke-test). | 0 when every check passed, 1 otherwise |
| `contrast` | `node scripts/contrast-check.mjs` | Checks WCAG 2.2 contrast for every text and background token pair in `src/styles/tokens.css`, light and dark: 4.5:1 for text (SC 1.4.3), 3:1 for focus rings, status dots and switch tracks (SC 1.4.11). Prints a table. | 0 when every pair passes, 1 otherwise |

`dist/` and `node_modules/` are git-ignored.

## UI smoke test

`npm run build && node tests/ui-smoke.mjs [--out <folder>] [--shots] [--only <part>]`

| Option | Type, default | What it does |
|---|---|---|
| `--out <folder>` | path; default a new temporary folder | Where `report.json` (and screenshots) go. |
| `--shots` | flag, off | Also saves one screenshot per view and theme. |
| `--only <part>` | `views-light`, `views-dark`, `flows-light` or `flows-dark`; default all four in turn | Runs one part on its own loopback port (4174 to 4177), so the four can run side by side in under a minute. Any other name stops with exit code 2. |

The test starts `vite preview` on 127.0.0.1:4173 itself and stops it at the end. It opens every view (Home, Chat,
Models, Tools, Workflows, Memory, Runtime, Activity, Help, Settings) in the light and dark themes, drives the main
flows (a chat reply, the runtime tabs, the audit check, help links, a settings draft), the first-run setup
wizard and read-only mission runs, and fails on any console error, page error, CSP violation, or serious or critical
axe-core finding (WCAG 2.2 A and AA rules). axe-core runs through the DevTools protocol, so the page keeps its real
strict CSP during the test. It needs the Playwright package and its Chromium (`require("playwright")` must resolve).

The wizard flows, in both themes, each in a fresh browser context (`?first-run` makes the demo bridge start like a
fresh install):

- **Finish**: every step with axe and the focus on its heading (WCAG 2.4.3); the NEXUS Studio import with the
  engine-state switch (off until turned on); "Check and use" on a found program; the `llama3.2:1b` download becoming
  the default model; both privacy switches off; the Done list marking the program and the engine state file as
  asking first; Finish opening a chat with that model and the proxy running.
- **Skip** at a 560-pixel window: the Studio preview fits without sideways scrolling, the Skip dialog passes axe,
  and skipping lands on Home with nothing imported and the proxy started.
- **Opened again** from Home: after taking the Studio settings, "Close setup" asks first and "Close without saving"
  leaves the settings as they were.

The read-only-runs flow (Workflows › Missions, roadmap row PRC-67), in both themes, each part in a fresh browser
context, runs one mission whose workflow has a read-only step and then a step that writes (`virtual:task.update`):

- **Off** (fresh demo data): the switch "Run missions with read-only tools only" can be used and is not checked, the card says
  "Off", both steps run, and the run is not called read-only.
- **On**: the card says "On", the same mission stops at the write step with the proxy's "read-only run policy" note, the
  run in History says "Read-only", and the card still says "On" after leaving the view and coming back.
- **A proxy that does not confirm the sandbox** (`?old-proxy` makes the demo bridge answer workflow runs like a
  `nexus-proxy` built before 2026-12-16, which ignores the request): the write step runs, and the page has to say
  so at once: the mission is not passed, the card says "Not confirmed" with a warning instead of "On", and the run
  in History says "Not read-only".

Each of these checks reads the switch's state and the word on the card together, so a card whose switch and badge
disagree fails (CWE-451). The check "read-only runs are shown off" in the main pass asserts the same for fresh demo
data: a switch that can be used, not checked, the word "Off" and no warning.

With `--shots` the wizard steps are saved as `<theme>-setup-<step>.png` and the narrow window as
`<theme>-setup-narrow.png`; the read-only-runs flow saves `<theme>-read-only-run.png` and
`<theme>-read-only-not-confirmed.png`.

## Chat render benchmark (`LAT-D1`)

`npm run build && node tests/chat-render-bench.mjs [--turns 50] [--replies 5] [--delta-ms 45] [--out result.json]`

Measures how much main-thread work the Chat view spends per streamed reply once a conversation is long. It builds a
chat of `--turns` turns against the demo bridge, then streams `--replies` more replies and reads Chromium's own
counters through the DevTools protocol (`ScriptDuration`, `TaskDuration`, `LayoutDuration`, `RecalcStyleDuration`)
around each one. Compare the medians between two builds; run them interleaved.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--turns N` | integer | 50 | 2..200 (clamped) | Turns in the chat before measuring |
| `--replies N` | integer | 5 | 1..20 (clamped) | Measured replies |
| `--delta-ms N` | integer | 45 | 1..1000 (clamped) | Gap between the demo reply's streamed pieces; 5 imitates a fast local model with several pieces per frame (`LC-64`). Sets `globalThis.__nexusDemoDeltaMs`, read only by the demo bridge |
| `--out FILE` | path | none | any writable path | Also write the JSON result there |

Output: one JSON line (`median_script_ms`, `median_task_ms`, `median_layout_ms`, `median_style_ms`, `samples`); exit
code 0, or 1 when a reply did not arrive. Security: the preview binds to 127.0.0.1, the page keeps its real CSP,
arguments are bounded integers, nothing leaves the machine. Result 2026-12-07: script time per reply in a 50-turn
chat 159 to 40 ms after memoising finished messages ([run](../../HistoryTest/runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md)).
Result 2026-12-07 (`LC-64`): with `--delta-ms 5`, re-rendering streamed text at most once per frame cut script time per
reply about 30 % and layout about 40 %; unchanged at 45 ms ([run](../../HistoryTest/runs/2026-12-07_073904Z_claude-ui_9e11457/RUN.md)).

## Third-party commands used

| Command and flags | What the flags do | Link |
|---|---|---|
| `npm ci` | Installs exactly what `package-lock.json` pins, with integrity hashes. | [npm ci](https://docs.npmjs.com/cli/commands/npm-ci) |
| `vite` / `vite build` / `vite preview --host 127.0.0.1 --port 4173 --strictPort` | `--host` is the address to bind (keep it 127.0.0.1: `0.0.0.0` or `--host` without a value would expose the server to the network); `--port` the port; `--strictPort` fails instead of trying the next port. | [Vite CLI](https://vite.dev/guide/cli) |
| `tsc -p tsconfig.json --noEmit` | Project file; check only. | [tsc options](https://www.typescriptlang.org/docs/handbook/compiler-options.html) |
| `tsx --import <file> --test <files>` | `--import` loads a module before the tests (the `?raw` hooks); `--test` runs Node's test runner. | [tsx](https://tsx.is/), [Node test runner](https://nodejs.org/api/test.html) |

## Examples

```bash
# Basic: work on the interface in a browser with demo data.
cd claude-ui && npm ci && npm run dev

# Common: checks before a commit.
npm run typecheck && npm test && npm run contrast

# Advanced: build, then the browser smoke test with screenshots, archived in HistoryTest.
npm run build
OUT="$(mktemp -d)"
node tests/ui-smoke.mjs --out "$OUT" --shots
python3 ../scripts/history_test.py add --area claude-ui --kind e2e --title "UI smoke test" \
  --verdict pass --results "$OUT/report.json" --artifact "$OUT" --what "..." --how "..."
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `Port 5173 is in use` or `Port 4173 is in use` | Another dev or preview server runs. Stop it; the port does not move on purpose. |
| `index.html lost its CSP placeholder` | `__NEXUS_CSP__` was removed from `index.html`. Put it back in the CSP meta tag. |
| The page shows "Demo data" in an app | The app did not provide its bridge (for example the preload script is missing). Rebuild the app. |
| `Cannot find module 'playwright'` | Install Playwright for the smoke test, or run it where Playwright is installed. |
