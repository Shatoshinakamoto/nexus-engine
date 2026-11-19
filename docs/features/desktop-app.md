# Desktop Command Center (`desktop/`) — F-21

An Electron shell over the Track 1 HTTP contract. It is a **control surface**,
not a second implementation: every capability it offers is one of the
`nexus-proxy` endpoints, so behaviour can never drift from the proxy.

| Item | Value |
| --- | --- |
| Source | `desktop/` |
| Entry point | `desktop/electron/src/main.js` (`npm --prefix desktop/electron start`) |
| Renderer | `desktop/electron/src/renderer/index.html` + `app.js` + `styles.css` |
| Tests | `npm --prefix desktop/electron test` (`node --test`, no Electron binary required) |
| Milestone | M6 |

---

## 1. Process model

```
┌───────────────────────────── Electron main (Node) ─────────────────────────────┐
│  supervisor.js  ──spawn(shell:false)──▶  nexus-proxy (127.0.0.1:11435)         │
│        │  /health readiness poll, bounded restarts, log ring buffer            │
│  proxy-client.js ──fetch──▶ /health /nexus/state/summary /api/chat …           │
│        │                                                                       │
│  ipc-guard.js  (channel + action + payload allow-lists)                        │
│        │  ipcMain.handle('proxy:call' | 'supervisor:*')                        │
├────────┴───────────────────────── preload (contextBridge) ─────────────────────┤
│  window.nexus.{call,start,stop,status,logs,on}                                 │
├──────────────────────────── renderer (sandboxed, no Node) ─────────────────────┤
│  Health · State summary · Chat · Execute tool · Airlock ingest · Proxy logs    │
└────────────────────────────────────────────────────────────────────────────────┘
```

- The renderer never opens a socket; every call crosses the bridge and is
  validated in the main process.
- The supervisor owns the proxy lifecycle, so closing the window does not orphan
  a child process (`before-quit` awaits `stop()`).

## 2. Supervisor contract (`desktop/electron/src/lib/supervisor.js`)

| Behaviour | Detail |
| --- | --- |
| Spawn | `spawn(binaryPath, args, { shell: false, stdio: ['ignore','pipe','pipe'] })` — never a shell string |
| Readiness | polls `GET /health` until `{"status":"ok"}` or `readinessTimeoutMs` (default 10 s, 250 ms interval) |
| Restarts | unexpected exit → exponential backoff `500ms · 2^(n-1)` capped at 15 s, `maxRestarts` default `3`, then state `failed` |
| Logs | ring buffer (`logLimit`, default 400 entries), each entry `{ at, stream, line }` |
| States | `stopped → starting → running → (restarting) → failed` |
| Shutdown | `SIGTERM`, then `SIGKILL` if still alive after 3 s |

The binary is resolved from `NEXUS_PROXY_BIN` (default `nexus-proxy` on
`PATH`), and the port from `NEXUS_PROXY_PORT` (default `11435`).

## 3. Client contract (`desktop/electron/src/lib/proxy-client.js`)

| Method | Endpoint |
| --- | --- |
| `health()` | `GET /health` |
| `stateSummary()` | `GET /nexus/state/summary` |
| `tags()` | `GET /api/tags` |
| `chat(body)` | `POST /api/chat` |
| `openaiChat(body)` | `POST /v1/chat/completions` |
| `embed(body)` | `POST /api/embed` |
| `airlockIngest(body)` | `POST /nexus/airlock/ingest` |
| `executeTool(body)` | `POST /nexus/tools/execute` |
| `executeWorkflow(body)` | `POST /nexus/workflows/execute` |

- Default base URL `http://127.0.0.1:11435`; non-loopback hosts are refused
  unless `allowRemote: true` is passed explicitly.
- Every request is bounded by `timeoutMs` (default 5 s) via `AbortController`.
- Failures raise `ProxyError { message, status, body }`; the renderer only ever
  shows `message`.

## 4. Security posture

| Control | Implementation |
| --- | --- |
| Renderer isolation | `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` |
| No remote content | window loads only `src/renderer/index.html`; `will-navigate` blocked, `window.open` denied (GitHub links go to the system browser) |
| CSP | `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'none'` |
| IPC allow-list | `ALLOWED_CHANNELS` + `PROXY_ACTIONS` in `ipc-guard.js`; the raw `request()` escape hatch is *not* exposed |
| Payload ceiling | 1 MiB serialised JSON per call (`clampPayload`) |
| Shell safety | `shell: false`, argument arrays only |
| Network scope | loopback-only by default, both in the client and the proxy |

## 5. Running it

```bash
# 1. build the proxy binary (or use the container)
cargo build --release -p nexus-proxy

# 2. install the desktop dev dependencies (Electron)
npm --prefix desktop/electron install

# 3. launch (mock upstream by default)
npm --prefix desktop/electron start

# headless logic tests (no Electron download needed)
npm --prefix desktop/electron test

# package installers (optional)
npm --prefix desktop/electron run dist
```

`NEXUS_MOCK_OLLAMA=0` makes the supervised proxy talk to a real Ollama at
`http://127.0.0.1:11434`.

## 6. Coverage

`desktop/electron/test/` covers the logic units with `node --test` (28 cases):

- `proxy-client.test.js` — URL normalisation, loopback enforcement, per-endpoint
  paths/methods, non-2xx → `ProxyError`, non-JSON bodies, timeout, connection
  refusal.
- `supervisor.test.js` — backoff growth and cap, spawn arguments, health
  readiness, log ring buffer bounds, `SIGTERM` shutdown, restart-then-fail,
  unhealthy start, spawn error.
- `ipc-guard.test.js` — channel allow-list, action allow-list (including the
  blocked `request` method), payload type and size limits.
- `main-wiring.test.js` — boots `src/main.js` against a stubbed `electron`
  module and asserts the single window uses `contextIsolation`/`sandbox` with no
  `nodeIntegration`, that navigation and `window.open` are denied, that the menu
  and tray are installed, that all five IPC channels are registered, and that
  blocked actions / oversized payloads come back as `{ ok: false }`. A second
  case boots `src/preload.js` and asserts the exposed surface is exactly
  `{ call, start, stop, status, logs, on }` and unknown events are dropped.
- `renderer.test.js` — parses `index.html`, asserts every element the controller
  looks up exists, checks the CSP has no inline script, then runs `app.js` in a
  `node:vm` context with a fake DOM: probe buttons, chat payload
  (`model`/`messages`/`stream`), tool payload (`args`, never `arguments`), invalid
  JSON short-circuit, airlock payload, and supervisor-event rendering.

### Verification status (honest)

| Check | Status |
| --- | --- |
| Logic + wiring tests (`node --test`) | ✅ 28/28 pass here and in CI |
| Renderer DOM contract | ✅ via fake-DOM harness |
| Real Electron window launch | ⚠️ not executed in this sandbox — no display, no Xvfb, and GTK/NSS/GBM are absent, so Electron cannot start. Run `npm --prefix desktop/electron install && npm --prefix desktop/electron start` on a desktop OS; `docs/RELEASE-VALIDATION.md` Gate G lists the manual smoke steps. |
| Packaged installers (`npm --prefix desktop/electron run dist`) | ⚠️ not built here (same reason); `electron-builder` targets are configured for AppImage/dmg/nsis. |

Electron itself is not required for CI: the tests exercise pure Node modules.
`scripts/coverage-audit.py` asserts this document, the feature table and the
test directory stay in sync.
