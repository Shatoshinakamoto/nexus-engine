# `deprecated/desktop-electron` — NEXUS Command Center (Electron)

> **Deprecated.** On 2026-11-24, at the owner's request, this shell moved from `desktop/electron/` to
> `deprecated/desktop-electron/`. It gets no new features and is not shipped, but its tests still run in CI. The
> default desktop app is now NEXUS Desktop, described in
> [`docs/features/claude-desktop.md`](../../docs/features/claude-desktop.md). See
> [`deprecated/README.md`](../README.md) for the old-path to new-path table.

The former shipping desktop client: an Electron shell that supervises `nexus-proxy`
and renders six sections — Overview, Models, Swarm graph, Chat, Settings, and
Wiki & API Docs.

Run these commands from this folder (`deprecated/desktop-electron/`). From the repository root, use
`npm --prefix deprecated/desktop-electron <command>`, or `npm run desktop:deprecated:test` for the tests.

```bash
npm install          # Electron + electron-builder
npm start            # launch (spawns nexus-proxy on 127.0.0.1:11435, mock mode)
npm test             # 84 node:test cases, no Electron and no display required
npm run pack         # unpacked app directory
npm run dist         # AppImage / dmg / nsis installers
```

Browser preview of the identical markup with a mock bridge (dev only):

```bash
python3 -m http.server 8090 --bind 127.0.0.1 --directory src/renderer
# http://127.0.0.1:8090/preview.html
```

## Layout

```
src/main.js          window, tray, menu, IPC handlers, supervisor wiring
src/preload.js       allow-listed contextBridge (no Node in the renderer)
src/lib/
  supervisor.js      spawn/serve/stop nexus-proxy with loopback health URL check, backoff + scrubbed log buffer
  proxy-client.js    loopback-only client for proxy endpoints + race-free per-request x-nexus-* headers
  ipc-guard.js       channel + action allow-lists, 1 MiB payload ceiling
  model-registry.js  read-only model scan, format classification, inventory
  catalog.js         Ollama / Hugging Face / Mamba / ternary (nexus-gguf, nxm-v2) sources + plans
  graph.js           swarm node graph: catalogue, edges, cycles, unlinkNode, validation
  graph-session.js   authoritative editor state, op dispatch, JSON persistence
src/renderer/        index.html, app.js, styles.css (+ preview.html, mock-bridge.js)
```

## Configuration (environment)

| Variable | Default | Meaning |
| --- | --- | --- |
| `NEXUS_PROXY_BIN` | `nexus-proxy` | binary to supervise |
| `NEXUS_PROXY_PORT` | `11435` | port passed to the proxy and used by the client |
| `NEXUS_DESKTOP_PROXY_HOST` | `127.0.0.1` | must stay loopback |
| `NEXUS_MOCK_OLLAMA` | `1` | `0` forwards to a real Ollama |
| `NEXUS_MODEL_DIRS` | `~/.ollama/models,~/models,…` | comma-separated scan roots |

## Sections

- **Overview** — supervisor state, `/health`, `/nexus/state/summary`, `/nexus/memories`, `/nexus/failures`, `/api/ps`, `/v1/models`, safe diagnostic summary copy, live logs.
- **Models** — scan the configured roots (or override roots in UI), filter by format/convertibility (incl. `nexus-gguf` / `nxm-v2`), add a file to the swarm graph, search catalog, render pull plans, and calculate Fourth Mode $M \times \#B$ fit.
- **Swarm graph** — node board with MoE router, cluster shard, convert, runtime
  and OpenAI-compatible sink nodes; sliders/selects/toggles in the inspector;
  cycle-safe linking & `unlinkNode` disconnect; validation; persisted to `swarm-graph.json`.
- **Chat** — multi-turn `/api/chat`, single-prompt `/api/generate`, `/nexus/tools/execute`, `/nexus/airlock/ingest`.
- **Settings** — preferences (autostart, log following, refresh, log depth) and
  the effective supervisor configuration.
- **Wiki & API Docs** — strictly offline Dual-Mode (`Simplified` / `In-Depth`) Wiki, interactive walkthroughs, and filterable `/v1/nexus/*` + `/nexus/*` API reference (`Ctrl+K` quick tab cycler).

Security posture (unchanged): `contextIsolation`, `sandbox`, no
`nodeIntegration`, CSP `default-src 'none'`, no renderer network access, egress
only to allow-listed hosts in the main process.
