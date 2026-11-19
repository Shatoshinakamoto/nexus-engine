# `desktop/electron` — NEXUS Command Center (Electron)

The shipping desktop client: an Electron shell that supervises `nexus-proxy`
and renders five sections — Overview, Models, Swarm graph, Chat, Settings.

```bash
npm install          # Electron + electron-builder
npm start            # launch (spawns nexus-proxy on 127.0.0.1:11435, mock mode)
npm test             # 68 node:test cases, no Electron and no display required
npm run pack         # unpacked app directory
npm run dist         # AppImage / dmg / nsis installers
```

Browser preview of the identical markup with a mock bridge (dev only):

```bash
python3 -m http.server 8090 --directory src/renderer
# http://127.0.0.1:8090/preview.html
```

## Layout

```
src/main.js          window, tray, menu, IPC handlers, supervisor wiring
src/preload.js       allow-listed contextBridge (no Node in the renderer)
src/lib/
  supervisor.js      spawn/serve/stop nexus-proxy with backoff + log buffer
  proxy-client.js    loopback-only client for the 9 proxy endpoints
  ipc-guard.js       channel + action allow-lists, 1 MiB payload ceiling
  model-registry.js  read-only model scan, format classification, inventory
  catalog.js         Ollama / Hugging Face / Mamba / ternary sources + plans
  graph.js           swarm node graph: catalogue, edges, cycles, validation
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

- **Overview** — supervisor state, `/health`, `/nexus/state/summary`, live logs.
- **Models** — scan the configured roots, filter by format/convertibility, add a
  file to the swarm graph, search and browse the catalog, and render the
  pull → inspect → convert → register → serve plan.
- **Swarm graph** — node board with MoE router, cluster shard, convert, runtime
  and OpenAI-compatible sink nodes; sliders/selects/toggles in the inspector;
  cycle-safe linking; validation; persisted to `swarm-graph.json` in userData.
- **Chat** — `/api/chat`, `/nexus/tools/execute`, `/nexus/airlock/ingest`.
- **Settings** — preferences (autostart, log following, refresh, log depth) and
  the effective supervisor configuration.

Security posture (unchanged): `contextIsolation`, `sandbox`, no
`nodeIntegration`, CSP `default-src 'none'`, no renderer network access, egress
only to allow-listed hosts in the main process.
