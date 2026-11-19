# NEXUS Command Center (`desktop/`)

Electron control surface over the `nexus-proxy` HTTP contract — health, state
summary, chat, tool execution, airlock ingest, workflow execution, and live
proxy logs, with the proxy process supervised from inside the app.

```bash
npm install          # Electron + electron-builder
npm start            # launch (spawns nexus-proxy on 127.0.0.1:11435, mock mode)
npm test             # 28 node:test cases, no Electron/display required
npm run pack         # unpacked app directory
npm run dist         # AppImage / dmg / nsis installers
```

Configuration (environment):

| Variable | Default | Meaning |
| --- | --- | --- |
| `NEXUS_PROXY_BIN` | `nexus-proxy` | binary to supervise (absolute path or `PATH` entry) |
| `NEXUS_PROXY_PORT` | `11435` | port passed to the proxy and used by the client |
| `NEXUS_DESKTOP_PROXY_HOST` | `127.0.0.1` | must stay loopback (the client refuses anything else) |
| `NEXUS_MOCK_OLLAMA` | `1` | `0` forwards to a real Ollama at `NEXUS_OLLAMA_URL` |

Architecture, security posture and endpoint mapping:
[`../docs/features/desktop-app.md`](../docs/features/desktop-app.md).
