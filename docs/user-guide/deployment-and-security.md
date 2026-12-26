# Deployment and Security Guide

This guide explains the safe defaults and operational boundaries for running NEXUS Engine.
It is written for people deploying the application, not for contributors modifying its source.

## 1. Understand the network boundary

The native launcher binds to `127.0.0.1:11435` by default. Docker Compose publishes the same loopback-only host binding:

```yaml
ports:
  - "127.0.0.1:11435:11435"
```

The container process listens on `0.0.0.0` **inside the container network namespace** so Docker can forward the loopback-published host port to it. This does not mean the Compose configuration publishes the service on every host interface.

**Important:** NEXUS v0.1.0 is intended for local development and trusted local use. The proxy routes shown in the API reference do not provide user authentication or tenant isolation. Do not expose port 11435 directly to the public internet or an untrusted LAN. If remote access is required, put an authenticated, TLS-terminating reverse proxy or VPN gateway in front of it, restrict ingress with a firewall, and test the complete deployment boundary yourself.

Do not change the Compose port mapping to `11435:11435` on an internet-facing machine.

## 2. Start the local mock deployment

The default Compose configuration starts the deterministic mock upstream. It does not require Ollama, a model download, or a GPU.

The build also reads the `nexus-database` repository, which must lie in the folder beside this one
(`git clone https://github.com/Shatoshinakamoto/nexus-database.git ../nexus-database`). It needs Docker Compose 2.17 or
newer.

```bash
./scripts/gen-container-token.sh
docker compose up --build
```

In another terminal:

```bash
curl --fail http://127.0.0.1:11435/health
curl --fail -H "Authorization: Bearer $(cat secrets/nexus_p2p_token)" http://127.0.0.1:11435/api/tags
```

Stop the stack with `Ctrl+C`, or run `docker compose down`. The named `nexus-data` volume remains so state survives container recreation.

## 3. Start with a real Ollama model

The optional Compose profile adds an Ollama service. Explicitly disable mock mode so NEXUS forwards requests to Ollama:

```bash
NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build -d
docker compose exec ollama ollama pull llama3.2
curl --fail -H "Authorization: Bearer $(cat secrets/nexus_p2p_token)" http://127.0.0.1:11435/api/tags
```

The model download can be several gigabytes. Check available disk space first.

The proxy sends chats beyond its own container only when `NEXUS_ALLOW_REMOTE_OLLAMA` allows it. As long as you do not set
`NEXUS_OLLAMA_URL`, the Compose file sets it to `plain-http`, because the traffic to the `ollama` container stays inside
the private container network of this computer. If you set `NEXUS_OLLAMA_URL` yourself, the proxy with
`NEXUS_MOCK_OLLAMA=0` does not start until you choose. That also counts for `http://ollama:11434`, so leave the variable
unset for that container:

- another computer: use an https address and `NEXUS_ALLOW_REMOTE_OLLAMA=1`
- an Ollama on this computer outside the containers, or another network that nobody else can read:
  `NEXUS_ALLOW_REMOTE_OLLAMA=plain-http`; the chats are not encrypted on their way

On PowerShell:

```powershell
$env:NEXUS_MOCK_OLLAMA = "0"
docker compose --profile ollama up --build -d
docker compose exec ollama ollama pull llama3.2
```

To return to mock mode, stop the stack and unset the variable (or set it to `1`).

## 4. Understand what is stored

NEXUS uses a local SQLite state database. In Compose it is stored in the named `nexus-data` volume at `/data/nexus_state.db`. The database can contain archived tool output, task state, tool metadata, and episodic memory. Treat it as potentially sensitive application data.

- Keep the data volume on storage with appropriate OS-level access controls.
- Back up the volume using a SQLite-consistent backup procedure while the application is stopped, or use SQLite's online backup facilities. Do not copy only the main database file while WAL mode is active.
- Protect backups with the same access controls as the original database.
- Do not put real credentials, API keys, or personal data into test prompts or mock fixtures.
- Review your retention and deletion requirements before using NEXUS with sensitive workloads.

Remove the named data volume only when you intentionally want to delete persisted NEXUS state:

```bash
docker compose down
docker volume rm nexus-engine_nexus-data
```

The exact volume name may be prefixed by your Compose project name. Confirm it with `docker volume ls` before deleting anything. This command is destructive.

## 5. Filesystem tool sandbox

Local read/list adapters run only when mock tools are explicitly enabled, and host reads additionally require `NEXUS_FS_ROOT`. They reject parent components and canonicalized paths outside the configured root, but a path check followed by a separate file open is not a race-safe OS sandbox if an adversary can modify the tree concurrently. Use a trusted, dedicated workspace and an independently enforced OS/container isolation boundary; do not expose this mock adapter as a production filesystem service. The E2E harness explicitly uses the repository root for its tests.

For a container deployment, mount only the workspace that NEXUS should be able to inspect, preferably read-only:

```bash
./scripts/gen-container-token.sh
docker run --rm \
  -p 127.0.0.1:11435:11435 \
  -v "$PWD/secrets/nexus_p2p_token:/run/secrets/nexus_p2p_token:ro" \
  -v "$PWD/workspace:/workspace:ro" \
  -e NEXUS_FS_ROOT=/workspace \
  -e NEXUS_MOCK_TOOLS=1 \
  -e NEXUS_MOCK_OLLAMA=1 \
  nexus-engine:local
```

The built-in `filesystem:write_file` and `filesystem:delete_file` handlers currently return deterministic simulated results; they do not mutate the host filesystem. Real write/delete operations require a separately authorized MCP server. Do not mistake a simulated success response for a disk mutation.

## 6. Environment configuration

The primary settings are documented in [Environment Variables](../configuration/environment-variables.md). The common Compose overrides are:

| Variable | Purpose | Safe starting point |
|---|---|---|
| `NEXUS_MOCK_OLLAMA` | Use deterministic mock responses instead of upstream Ollama | `1` for first run |
| `NEXUS_OLLAMA_URL` | Upstream Ollama base URL | Compose service `http://ollama:11434` when using the profile |
| `NEXUS_ALLOW_REMOTE_OLLAMA` | Which addresses beyond the proxy's own container may get your chats: `1` for https, `plain-http` for unencrypted HTTP too | Leave it unset with the `ollama` container; `1` for another computer |
| `NEXUS_TOKEN_BUDGET` | Prompt packing budget | Default `2048` |
| `NEXUS_AIRLOCK_THRESHOLD` | Tool output threshold before archival | Default `250` |
| `NEXUS_TOP_K_TOOLS` | Maximum routed ToolCards | Default `5` |

Never commit a populated `.env` file or credentials. Keep secrets in your operating-system secret store or deployment platform's secret manager.

## 7. Health checks and troubleshooting

```bash
curl --fail http://127.0.0.1:11435/health
docker compose ps
docker compose logs --tail=100 nexus-proxy
docker compose logs --tail=100 ollama
```

| Symptom | Checks |
|---|---|
| Port already in use | Stop the other service using host port 11435 or deliberately select a different host port mapping. |
| Mock chat works but real chat fails | Confirm `NEXUS_MOCK_OLLAMA=0`, Ollama is healthy, and the model is downloaded. |
| Model list is empty | Check `docker compose logs ollama` and run `ollama list` inside the Ollama container. |
| State appears lost | Confirm the `nexus-data` volume is still mounted and has not been removed. |
| Client cannot connect | Use `127.0.0.1:11435` from the host; container-to-container clients need the Compose service name and network. |

For API compatibility and client examples, see [Using NEXUS with Clients](./using-with-clients.md).
