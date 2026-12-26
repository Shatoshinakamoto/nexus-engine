# Who may call the local services

Added 2026-12-26. It covers `nexus-proxy`, `nexus-runtime` and `nexus-router9`.

## 1. Overview

These programs listen on this computer only. That keeps other computers out. It does not keep out the web pages that
you have open: a browser runs on this computer too, and a page can make it send requests to a local address.

So every request passes two questions before any route sees it:

1. **Does it come from a program or page of this computer?** Asked on every route, always. No setting is needed.
2. **Does it carry the management token?** Asked only when you set `NEXUS_MANAGEMENT_TOKEN`. This tells programs of
   this computer apart. Model calls stay open, so chat programs keep working.

Both are layers around the whole program. A route that is added later is covered because it exists. Nobody has to
remember a list.

## 2. How it works

```mermaid
flowchart TD
  R[Request] --> H{Host is this computer?}
  H -- no --> F1[403 foreign_host_refused]
  H -- yes, or the caller sent the program's secret --> O{Foreign Origin, and more than a plain read?}
  O -- yes --> F2[403 cross_origin_refused]
  O -- no --> T{Token set, and the route needs it?}
  T -- needed and missing --> F3[401]
  T -- fine --> X[Route]
```

**Question 1** (`crates/nexus-p2p-profile/src/local_gate.rs`, one file for all three programs):

| Header | Accepted | Refused |
|---|---|---|
| `Host` | `localhost`, any loopback address (`127.0.0.1`, `[::1]`), `tauri.localhost` (the desktop window), `host.docker.internal` and `host.containers.internal` (containers of this computer), names in `NEXUS_ALLOWED_HOSTS`, or no `Host` at all | every other name, each one compared as a whole |
| `Origin` | none, `http(s)://` with one of these names (the container names excepted), `tauri://localhost` | every other page, on every request but a plain `GET` or `HEAD`; a WebSocket start counts as more than a plain read |

A caller that sends the program's own secret may use any `Host`, because no web page knows it. A reverse proxy that
keeps the outer name works this way. The `Origin` is checked all the same.

**Question 2** differs a little between the programs:

| Program | Needs the token, when one is set | Open |
|---|---|---|
| `nexus-proxy` | every route, reads too | `/health`, the model calls of the Ollama and OpenAI APIs, and routes that check a secret of their own (`request_gate.rs`) |
| `nexus-runtime` | every write, and the reads that show stored data | model calls, calculations that store nothing, and sessions reached by their own random id (`is_management_request` in `server.rs`) |
| `nexus-router9` | status, settings, warm pool, benchmark | model calls, which have a key of their own (`NEXUS_ROUTER9_KEY`), `/health` and the built-in provider list |

The P2P-AI profile (`--profile p2p-ai`) replaces both questions. A node is reached under real names, and that profile
asks for its own token on every route but `/health` ([page](p2p-ai-profile.md)).

`packages/mcp-gateway` is not on this page: it asks for its token on every call, always.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A page points its own name at `127.0.0.1` (DNS rebinding) | `Host` is checked on every route, also an address in the request line, and every `Host` when there are several | CWE-350, CWE-444, NIST SC-7 |
| A page sends a request to a local address (cross-site request) | a foreign `Origin` is refused on everything but plain reads; the browser does not show the answer of a plain read to a foreign page | CWE-352, CWE-346, CWE-1385 |
| A new route that nobody thought of | the checks are layers around all routes, and writes are management unless they are on a short list | NIST AC-3 (deny by default), CWE-306 |
| Guessing the token by timing | constant-time comparison | CWE-208 |
| A page fills the log with refused requests | one line a minute with a count, and nothing that the caller sent | CWE-779, CWE-117, NIST AU-2 |
| A setting that opens too much | names only: no wildcard, port or address with a scheme; what cannot be read opens nothing | CWE-942 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

Nothing to do for normal use: the desktop app, command line programs and chat programs on this computer send local
names.

**A name of your own**, for example with a reverse proxy or a tunnel on this computer:

```bash
NEXUS_ALLOWED_HOSTS="nexus.home.example" nexus-proxy
```

Only add names that you control. Whoever controls the name can send your browser to the program.

**A token**, for a computer that you share or that runs programs you do not trust. Use a random value of at least 32
characters, from a password manager or your system's key store:

```bash
export NEXUS_MANAGEMENT_TOKEN="$(openssl rand -hex 32)"
nexus-proxy
curl -s http://127.0.0.1:11435/nexus/config -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"
```

Who sends the token then:

| Caller | Where the token goes |
|---|---|
| NEXUS Desktop with a proxy that you started | Settings › Keys, under the name `nexus_workflow_token`. The app adds it to every call to the proxy. A proxy that the app starts has no token and needs none. |
| `nexus --tools URL` | `NEXUS_TOOLS_KEY` ([page](../commands/nexus.md)) |
| Your own scripts | `Authorization: Bearer ...` or `X-Nexus-Management-Token: ...` |

## 5. Dependencies

None added. The shared file uses the HTTP types of `axum`, which all three programs already use.

## 6. Limitations and known risks

- Without a token, every program of your account may use the services, and without `NEXUS_ONLY_MY_ACCOUNT` programs of other
  accounts too ([page](shared-computer.md)). Question 1 stops web pages, not programs.
- A plain `GET` with a foreign `Origin` is answered. The browser keeps the answer from the page, but the request runs.
  Reads change nothing.
- A name in `NEXUS_ALLOWED_HOSTS` is trusted like `localhost`.
- Loading and unloading a model through the Ollama API stays open: `POST /api/generate` without a prompt loads it, with
  `keep_alive: 0` unloads it, also when a token is set. Programs for Ollama send exactly this and know no such token.
  A program that may ask a model questions can load models anyway. Nothing is lost by it: a running answer is finished,
  and the next request loads the model again. NEXUS's own routes for the same (`/api/v1/models/load`, `unload`,
  `download`) need the token.
- The services that NEXUS Desktop starts do not get `NEXUS_*` variables from your environment. To use these settings,
  start the program yourself.

## 7. Troubleshooting

| You see | What to do |
|---|---|
| 403 `foreign_host_refused` | Call the program as `127.0.0.1` or `localhost`. If the name is yours, add it to `NEXUS_ALLOWED_HOSTS`. |
| 403 `cross_origin_refused` | A web page or browser extension made the call. Use a program instead, or a page served from this computer. |
| 401 `management token missing or invalid` | The program was started with `NEXUS_MANAGEMENT_TOKEN`. Send that token. |
| `left out, not a plain host name` at the start | Write only the name: `nexus.home.example`, not `https://nexus.home.example:443`. |

## 8. Test evidence

`crates/nexus-proxy/tests/request_gate.rs`, `crates/nexus-runtime/tests/request_gate.rs` and
`crates/nexus-router9/tests/request_gate.rs` read the routes from the source file and call every one of them as a web page
would, and without the token. [`2026-12-26_145558Z_runtime_d87a3c4`](../../HistoryTest/runs/2026-12-26_145558Z_runtime_d87a3c4/RUN.md)
