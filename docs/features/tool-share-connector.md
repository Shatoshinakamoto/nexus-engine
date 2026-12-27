# Tool-share connector (desktop Phase 10)

Added 2026-12-08. Opt-in: needs `--enable-p2p-control`, the local MCP gateway (`NEXUS_MCP_GATEWAY_URL` +
`NEXUS_MCP_GATEWAY_TOKEN`) and a P2P-AI gateway running with `GATEWAY_TOOL_SHARES=on`.

**It does not work with the services that NEXUS Desktop starts.** The runtime that the desktop starts never gets the
address and the token of the MCP gateway, on purpose: its control routes ask for no token, so every program on this
computer could then call your MCP tools through it (CWE-441). Start the MCP gateway and the runtime yourself, as in
section 4. **Tools › Share** then talks to that runtime.

## 1. Overview

NEXUS Desktop can lend some of this computer's own MCP tools to agent runs in a P2P-AI project. A teammate's agent
run that names the share (`tool_shares: ["shr_..."]`) sees each tool as `peer_<share>__<server>__<tool>`; when the
model calls it, the call travels to this desktop, runs on the local MCP gateway and the result goes back. Write and
destructive tools, and any call the gateway marks `ask_owner`, wait for a person on this desktop to approve.

This is the consumer side of P2P-AI's tool shares (N6, P2P-AI `docs/features/tool-shares.md`). It replaces the
"planned" preview that Tools › Share showed since 2026-11-24.

## 2. How it works

```mermaid
sequenceDiagram
  participant UI as NEXUS Desktop (Tools › Share)
  participant RT as NEXUS runtime (tool_share_connector.rs)
  participant MCP as Local MCP gateway (loopback)
  participant GW as P2P-AI gateway
  participant Run as Agent run (another user)
  UI->>RT: POST /v1/nexus/p2p/control/tool-share/start
  RT->>MCP: GET /v1/tools (levels, schemas)
  RT->>GW: POST /v1/tool-shares {project_id, name, tools}
  loop every <= 25 s
    RT->>GW: GET /v1/tool-shares/{id}/calls?wait_s=25
  end
  Run->>GW: model calls peer_<share>__notes__find
  GW-->>RT: call {id, tool, arguments, ask_owner}
  alt readonly and not ask_owner
    RT->>MCP: POST /v1/tools/call
  else write / destructive / ask_owner
    RT-->>UI: "Waiting for you" card
    UI->>RT: POST .../decide {call_id, approve}
  end
  RT->>GW: POST /v1/tool-shares/{id}/calls/{call_id} {result | denied}
  UI->>RT: POST .../stop -> RT DELETE /v1/tool-shares/{id}
```

Runtime routes (all under `/v1/nexus/p2p/control/tool-share`):

| Route | Body | What it does |
|---|---|---|
| `GET /` | — | Running shares, calls waiting for approval, the last 50 calls, whether the MCP gateway is set |
| `GET /local-tools` | — | Local MCP tools with `server`, `tool`, `level`, `purpose`, `shareable` |
| `POST /start` | `gateway_url`, `api_key`, `ca_pem?`, `project_id`, `name`, `tools:[{server,tool}]`, `ttl_s?` | Creates the share on the gateway and starts its poll loop; returns the share without the key |
| `POST /stop` | `id` | Stops the loop and deletes the share on the gateway |
| `POST /decide` | `call_id`, `approve` | Answers a waiting call |

Desktop bridge actions: `toolShareStatus`, `toolShareLocalTools`, `toolShareStart`, `toolShareStop`,
`toolShareDecide` (the last three are sensitive actions: native confirm + audit).

**Where a shared tool runs (2026-12-26).** The connector passes on what the MCP gateway says about each tool, `runs_in`:
`host`, `container` or `vm`; for the whole share it is the weakest of its tools. The project shows it beside the tool. A
missing or unknown value counts as `host`, never as contained (CWE-451). To put a server behind a wall:
[contained-mcp-servers.md](contained-mcp-servers.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Remote party runs a tool that was not shared | Each call is resolved only against the share's own tool list; anything else is answered as an error and never reaches MCP | CWE-862, NIST AC-3 |
| Remote party picks a weaker approval level | The level comes from the local MCP gateway's card, not from the gateway's call | CWE-807 |
| Write/destructive tool runs unattended | Non-readonly tools and every `ask_owner` call wait for the person (max 16 waiting, 240 s timeout, then declined) | NIST AC-3(7), OWASP LLM08 |
| Secret leaks out in a tool result | Result passes the shared egress check (`mesh_egress` path `tool_share_result`, refuse) and a 48 KiB cap | CWE-200, CWE-532 |
| API key leaks | Key is held in memory only, never returned by any route, never logged; the UI field is a password input cleared after start; sensitive-action audit keeps only a body digest | CWE-522, CWE-532, NIST IA-5 |
| SSRF / downgrade | Gateway URL must be https, or http on loopback; no credentials, query or path; no redirects. MCP URL must be loopback | CWE-918 |
| Wrong TLS peer | A pasted CA becomes the only trusted root for that gateway; verification is never turned off | CWE-295, NIST SC-8 |
| Bad input | Allow-lists for share names (`^[a-z][a-z0-9_]{0,15}$`), server/tool parts, ids (`shr_`/`shc_` + hex), project ids, key length 16-512 visible ASCII | CWE-20 |
| Resource exhaustion | Bounded reads, 6 failed polls stop the share as unreachable, history capped at 50 | CWE-400, CWE-770 |

Routes exist only with `--enable-p2p-control`, sit behind the management guard and are refused on the volunteer
profile, like the other P2P control routes.

## 4. How to use it

1. Start the local MCP gateway (`packages/mcp-gateway`) by hand with a token of your own (`NEXUS_MCP_GATEWAY_TOKEN`, 32+
   bytes). The gateway that NEXUS Desktop starts gets a new random token at every start, which nobody sees.
2. Stop the runtime of NEXUS Desktop. Start `nexus-runtime serve --enable-p2p-control` by hand on the same port, with
   `NEXUS_MCP_GATEWAY_URL` (the address of that gateway on this computer) and the same `NEXUS_MCP_GATEWAY_TOKEN`. Every
   program on this computer can use the control routes then, because the desktop cannot send a management token to the
   runtime. Do not do this on a computer that you share with others.
3. In NEXUS Desktop open **Tools › Share**. Enter the gateway URL, your P2P-AI API key (editor in the project), the
   gateway's CA certificate if it uses its own CA, the project id and a short share name.
4. Tick the tools to share (readonly tools are pre-ticked) and press **Start sharing**.
5. A teammate starts an agent run with `"tool_shares": ["shr_..."]`. Approve or decline write calls under
   **Waiting for you**. Press **Stop** to end the share.

## 5. Dependencies

No new dependency: `reqwest`, `tokio`, `axum`, `serde_json` already in the runtime's lock.

## 6. Limitations & known risks

- Shares live in runtime memory; a runtime restart ends them (the gateway drops them 60 s after the last poll).
- A P2P-AI key allows 2 shares at a time (gateway limit).
- Readonly tools run without asking: only tick tools whose output you are happy to send to the project.
- The full click-through with a second machine's agent run is PC check 17 (NR-21a).

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `mcp_not_configured` | The runtime was started without `NEXUS_MCP_GATEWAY_URL` and `NEXUS_MCP_GATEWAY_TOKEN`. A runtime that NEXUS Desktop starts never has them; start it by hand (section 4) |
| `bad_name` | Share name must be `a-z0-9_` (starts with a letter, up to 16); project id is the gateway's id (P2P-AI uses 32 hex) |
| Gateway 403 | Your key is a viewer in the project; editors and owners can share |
| Gateway 409 / 429 | A share with that name exists / the key already has 2 shares |
| Share shows `unreachable` | The gateway could not be reached 6 times; check the URL and CA, then start again |

## 8. Test evidence

- Runtime unit + flow tests: `HistoryTest/runs/2026-12-08_204305Z_tool-share_f4441f6` (9 + 1 pass).
- claude-ui suite (429 pass) + claude-rust-core 363 + parity 13: `HistoryTest/runs/2026-12-08_204506Z_tool-share_f4441f6`.
- Real P2P-AI gateway e2e (25/25, share start with pasted CA, heartbeat, stop):
  `HistoryTest/runs/2026-12-08_204620Z_tool-share_f4441f6`.
