# Local-only HTTP: one client for servers on this computer

Added 2026-12-22 after a privacy check of every HTTP client in the repository.

## 1. Overview

Many parts of NEXUS talk to a server on the same computer: a local model, the runtime, the proxy, the MCP gateway, a
status page. The usual HTTP libraries are not safe for that by default. They obey `HTTP_PROXY`, `HTTPS_PROXY` and
`ALL_PROXY`, also for `127.0.0.1`, and they follow redirects. So a chat for a local model could be sent to a company
proxy, or on to another address that the local server names.

All such code now uses one shared client. Code that talks to the internet is unchanged and still uses the person's
proxy.

## 2. How it works

```mermaid
flowchart LR
  A[Request] --> B{Address on this computer?}
  B -- yes --> C[Local client: no proxy, no redirect, names pinned to loopback]
  B -- no --> D[General client: the person's proxy, the caller's settings]
  C --> E[(Local server)]
  D --> F[(Internet)]
```

| Code | File | Use it for |
|---|---|---|
| `nexus_tls::LocalClient` | `crates/nexus-tls/src/local.rs` | A server that must be on this computer. Every other address is an error. |
| `nexus_tls::RoutedClient` | same file | One client for many addresses, local or not. The address picks the protection for each request. |
| `nexus_tls::local::client_for` | same file | One configured address that may be local or not. |
| `claude_rust_core::local_http` | `claude-rust/core/src/local_http.rs` | The same source, compiled for the desktop and terminal programs. |
| `nexus_catdb::local_http::local_agent` | `crates/nexus-catdb/src/local_http.rs` | Code that is not async (ureq). Every other address is an error. |
| `localFetch`, `routedFetch` | `packages/mcp-gateway/src/host/local-fetch.js` | Node code. |

"On this computer" means `localhost`, `127.0.0.0/8` or `::1`. `RoutedClient` and `client_for` also protect `0.0.0.0` and
`::`. A machine on the home or office network is **not** this computer, so requests to it still use the proxy setting.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A proxy setting sends local text to another machine | Proxies are switched off after the caller's own settings, so a caller cannot switch them on | CWE-200, NIST SC-7(8), AC-4 |
| A local server redirects the request elsewhere | Redirects are never followed; the 3xx is the answer | CWE-601 |
| An address only looks local (`http://127.0.0.1@evil.example`) | The parsed host is checked for every request | CWE-20, CWE-918 |
| A hosts file or DNS moves `localhost` | Names resolve to loopback in the program; the system is not asked | CWE-350 |
| The protected client cannot start | An error, never the general client | CWE-636 |

New code is checked in CI: [check-local-http](../commands/check-local-http.md).

## 4. How to use it

```rust
let c = nexus_tls::LocalClient::new(|b| b.timeout(std::time::Duration::from_secs(30)))?;
let answer = c.post("http://127.0.0.1:11436/v1/chat/completions")?.json(&body).send().await?;
```

There is nothing to switch on. `HTTP_PROXY` and `NO_PROXY` keep their meaning for the internet.

**Behaviour change:** a local model server that is only reachable through a proxy, or that answers with a redirect, no
longer works. Give NEXUS the server's final address.

## 5. Dependencies

None new. reqwest 0.12 (engine) and 0.13.5 (desktop), ureq 3.5.2 and Node's own modules were already used. The blocking
client uses ureq's resolver trait, which ureq does not keep stable between versions; the version is pinned exactly.

## 6. Limitations and known risks

- A program that already listens on the chosen local port receives the text. This client cannot tell who that is.
- The local server can itself send text on, for example an Ollama cloud model.
- Servers on the home or office network are not covered (see section 2).
- Developer and test scripts in Python (`scripts/`, `tests/`) still use Python's `urllib`, which obeys proxy settings.
  They send test questions, not a person's documents, and are not part of any download.
- The apps in `deprecated/` were not changed.
- **The published release v0.1.0-alpha.4 does not have this protection.** See the
  [security log](../SECURITY-LOG.md). Until there is a newer release, start its `nexus-proxy` with
  `NO_PROXY=localhost,127.0.0.1,::1`. That covers the proxy setting, not redirects.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| `the address is not on this computer` | The code may only use a local server; check the address |
| HTTP 301, 302, 307 or 308 from a local server | It redirects; use the address it points to if that is right |

## 8. Test evidence

- `crates/nexus-tls/tests/local_only.rs` and `claude-rust/core/tests/local_only.rs`: every proxy variable set, and 302,
  307 and 308 redirects offered, for all three kinds of client in both workspaces.
- `crates/nexus-proxy/tests/chat_stays_local.rs`: the real `nexus-proxy` program. Both tests fail on the old client.
- `crates/nexus-runtime/tests/front_matter_stays_local.rs`, `packages/mcp-gateway/tests/local-fetch.test.ts`.
- Runs: [the tests of this change](../../HistoryTest/runs/2026-12-22_155101Z_local-only-http_4405d09/RUN.md) and
  [the published release compared with the fixed build](../../HistoryTest/runs/2026-12-22_155055Z_release-chat-leak_4976515/RUN.md).
