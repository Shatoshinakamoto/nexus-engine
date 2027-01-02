# Network-I/O surface allowlist (zero-telemetry audit)

Roadmap **D12 "Zero-Telemetry Network-Socket Audit"** (audit item #22, first half).

## What this is and what reads it

NEXUS is local-first: by default it opens **no outbound network socket**, and network I/O is
confined to a small, named set of opt-in modules. The test
`crates/nexus-runtime/tests/egress_surface_audit.rs` enforces that: it scans every
`crates/*/src/**.rs` file and **fails CI** if a file that is not on the allowlist names a
network-I/O constructor. The authoritative allowlist is the `ALLOWED_NET_IO_FILES` array in that
test; this page is its human-readable companion — the *why* for each entry.

The audit runs under `cargo test` (the nexus-engine CI gate), so a new `reqwest` / `TcpStream` /
`UdpSocket` / QUIC call cannot reach a shipping build without a reviewer adding the file here and
to the test. That is the enforcement point that makes "zero telemetry by default" auditable.

Security standards: NIST SP 800-53 **SC-7** (boundary protection), **CM-3** (change control),
**AU-6**; CISA Secure-by-Design; guards against **CWE-200** (information exposure), **CWE-359**
(privacy) and shrinks the **CWE-918** (SSRF) review surface.

## Format and how the audit matches

- **Granularity:** whole files, workspace-relative, forward slashes (e.g.
  `crates/nexus-proxy/src/upstream.rs`).
- **Markers (substring, conservative):** `reqwest::`, `TcpStream::connect`, `TcpListener::bind`,
  `UdpSocket::`, `hyper::Client`, `hyper_util::`, `ureq::`, `tokio::net::Tcp`, `tokio::net::Udp`,
  `quinn::`, and since 2026-12-22 the workspace's own helpers `nexus_tls::http_`, `nexus_tls::local`,
  `LocalClient`, `RoutedClient`, `local_agent(`. A file that names any of these — even in a comment — is "on the surface". This can
  only **over**-report (a mention in a comment forces a one-line review), never under-report.
- **Scope:** `src/` only. `tests/`, `examples/` and `benches/` are development code that may open
  sockets freely; they are not in a shipping build.
- The audit fails in **both** directions: an un-allowlisted file with network I/O (a new,
  un-reviewed egress site — the thing the gate exists to catch), **and** an allowlisted file that
  no longer has network I/O (a stale entry to prune, so the list keeps reflecting reality).

## How to change it safely

1. Confirm the new file's network use is **intentional and opt-in / local-only** — not telemetry.
   Check it resolves/validates destinations (loopback or private where applicable, CWE-918) and
   logs no secrets or PII (CWE-200/532).
2. Add the file to `ALLOWED_NET_IO_FILES` (keep it **sorted**) and add a row below with the reason
   and date.
3. A reviewer approves the addition the way a firewall-rule change is reviewed. An over-broad entry
   (e.g. a core inference module) would defeat the audit — do not add one to silence the test.

## Allowlist entries

Every entry below is network I/O that is either explicitly opt-in (the operator turns the feature
on) or confined to loopback / the local LAN. All added **2026-12-20** to seed the audit (roadmap
D12 / audit item #22a); the "who/what requested" is the pre-existing networking feature each file
already implements.

### Proxy — the OpenAI/Ollama-compatible gateway and its upstreams (opt-in server)
These run only when the operator starts the proxy server; they forward chat/embed/tool calls to
configured upstreams (local or operator-chosen), not to any NEXUS-controlled endpoint.
- `crates/nexus-proxy/src/server.rs` — the gateway HTTP listener.
- `crates/nexus-proxy/src/upstream.rs` — upstream request forwarding.
- `crates/nexus-proxy/src/routes/chat.rs`, `routes/embed.rs`, `routes/tags.rs`,
  `routes/tools.rs`, `routes/inject.rs`, `routes/swarm.rs` — per-endpoint forwarding.
- `crates/nexus-proxy/src/offline.rs` — offline-mode gating of the above.
- `crates/nexus-proxy/src/artex.rs`, `routes/artex.rs` — the opt-in ARTEX console (AGPL, gated).
- `crates/nexus-proxy/src/bin/nexus-artex.rs` — the command for the same opt-in ARTEX console: the person's own server
  (this computer or a private address) and one pinned download. In use before; listed 2026-12-22, when the audit began
  to see the `nexus_tls` helpers.
- `crates/nexus-p2p-profile/src/peer_account.rs` — which account on this computer opened a local connection
  (UIX-21). The shipped code reads the system's connection table and opens no socket; only its unit tests listen
  and connect. Added 2026-12-27 with UIX-21, asked for by the owner's choice "System accounts, services locked".
- `crates/nexus-proxy/src/decepticon.rs` — opt-in Decepticon client; endpoint validated to
  loopback/private only (CWE-918, hardened in PR #503).
- `crates/nexus-proxy/src/engine_registry.rs` — ALR-2 registered-engine URL validator
  (`reqwest::Url::parse` only; opens no sockets). Enforces HTTP(S) without credentials, query, or
  fragment and restricts destinations to loopback unless explicitly allowed (CWE-918). Reviewed
  and added 2026-12-24.
- `crates/nexus-proxy/src/mcp_nx/browser.rs`, `mcp_nx/browser_agent.rs` — opt-in native browser
  agent (CAP-306 broker), behind an approval/write gate.

### router9 — the 9Router port (opt-in routing gateway)
- `crates/nexus-router9/src/server.rs`, `upstream.rs`, `ollama.rs`, `orchestra.rs`,
  `bin/nexus-router9.rs` — the local routing gateway and its provider upstreams; runs only when
  the operator starts it.

### swarm / P2P transport (opt-in peering; LAN discovery is multicast, not internet)
- `crates/nexus-swarm/src/transport.rs`, `client.rs`, `relay.rs`, `responder.rs`, `manager.rs`,
  `bin/nexus-stuns.rs` — the NEXUS-owned QUIC transport, STUN and relay for slice swarms.
- `crates/nexus-swarm/src/discovery.rs` — LAN discovery over UDP multicast (local segment only).
- `crates/nexus-swarm/src/mdns_discovery.rs` — mDNS/DNS-SD announce + browse on the hardened LAN
  multicast socket (224.0.0.251:5353, TTL 1). Added 2026-12-20 (P02 wiring). Non-public-source
  receive only, consent + kill-switch gated announce, per-source rate limiting; no telemetry and no
  attacker-controlled destinations, so no SSRF surface (CWE-200/918). Reviewed and approved for this
  allowlist by this change.
- `crates/nexus-mesh/src/gossip.rs` — mesh gossip among opted-in peers.

### P2P core (the contributor/node control plane; opt-in)
- `crates/nexus-p2p-core/src/account.rs`, `admin.rs`, `master_list.rs`, `tls.rs` — node account,
  admin control, master-list fetch and the node's TLS.

### Site learning & hub lookup (explicit, user-initiated fetches)
- `crates/nexus-sitelearn/src/fetch.rs` — "learn this site" crawler; SSRF-guarded, user-initiated.
- `crates/nexus-runtime/src/hub_lookup.rs` — model-hub metadata lookup for an explicit pull.
- `crates/nexus-catdb/src/model_summary.rs`, `notebook.rs` — fetch model cards / notebooks on
  explicit request.

- `crates/nexus-catdb/src/local_http.rs` — the shared blocking client for a model on this computer; it refuses every
  other host. Added 2026-12-22 by the privacy check of the HTTP clients ([local-only HTTP](../features/local-only-http.md)).

### Runtime server & opt-in runtime features
- `crates/nexus-runtime/src/server.rs` — the runtime's own HTTP listener (bind).
- `crates/nexus-runtime/src/catdb_routes.rs`, `catdb_snapshot_routes.rs` — catdb HTTP routes.
- `crates/nexus-runtime/src/p2p_node_setup.rs` — reads the running node's status from `127.0.0.1` (fixed path, 2 s,
  sends nothing). In use before; listed 2026-12-22 for the same reason as `nexus-artex.rs`.
- `crates/nexus-runtime/src/p2pg_stage.rs`, `p2pg_tls.rs` — P2P stage gateway + its TLS.
- `crates/nexus-runtime/src/tool_share_connector.rs` — opt-in tool-share connector (gateway URLs
  validated to https-or-loopback).
- `crates/nexus-runtime/src/share_ipfs.rs` — optional public IPFS for community packages (CSH-20/21) and the one
  HTTP client the share code uses. Added 2026-12-22 (requested by the community sharing hub work; reviewed in that
  change). Off by default (`NEXUS_SHARE_IPFS` / `share_ipfs`), every transfer refused in Offline Mode. Talks only
  to the owner's configured routers, gateways, pinning service (https DNS names or loopback http) and Kubo RPC
  (loopback only); never follows redirects; no telemetry (fixed user agent, no ids). Gateways that only a routing
  answer named must be DNS names on 443 and, since this review, must resolve to public addresses only and are
  pinned to them (private, loopback and link-local refused; CWE-918, CWE-350). Everything downloaded is verified
  against the signed manifest before install.
- `crates/nexus-runtime/src/share_hub.rs` — optional community hub client (CSH-10/18, ENW-21). Added 2026-12-22
  (same request and review). No hub is set by default; transfers refused in Offline Mode. Talks only to the hub
  and master addresses the owner saved (https DNS name or loopback http, no redirects); the access key goes only
  to the hub it was entered for; no telemetry. Answers are capped and verified (signed listings, signed
  revocation list); the commons score is display only. Accepted: an owner may point it at a hub on their own
  network, since the address is theirs to choose.
- `crates/nexus-runtime/src/front_matter.rs` — `check_loopback` endpoint validation helper.
- `crates/nexus-runtime/src/media_produce.rs` — opt-in remote media backends.
- `crates/nexus-runtime/src/telemetry_tail.rs` — local UI telemetry tail (SSE to the local
  dashboard; named only because it mentions the markers — no outbound beacon).
- `crates/nexus-runtime/src/fourth_mode_sweep_finish.rs` (`validate_remote_url`),
  `fourth_mode_swe_audit.rs`, `fourth_mode_iii_v_closure.rs`, `fourth_mode_pcie.rs`,
  `xiv_layer.rs` — opt-in Fourth-Mode features with their own remote-URL validation.

### TLS provider
- `crates/nexus-tls/src/lib.rs` — the one place the workspace selects its TLS crypto provider
  (rustls + aws-lc-rs, hybrid PQ); every HTTPS client takes the provider from here.
- `crates/nexus-tls/src/local.rs` — the shared clients for servers on this computer (`LocalClient`, `RoutedClient`).
  Added 2026-12-22 by the same privacy check. No proxy and no redirect for a local address.

This page says *which files may use the network*. [local-http-reviewed.md](local-http-reviewed.md) says *which of them
may use the general client*, the one that obeys proxy settings and follows redirects.

## Limitations & known risks

- **Substring, file-granularity:** the audit proves *which files may touch the network*, not that
  each call is safe. Per-call SSRF / telemetry review is still the author's and reviewer's job
  (this page's reasons record that review). A file could, in principle, add a *second* unrelated
  network call without re-tripping the gate — mitigation: the reason column is reviewed on any
  change to an allowlisted file.
- **Not a runtime block:** this is a build/CI gate, not a sandbox. It cannot stop a dependency from
  opening a socket. Pair it with `cargo audit` (dependency CVEs) and, for hard runtime egress
  control, OS/network policy.
