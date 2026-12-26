# LAN discovery wiring (mDNS/DNS-SD + trust-on-first-use)

Roadmap **P02** — joins the mDNS/DNS-SD wire codec and the trust-on-first-use (TOFU) pin store into one local-network discovery path. Module: `crates/nexus-swarm/src/mdns_discovery.rs`.

> **Status: a library with tests; no NEXUS program uses it yet.** The desktop, the runtime and the swarm neither announce
> themselves by mDNS nor browse for others with it, they keep no pinned keys, and there is no setting for it. The running
> swarm finds peers on the local network with its own signed multicast (`discovery.rs`), if the person turned local
> discovery on. This page describes what a program gets when it calls the module.

## 1. Overview

NEXUS nodes already find each other on a LAN through a proprietary signed-advert multicast (`discovery.rs`, group `239.255.78.83`). Two audit items were still only partially built:

- **mDNS-DNS-SD-ZeroConf (audit #7)** — a standards-compliant codec existed (`mdns.rs`) but nothing spoke it on a socket, so standard browsers (Avahi, Bonjour, `dns-sd`) could not see a NEXUS node.
- **LAN-TLS-Ed25519-TOFU (audit #8)** — a pin store existed (`tofu.rs`) but nothing fed it discovered peers, so a peer's identity key was never remembered across sessions and a key swap under the same name went undetected.

This module puts both onto the existing hardened multicast socket, so a node that runs it is (a) discoverable by any DNS-SD browser under `_nexus._udp.local`, and (b) remembers the Ed25519 key each discovered peer first advertised and refuses a later key change under the same name.

## 2. How it works

```mermaid
flowchart LR
  A[make_instance] -->|our_service_instance + announcement_bytes| S((mDNS socket\n224.0.0.251:5353\nTTL 1))
  S -->|recv_from| B[browse_loop]
  B -->|src + bytes| C[ingest_datagram]
  C -->|Message::parse| D[peers_in_message]
  D -->|valid nxk TXT only| E[MdnsPeer]
  E -->|pin_peer / observe| F[(TofuStore)]
  F -->|Pinned / Match / Conflict| G[on_peer callback]
```

- **Announce** (`announce_loop`): builds a DNS-SD announcement (PTR + SRV + TXT + A/AAAA) carrying the node's Ed25519 public key in the `nxk` TXT value (and optional `swarm`), encodes it, and multicasts it — only while the caller's `allowed()` returns true and the kill switch is clear.
- **Browse** (`browse_loop`): receives mDNS responses, drops public sources and oversized datagrams, rate-limits per source, parses, extracts instances of `_nexus._udp.local`, keeps only those carrying a valid key, and pins each via `TofuStore::observe`.
- **`ingest_datagram`** is the pure, fully tested core of the receive path (validate → parse → extract → pin); `browse_loop` is a thin socket wrapper around it.

The socket itself is opened by `discovery::lan_socket`, reused here so socket hardening (reuse-address, multicast TTL 1, loopback) lives in one place.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| LAN MITM / impersonation by key swap | A changed key under a pinned reference returns `Conflict` and the store is left unchanged; callers must not dial a conflict | CWE-295, CWE-345; NIST IA-3 |
| Trusting an unauthenticated discovery hint | A discovered peer is a hint only; its signed advert must still verify, and its addresses pass `discovery.rs` non-public-source / rate-limit checks | CWE-345 |
| Malformed/ambiguous key pinned | `nxk` must be exactly 64 lowercase hex = 32 bytes, else the instance is dropped (never pinned) | CWE-20 |
| Amplification / flooding on the receive path | Public sources and >9000-byte datagrams dropped before parsing; per-source token bucket with a capped source table | CWE-400, CWE-770 |
| Announcement leaking off-link | Multicast TTL 1 (set in `lan_socket`) | NIST SC-7 |
| Sending without consent | Announce path gated on `allowed()` and the global kill switch | NIST SC-7; SWM-D3/SWM-SR-7 |
| Acting on half-updated state | A poisoned store lock fails closed for that datagram | CWE-667 |
| Secret exposure | Only the public key is published (it is what verifies the advert); no secret in TXT or errors | CWE-200 |

TOFU is **continuity, not first-contact authentication**: initial trust is still the signed advert; TOFU detects a *change*.

## 4. How to use it

```rust
use nexus_swarm::mdns_discovery as disc;
use nexus_swarm::tofu::TofuStore;
use std::sync::{Arc, Mutex};
use std::time::Duration;

let sock = Arc::new(disc::mdns_socket()?);          // hardened 224.0.0.251:5353 socket
let store = Arc::new(Mutex::new(TofuStore::load(path)?));

// Receive + pin (receive-only, no consent needed):
let browse = tokio::spawn(disc::browse_loop(sock.clone(), store.clone(), |peer, outcome| {
    // log a Conflict, or enqueue a verify-advert step for a Pinned/Match peer
}));

// Announce (only with consent):
let announce = tokio::spawn(disc::announce_loop(
    sock.clone(),
    Duration::from_secs(2),
    || user_opted_in(),
    || Some(disc::our_service_instance("node-ab12", "node-ab12.local", 7777, local_addrs(), &node_key, Some(&swarm_hex), disc::DEFAULT_TTL)),
));
```

A standard browser then sees the node, e.g. `dns-sd -B _nexus._udp local` or `avahi-browse -r _nexus._udp`.

## 5. Dependencies

No new third-party dependency. Uses `crate::mdns`, `crate::tofu`, `crate::discovery`, `crate::addr`, `crate::settings::kill`, and the already-pinned `tokio`/`hex` (workspace). CVE status: no new crate introduced (checked against workspace lock, 2026-12-20).

## 6. Limitations & known risks

- **Codec + wiring, not a full responder.** `browse_loop` pins discovered peers; it does not yet answer incoming browse queries with our own announcement on demand (RFC 6762 continuous-responder behaviour) — `announce_loop` announces on a timer. A query-triggered responder is a follow-up.
- **No multicast route ⇒ receive-only.** On a host with no multicast route the socket still binds (per `lan_socket`), so the node simply hears nothing rather than failing.
- **Trust boundary.** A pinned peer is still only authenticated once its signed advert verifies; this module never dials and never grants trust on its own.

## 7. Troubleshooting

- *Peers never appear:* confirm the host has a multicast route and the firewall permits UDP 5353; `browse_loop` is receive-only and silent by design.
- *A peer logs a `Conflict`:* the name now presents a different key than first seen — treat as possible impersonation; a legitimate key rotation is applied only by an explicit `TofuStore::repin`.

## 8. Tests

`cargo test -p nexus-swarm --lib mdns_discovery` — 10 tests: announcement wire round-trip to a pinned peer, re-announce match, changed-key conflict (store unchanged), public-source / oversize / garbage rejection, no-key instance dropped, strict key parsing, browse-query shape, and two peers in one message.
