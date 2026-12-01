# Automatic peering and model slice swarms (`nexus-swarm`)

Plan, decisions and the full task list: [`docs/roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md)
(`SWM-*`). This page describes what is **built** so far and is updated with each task.

## 1. Overview

NEXUS nodes will find each other automatically, join the swarm of each model they hold (after the user opts in once),
share verified model slices, and, with separate switches, run sliced inference and sliced training across peers. All
of it runs on NEXUS's **own** network stack, separate from the P2P-AI network: its own STUN client and server, its own
rendezvous and relays, its own keys and signing domain.

Built so far (`SWM-1`): the new crate `crates/nexus-swarm` with NEXUS's STUN stack.

- `stun`: RFC 8489 Binding codec (XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, ERROR-CODE, SOFTWARE, FINGERPRINT).
- `client`: learns this node's public address and port; classifies the NAT mapping from two servers.
- `responder`: answers Binding requests for peers or as a public NEXUS STUN server (`SWM-2` wraps it in a binary).
- `addr`: public / reserved address rules used everywhere in the swarm.
- `servers`: the default NEXUS STUN list ([`docs/files/nexus-stun-servers.md`](../files/nexus-stun-servers.md)).

Nothing is wired into `serve`, the CLI or the desktop yet; there is no outbound traffic from a default install.

## 2. How it works

```mermaid
sequenceDiagram
  participant N as NEXUS node (one UDP socket)
  participant S as STUN server (NEXUS list)
  N->>S: Binding request (CSPRNG txid, SOFTWARE nexus-swarm/1, FINGERPRINT)
  S-->>N: Binding success (XOR-MAPPED-ADDRESS = address S saw)
  Note over N: accept only from S, same txid, public address
  N->>S: second server on another IP
  Note over N: same mapping = punchable; different = needs relay
```

The client sends from the same socket that will later carry hole punching and QUIC (`SWM-6`), so the mapping it learns
is the one peers will use. Retransmissions start at 500 ms and double, at most 4 sends, 8 s overall. The responder
answers with exactly the source address it saw, with FINGERPRINT only if the request had one.

## 3. How it is secure

Threat model: every datagram is from the internet and may have a spoofed source; STUN servers and DNS may lie; the
responder may be used for reflection attacks.

| Control | Where | Standard |
|---|---|---|
| Exact length rules, 1280-byte cap, at most 32 attributes, bounded attribute walk, no allocation from attacker lengths | `stun::parse` | CWE-20, CWE-125, CWE-130, CWE-400; `SWM-SR-1` |
| FINGERPRINT must be last and match | `stun::parse` | CWE-354 |
| Answer never larger than request + 24 bytes; no error answers; only Binding requests answered | `responder::Responder::handle` | CWE-406; `SWM-SR-2` |
| Token buckets per /24 (IPv4) or /48 (IPv6) plus a global bucket; bucket table capped and fails closed | `responder` | CWE-770, CWE-400 |
| Public mode drops reserved and private sources | `responder`, `addr` | CWE-406 |
| 96-bit transaction id from the OS CSPRNG (`ring`); answers only from the asked server with that id | `client::binding` | CWE-330, CWE-290; `SWM-SR-3` |
| Servers (after DNS) and reported addresses must be public unless lab mode | `client`, `addr` | CWE-918; NIST SC-7; `SWM-SR-8` |
| No free text from the network stored or logged; counters only | `stun`, `responder` | CWE-117, CWE-532 |
| SOFTWARE carries only `nexus-swarm/1`, never the build version; separate NEXUS label from P2P-AI | `lib.rs` | CWE-200; `SWM-D2` |

STUN is unauthenticated by design; NEXUS uses an answer only as "what that server saw". Peer authentication and
encryption (QUIC + TLS 1.3, compressed then encrypted frames) come in `SWM-6` / `SWM-D11`.

## 4. How to use it

Library use (async, tokio):

```rust
use nexus_swarm::client::{self, QueryOptions};
let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
let server = client::resolve_server("stun.cloudflare.com:3478", false).await?[0];
let public = client::binding(&sock, server, &QueryOptions::default()).await?;
```

Check the real servers from a machine with UDP access (prints only the port of the public address unless
`NEXUS_STUN_PROBE_SHOW_IP=1`):

```bash
cargo run -p nexus-swarm --example stun_probe
cargo run -p nexus-swarm --example stun_probe -- stun.cloudflare.com:3478 stun.l.google.com:19302
```

Run a responder for LAN peers in code: `responder::serve(&sock, Responder::new(ResponderConfig { public_only: false,
..Default::default() }), shutdown)`.

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| `tokio` | workspace `1.40` (lockfile) | UDP sockets, timers, DNS | Already in the workspace; no new version added (2026-12-01) |
| `ring` | `=0.17.14` | OS CSPRNG | Already pinned; no new version added (2026-12-01) |
| `thiserror` | workspace `1.0` | Error types | Already in the workspace |

No new third-party crate: CRC-32 is a 20-line table function (not cryptography).

## 6. Limitations and known risks

- The cloud container cannot send UDP (HTTPS proxy only), so real-server checks run on the owner's PC.
- `stun.l.google.com` and `stun1.l.google.com` can resolve to one IP; then the mapping class rests on Cloudflare vs Google.
- Only the first RFC 5780 test (mapping) is done; filtering behaviour is learned by trying to punch (`SWM-6`).
- Requests with unknown comprehension-required attributes are dropped rather than answered with 420 (deliberate,
  no reflection material).
- Every STUN server learns the node's public address; nothing is sent before the user opts in (`SWM-D3`).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `no valid answer before the deadline` for every server | UDP blocked (proxy-only network, firewall) | Allow outbound UDP to the listed ports, or wait for the relay (`SWM-12`) |
| `STUN server address is not public` | A LAN / loopback server without lab mode | Use a public server; lab mode is for tests only |
| `STUN server reported a non-public address` | Server lying or a LAN STUN server | Remove that server from the list |
| `mapping: Unknown` | Fewer than two servers on different IPs answered | Check the list has two operators |

## 8. Test evidence

- [`2026-12-01_063747Z_swarm_b6f3af3`](../../HistoryTest/runs/2026-12-01_063747Z_swarm_b6f3af3/RUN.md): 20 of 20
  (RFC 5769 vectors, malformed input, responder limits, loopback client and responder, forged answers, retransmit,
  SSRF guard).
- [`2026-12-01_063755Z_swarm_b6f3af3`](../../HistoryTest/runs/2026-12-01_063755Z_swarm_b6f3af3/RUN.md): real public
  STUN from the cloud: **fail**, outbound UDP is blocked there (environment, not the code).
- [`2026-12-01_064334Z_swarm_3cf2674`](../../HistoryTest/runs/2026-12-01_064334Z_swarm_3cf2674/RUN.md): owner's PC (Windows 11): 20 of 20 tests; 3 of 3 public STUN
  servers answered with the same reflexive address and port; mapping **EndpointIndependent**. Found that the probe
  printed the public /24; fixed (`addr::redact_for_log` keeps only the port, unit test added).
- [`2026-12-01_065210Z_swarm_3cf2674`](../../HistoryTest/runs/2026-12-01_065210Z_swarm_3cf2674/RUN.md): `fuzz_stun`, 300 s, 42,239,879 inputs, no crash or failed property.
