# mDNS / DNS-SD service discovery codec

Roadmap shard **P02** ("mDNS-DNS-SD-ZeroConf"). Audit (2026-12-19) item **#7**, previously **STUB** ("only a label; the real LAN discovery is nexus-swarm UDP multicast"). Module: `crates/nexus-swarm/src/mdns.rs`.

## 1. Overview

NEXUS nodes already find each other on a LAN with a proprietary multicast protocol (`NXSWLAN1` on `239.255.78.83:37478`, see [`discovery.rs`](../../crates/nexus-swarm/src/discovery.rs)). That protocol is invisible to standard Zeroconf browsers — Avahi, Bonjour, `dns-sd`, `avahi-browse` — so NEXUS could neither be discovered by, nor discover, the rest of the local ecosystem. `LanMdnsDevMesh` was an enum variant (`crates/nexus-runtime/src/polyglot_p2p_and_dreaming.rs`) with no protocol code behind it.

This feature adds a **standards-compliant, dependency-free wire codec** for:

- **multicast DNS (RFC 6762)** — the DNS message format on `224.0.0.251` / `ff02::fb` port `5353`, including the cache-flush (record) and unicast-response (question) class bits;
- **DNS-Based Service Discovery (RFC 6763)** — PTR/SRV/TXT service records and TXT `key=value` attributes;

plus DNS-SD helpers for the NEXUS service type `_nexus._udp.local`: build a browse query, build an instance announcement (PTR + SRV + TXT + A/AAAA), and extract discovered instances from a response.

## 2. How it works

```mermaid
flowchart LR
  subgraph browse[Browsing]
    Q[browse_query _nexus._udp.local] -->|encode| QB[(PTR question bytes)]
    RB[(response bytes)] -->|Message::parse| M[Message]
    M -->|extract_instances| D[Discovered: host, port, addrs, txt]
  end
  subgraph announce[Announcing]
    SI[ServiceInstance] -->|announcement| AM[Message: PTR+SRV+TXT+A/AAAA]
    AM -->|encode| AB[(response bytes)]
  end
```

Parsing is the dangerous direction — every input is a multicast packet any LAN host can send — so it is strict and fail-closed:

- Name decompression follows RFC 1035 pointers but **only strictly backwards**, with a hard jump cap and a 255-byte expanded-name cap, so the classic crafted-pointer-loop DoS is rejected, not hung on.
- Message size (`MAX_MESSAGE = 9000`), per-section record counts (`MAX_RECORDS = 256`), label length (63) and name length (255) are all bounded before any allocation.
- An RDATA length that runs past the buffer, a wrong-length `A`/`AAAA`, or a reserved label-length high bit is an error.

The codec carries **no trust**: a discovered instance is a hint. A NEXUS node is trusted only via the signed advert referenced in its TXT record (verified by [`advert.rs`](../../crates/nexus-swarm/src/advert.rs) / [`envelope.rs`](../../crates/nexus-swarm/src/envelope.rs)), never because it answered an mDNS query.

## 3. How it is secure

Threat model: a hostile host on the same L2 segment sends arbitrary multicast packets to amplify work, crash the parser, or impersonate a service.

| Control | Where | Standard |
|---|---|---|
| Strictly-backward compression pointers + jump cap (loop defence) | `Name::parse` | CWE-835, CWE-400 |
| Expanded-name / label / message / record-count caps | `Name::parse`, `Message::parse`, `parse_records` | CWE-400, CWE-770 |
| Strict field validation (RDATA length/shape, reserved bits) | `parse_rdata`, `Name::parse` | CWE-20 |
| No trust at this layer; discovery is a hint, advert signature is authority | `extract_instances` doc + callers | CWE-345 |
| Generic errors; no attacker content echoed | `MdnsError` | CWE-209 |
| No `unsafe`, no I/O, no clock/RNG; pure functions | whole module | NIST SA-11, SI-10 |

Formal compliance (e.g. a Zeroconf conformance suite) still requires assessment; this is a correct, hardened codec, not a certified stack.

## 4. How to use it

```rust
use nexus_swarm::mdns::{browse_query, Message, ServiceInstance, extract_instances, NEXUS_SERVICE_TYPE};
use std::net::{IpAddr, Ipv4Addr};

// Browse: build the query bytes to multicast to 224.0.0.251:5353.
let query_bytes = browse_query(NEXUS_SERVICE_TYPE)?.encode()?;

// Announce this node as a DNS-SD service.
let inst = ServiceInstance {
    instance: "node-ab12".into(),
    service_type: NEXUS_SERVICE_TYPE.into(),
    host: "node-ab12.local".into(),
    port: 37478,
    addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))],
    txt: vec![("advert".into(), "sha256:...".into()), ("v".into(), "1".into())],
    ttl: 120,
};
let announce_bytes = inst.announcement()?.encode()?;

// Discover: parse a response and read the instances.
let msg = Message::parse(&response_bytes)?;
for d in extract_instances(&msg, NEXUS_SERVICE_TYPE)? {
    // d.host, d.port, d.addrs, d.txt  -> then verify the signed advert before dialing.
}
```

## 5. Dependencies

Standard library only. No new crate. (`std::net` for address types.)

## 6. Limitations and known risks

- **Codec only.** This module never touches a socket. Joining `224.0.0.251:5353` / `ff02::fb`, sending and receiving, probing/announcing per RFC 6762 timing, and conflict resolution are the integration follow-up (**P02-IO**) and must reuse the hardened socket patterns in `discovery.rs` (reusable socket, TTL control, non-public source checks, per-source rate limits).
- **Encodes names uncompressed.** Always valid and accepted by receivers; it trades a few bytes for a simpler, safer encoder. Parsing still handles compression from other senders.
- **Discovery is a hint, not trust.** Addresses learned here must still pass the non-public-source and rate-limit checks before being dialed, and the NEXUS advert in the TXT must be signature-verified.
- **Not a full responder.** Known-answer suppression, negative responses (NSEC), and the probing/announcing state machine belong to the socket layer.

## 7. Troubleshooting

- `PointerLoop`: the packet's name compression pointed forward or in a cycle — a malformed or hostile packet; it is correctly rejected.
- `TooLarge` / `TooManyRecords`: the packet exceeded the 9000-byte / 256-record caps.
- `BadRdata` / `Truncated`: a record's RDATA length did not match its type or ran past the buffer.
- A browse returns nothing: confirm the (follow-up) socket layer joined the group and that a responder is announcing `_nexus._udp.local`.

## 8. Test evidence

- `cargo test -p nexus-swarm --lib mdns` — 13 passed, 0 failed (round-trips for query/announce/each record type + TXT, and malicious inputs: pointer loop, forward pointer, truncation, oversize, too-many-records, bad RDATA length, RDATA past buffer).
