# NEXUS STUN server list (`crates/nexus-swarm/src/servers.rs`)

## What it is

The default list of STUN servers a NEXUS node asks for its public address (peer swarm plan
[`PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md), decision `SWM-D9`). It lives in code as
`nexus_swarm::servers::DEFAULT_STUN_SERVERS`; the swarm settings (`SWM-5`) will let the user replace it. It is read
by the STUN client (`nexus_swarm::client`) and by the `stun_probe` example.

This list is **NEXUS's own**. It is not read from, or published to, the P2P-AI master registry or its signed STUN
list (decision `SWM-D1`). Plain public STUN servers are stateless and answer anyone, so a server that also appears
in P2P-AI's list shares no traffic, keys or state between the two networks.

## Format

A Rust array of `host:port` strings, tried in order. Names are resolved at query time; every resolved address must
be public (`nexus_swarm::addr::is_public_ip`) or it is skipped, so a name that resolves to a LAN address (DNS
rebinding) is never queried (CWE-918).

```rust
pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.cloudflare.com:3478",
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
];
```

## Entries

| Entry | Why it is there | Requested by | Added |
|---|---|---|---|
| `stun.cloudflare.com:3478` | Public anycast STUN service from a large operator; first choice. | Owner request for NEXUS's own public STUN use (thread "Add automatic peering and model slice swarms"); chosen under `SWM-D9` | 2026-12-01 |
| `stun.l.google.com:19302` | A second operator on different addresses: telling a symmetric NAT from an endpoint-independent one needs two server IPs. | Same | 2026-12-01 |
| `stun1.l.google.com:19302` | Fallback when one of the first two cannot be reached. | Same | 2026-12-01 |

NEXUS's own `nexus-stuns` servers (`SWM-2`) will be added in front once deployed, and the list then becomes a
signed file (NEXUS list key, held offline by the owner).

## Changing it safely

- Add only servers that answer plain RFC 8489 Binding requests over UDP, run by an operator you are willing to tell
  your public address to (every STUN server learns it).
- Never add private, loopback or LAN addresses: they are refused anyway outside lab mode.
- Record every change in this table (why, who asked, date) and in `docs/CHANGELOG.md`; changes are reviewed by the
  project owner.

## Risks of misconfiguring it

- A hostile STUN server can lie about the public address. NEXUS only uses the answer as a hint for its own adverts
  and refuses non-public answers; peers authenticate each other separately (`SWM-6`), so a lie can at worst make a
  connection fail.
- Every listed server sees the node's public IP address when the swarm is enabled. Nothing is sent before the user
  opts in (`SWM-D3`).
