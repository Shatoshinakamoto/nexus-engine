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

NEXUS's own `nexus-stuns` servers (`SWM-2`, [`commands/nexus-stuns.md`](../commands/nexus-stuns.md)) will be
added in front once they are deployed. The list will then be published as a signed file (below).

## Signed list (`SWM-2`)

The published list is a signed envelope (`nexus_swarm::servers::sign_list` / `verify_list`, or `nexus-stuns list
sign` / `verify`). The signature covers the canonical JSON of the body under the domain
`NEXUS-SWARM-V1\nserver-list\n<signer id>\n`. Neither an advert nor a P2P-AI signature can stand in for it.

```json
{"v":1,"type":"server-list","node":"<list key id, 64 hex>","sig":"<128 hex>",
 "body":{"seq":2,"issued":1796100000,"expires":1798692000,
         "stun":["stun1.example.org:3478"],
         "rendezvous":["<server node id>@rv1.example.org:3479"]}}
```

Verification rules:
- The signer must be a key the caller pinned; there is no default key yet.
- The body has exactly the keys `seq`, `issued`, `expires`, `stun` and `rendezvous`.
- `expires` is after `issued` and at most 90 days later. The list is refused before `issued` (with 60 s of skew
  allowed) and from `expires` on.
- `stun` and `rendezvous` each hold at most 16 entries, using the same entry rules as `swarm.json`.
- Callers keep the highest `seq` seen and refuse lower ones (no rollback).

The NEXUS list key is created with `nexus-stuns identity --key <offline path>` and kept offline by the owner. No list
has been published yet, so nodes use the built-in entries above.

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
- A signed list with a long validity window keeps a retired server in use until it expires. Keep `--days` short (30)
  and raise `seq` with every change. Losing the list key means pinning a new key in every client.
