# Latent thought bus (fourth mode CAP-543)

## 1. Overview

`POST /v1/nexus/latent/exchange` lets agents (`#B` slices, local services) swap compact binary *latent thought
packets* instead of English text. A packet carries a 512-D (up to 4,096-D) f16 anchor vector, the epistemic
estimate (aleatoric and epistemic sigma, support and contradiction probability), provenance artifact ids and task
node ids. Nothing on this path tokenizes or decodes text. Code: `crates/nexus-runtime/src/latent_bus.rs` (opt-in
module) and the handler in `crates/nexus-runtime/src/server.rs`.

## 2. How it works

```mermaid
sequenceDiagram
  participant A as agent A (1b:parser)
  participant R as runtime bus
  participant B as agent B (1b:cwe-auditor)
  A->>R: packet A->B (application/x-nexus-latent-v1)
  R-->>A: 204 (nothing waiting for A)
  B->>R: packet B->A
  R-->>B: 200 + A's exact packet bytes
  A->>R: POLL packet (flag bit 0)
  R-->>A: 200 + B's packet
```

Wire format `NXLP\0\x02` (little-endian): magic, flags u16 (bit 0 = POLL), sender and recipient (length-prefixed,
`[A-Za-z0-9._:-]`, at most 64 bytes), dim u16 + f16 anchors, four f32 (sigma_aleatoric, sigma_epistemic, p_supported,
p_contradicted), provenance ids and task ids (count u8 at most 64, each length-prefixed, at most 128 bytes), then a
SHA-256 of everything before it. A 512-D packet is about 1.1 KiB. The older vector-only `NXLP\0\x01` packet
(`LatentThoughtPacket`, CAP-406) is unchanged.

Each exchange queues the packet in the recipient's mailbox (unless POLL) and returns the oldest packet waiting for
the sender: `200` with the bytes, or `204`. Headers: `x-nexus-latent-backlog` (packets still waiting for the sender)
and `x-nexus-latent-delivered`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unauthorised reads of another agent's mail | management route (`/v1/nexus/latent/` prefix): bearer token required, cross-origin refused | CWE-306, NIST AC-3 |
| Malformed or hostile packets | strict parser: every length checked before use, no trailing bytes, ids from an allow-list, finite numbers and probabilities in 0..=1 | CWE-20, CWE-130, CWE-74 |
| Corruption in transit | SHA-256 trailer verified before any field is trusted; the bus forwards the verified bytes unchanged so receivers can re-check | CWE-345, NIST SI-7 |
| Memory exhaustion | 64 KiB per packet, 256 packets per mailbox, 1,024 mailboxes, 64 MiB queued; a full bus refuses new packets instead of dropping old ones | CWE-400, NIST SC-5 |
| Leaking agent state into logs | packet contents are never logged; headers carry counts only | CWE-532 |

The checksum gives integrity, not authorship: any holder of the management token can send as any slice id.

## 4. How to use it

```rust
use nexus_runtime::latent_bus::{LatentPacket, LATENT_MIME};
let mut p = LatentPacket::new("1b:parser", "1b:cwe-auditor", &anchors);
p.provenance_ids = vec!["art_0123456789ab".into()];
let bytes = p.encode()?;              // POST with Content-Type: application/x-nexus-latent-v1
let reply = LatentPacket::decode(&response_bytes)?;
```

```bash
curl -sS -X POST http://127.0.0.1:PORT/v1/nexus/latent/exchange \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  -H "Content-Type: application/x-nexus-latent-v1" --data-binary @packet.bin -o reply.bin -w '%{http_code}\n'
```

## 5. Dependencies

`half` 2.7.1 (f16 conversion; already in the workspace lock, now a direct dependency of nexus-runtime) and `sha2`.
OSV query 2026-12-07 for crates.io `half` 2.7.1: no advisories.

## 6. Limitations and known risks

- Mailboxes are in memory: a runtime restart drops queued packets.
- The anchors are not yet projected into a calibrated shared subspace (CAP-405 is not built); two different models'
  anchors are only comparable if the sender produced them in a shared space.
- Speed: the contract test measured a median 1.1 ms per HTTP exchange over 200 loopback round trips in the cloud
  container; the same 512 values as text would need at least 512 generated tokens (12.8 s at 40 tok/s).

## 7. Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| 401 | missing or wrong bearer token | send the management token |
| 415 | wrong `Content-Type` | use `application/x-nexus-latent-v1` |
| 400 `checksum mismatch` | packet changed after encoding | re-encode; do not edit bytes |
| 400 `recipient mailbox is full` | receiver not polling | have the receiver POLL, or slow the sender |

## 8. Test evidence

Contract test `cap543_latent_thought_bus_exchange_http` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`;
evidence run listed in [`fourth-mode-verification.md`](./fourth-mode-verification.md).
