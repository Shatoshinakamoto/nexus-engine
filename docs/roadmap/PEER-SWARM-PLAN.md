# Automatic peering and model slice swarms: plan, decisions and tasks

Started 2026-12-01 at the owner's request: "include an automatic peering capability and model sharing capability for
nexus-engine users to automatically join model dynamic slice swarms and allow the nexus-engine itself to have its own
internal public stun server communication usage internally separate from the p2p-ai network communications."

Ids in this plan: tasks `SWM-<n>`, goals `SWM-G<n>`, decisions `SWM-D<n>`, security rules `SWM-SR-<n>`. They never
contain `F-NN` (the coverage audit matches feature ids by substring).

A row is **done** only when its acceptance has been executed and the run is archived in `HistoryTest/`. Network rows
also need a two-node run (cloud loopback lab first, then the owner's PC on the A: drive, see project memory).

---

## 1. What the request means

| Phrase | Reading used in this plan |
|---|---|
| "automatic peering" | NEXUS nodes find other NEXUS nodes without the user typing addresses: on the local network, through NEXUS's own rendezvous directories, and (later) through peers they already know. |
| "model sharing" | Peers hand each other **verified slices of model files** (the `big_model` slice plan and `.nxm` chunk trees) and, through the existing network-training pipeline, signed `.nxu` adapter updates. |
| "automatically join model dynamic slice swarms" | A **swarm** is the set of peers that hold or want the same model (same base sha256). Once the user has opted in **once**, the node joins the swarm of every eligible local model by itself, picks which slices to seed and fetches missing ones; swarms grow and shrink as peers come and go ("dynamic"). |
| "its own internal public STUN server communication" | NEXUS gets its **own** NAT-traversal stack in Rust: a STUN client, a STUN responder that a NEXUS node or a public NEXUS server can run, its own signed STUN list, its own rendezvous and relays. |
| "separate from the P2P-AI network communications" | NEXUS does **not** use P2P-AI's directories, master-signed STUN list, rendezvous, relays, identity keys or the Go `p2preach` helper, and P2P-AI messages are rejected by NEXUS (and the reverse) by domain separation. Plain public third-party STUN servers (for example Cloudflare's) are stateless and may appear in both lists; that is not shared communication. |

### 1.1 Change to the network-training design

[`docs/architecture/network-training-design.md`](../architecture/network-training-design.md) decisions `NTD-04` and
`NTD-09` planned to reuse the P2P-AI stack and run `p2preach` as a sidecar first (`NT-08`), then port it to Rust
(`NT-11`). This request replaces that path (decision `SWM-D1`): the swarm transport built here **is** the NEXUS
network layer, native Rust from the first phase. `NT-08` will carry `.nxu` / `.nxz` updates over the swarm transport
(`SWM-14`), and `NT-11` is absorbed by `SWM-1`, `SWM-6` and `SWM-12`. P2P-AI stays a **design reference** (its threat
model and guards are good), never a runtime dependency.

---

## 2. What already exists

| Piece | Where | Use here |
|---|---|---|
| Slice plans over GGUF shards (`head`, `blk.N.core`, `blk.N.experts[a..b)`, `tail`) | `crates/nexus-ollama/src/big_model.rs` `plan_slices`, `SliceSpec` | The unit a swarm shares for GGUF models. |
| RFC 6962 chunk tree, ranged verification, persisted leaf sidecars | `composite_v21.rs` (`UNX-CON-05`) | Any byte range of a `.nxm` blob proves against the tree root before use. |
| Verified, resumable downloads (`.part` + state, full sha256 gate) | `UNX-CMP-07` | The ingest path for fetched slices. |
| Content-addressed component store with dedup | `UNX-CMP-01` | Where fetched slices land. |
| Signed adapter updates and compressed wire form | `nxu.rs`, `nxu_wire.rs` (`NT-01`, `NT-13`) | What network training sends over the swarm. |
| Robust local aggregation | `aggregate.rs` (`NT-04`) | Unchanged; consumes updates the swarm delivers. |
| Growth caps (parameters, disk, free-space floor) | `growth_limits` (PR #332) | Bounds how much a node stores for swarms. |
| Bearer-token, deny-by-default route profile | `crates/nexus-p2p-profile` | Auth pattern for the new `/v1/nexus/swarm/*` routes (it is a NEXUS crate despite the name; no P2P-AI code). |
| Ed25519, CSPRNG | `ring =0.17.14` (already pinned) | Node identity and signatures; no new crypto crate. |
| Slice placement across machines | `RCR-10` in [`RUBIKS-CUBE-RUNTIME-PLAN.md`](RUBIKS-CUBE-RUNTIME-PLAN.md) | Distributed sliced inference (`SWM-11`) is that row's network half. |

**Missing:** any NEXUS socket code for peers (no STUN, UDP, discovery, encrypted peer sessions), swarm membership, a
slice exchange protocol, NEXUS STUN servers.

---

## 3. Goals

| Id | Goal | Measured by |
|---|---|---|
| `SWM-G1` | A NEXUS node learns its public address and NAT type with its own STUN client against NEXUS-listed servers. | Real public STUN answers in the cloud and on the PC; mapping matches the observed source address. |
| `SWM-G2` | NEXUS operators can run a public NEXUS STUN server that is safe to expose. | Responder passes the abuse tests (no amplification, rate limits, malformed input) and runs rootless in a UBI container. |
| `SWM-G3` | Two NEXUS nodes find each other with no address typed (LAN and rendezvous). | Two-node lab: discovery to authenticated session in under 10 s on LAN. |
| `SWM-G4` | Nodes behind NAT connect directly when possible, through a NEXUS relay otherwise; every session is mutually authenticated and encrypted. | Lab with two simulated NATs; relay sees ciphertext only. |
| `SWM-G5` | A node that has opted in joins the swarm of each eligible model automatically and fetches a missing slice from peers, verified before use. | Partial model completes from two peers; a peer serving a bad chunk is caught and banned; load produces identical outputs. |
| `SWM-G6` | Nothing about the machine is exposed until the user opts in; one switch stops everything. | Default-config packet capture shows no outbound swarm traffic; kill switch closes all sockets within 1 s. |
| `SWM-G7` | Network training (`NT-08`) runs over this transport. | `.nxz` round exchanged between two lab nodes and aggregated. |

---

## 4. Decisions (auto-decided on the recommended option, owner preference 2026-11-28)

| Id | Decision | Why |
|---|---|---|
| `SWM-D1` | **Native Rust transport owned by NEXUS; no P2P-AI runtime dependency.** Supersedes `NTD-04` / `NTD-09` for the network layer. | Owner asked for separation; avoids a Go helper and a second runtime; one audit surface. |
| `SWM-D2` | **Domain separation everywhere.** Every signed byte string starts with `NEXUS-SWARM-V1\n` plus a message type; network id `nexus-swarm/1`; NEXUS identity keys live in `<config>/nexus/swarm/` and are never the P2P-AI key or the `.nxu` update-signing key. STUN requests from NEXUS carry `SOFTWARE: nexus-swarm/1`. | A signature made for one network cannot be replayed in the other (CWE-347); keys have one purpose each (NIST SP 800-57 5.2). |
| `SWM-D3` | **Discovery automatic, exposure opt-in.** Default: LAN listening only (receive, never announce), no public STUN queries, no rendezvous registration, no serving. One consent screen (`swarm.enabled`) turns on announcing, STUN, rendezvous and **automatic joining** of every eligible model's swarm; serving slices is a second switch (`swarm.seed`, on by default only after consent). | Owner wants automatic joining; project rules forbid silent exposure (CISA Secure by Design, NIST AC-3 deny by default). |
| `SWM-D4` | **Swarm key = content, not names.** A swarm is identified by `sha256("NEXUS-SWARM-V1\nswarm\n" + base model sha256 + slice-plan digest)`. Slices are addressed by their sha256 (GGUF slice) or chunk-tree range proof (`.nxm`). | Any peer's bytes are verified against a root the user already trusts (their own file's manifest or a signed publisher manifest); peers are never trusted for content (CWE-345, CWE-494). |
| `SWM-D5` | **STUN: own minimal codec (RFC 8489 Binding only).** No new crate: the message is 20 bytes of header plus TLVs; we implement XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, SOFTWARE, FINGERPRINT (CRC-32) and ERROR-CODE, strict length checks, fuzzed. | Small, fully auditable; existing Rust STUN crates pull in large WebRTC trees. Not "rolling crypto": STUN Binding is unauthenticated by design and carries no secrets. |
| `SWM-D6` | **Peer sessions: QUIC with TLS 1.3 (`quinn` + `rustls`, ring provider) over the punched UDP socket**, self-signed certificates whose Ed25519 key is the node identity, pinned from the signed advert. Dependency CVE check at the time `SWM-6` lands. | Vetted protocol, stream multiplexing for many slices, congestion control, one socket for STUN + punch + data; TLS 1.3 meets the project crypto rules (NIST SC-8, SC-13). |
| `SWM-D7` | **Content and inference are separate risks.** Sharing model slices (public data) can be automatic after consent; **distributed inference** (sending activations, which reveal prompts) is off, trusted-peers only, and a separate switch (`SWM-11`). | Prompts are user data (CWE-200, NIST SC-8); slices are not. |
| `SWM-D8` | **NEXUS STUN server = the same Rust responder in a `nexus-stuns` binary**, UBI micro image, rootless, UDP 3478 (configurable, 3479 suggested where a P2P-AI-Stuns already runs on the host). Its listing in the NEXUS STUN list is signed by a NEXUS list key (offline, owner-held). | Owner asked for NEXUS's own STUN service; same code as the client side means one fuzzed parser. |
| `SWM-D9` | **Default STUN list** until a NEXUS server is deployed: well-known public servers (Cloudflare, Google), each probed and listed in `docs/files/nexus-stun-servers.md` with why and date. The user may replace the list. | Works on day one; documented allowlist per project rules. |
| `SWM-D10` | **Storage for swarms obeys the growth caps** (disk cap and free-space floor) and a per-swarm cap; a swarm never evicts a model the user loaded. | Resource exhaustion (CWE-400). |

---

## 5. Security rules (ASVS L3 target, same as network training)

| Id | Rule | Standard |
|---|---|---|
| `SWM-SR-1` | Every inbound byte is parsed with explicit length and count limits before allocation; parsers are fuzzed. | CWE-20, CWE-787, CWE-400 |
| `SWM-SR-2` | STUN responder never answers with more bytes than the request (+ fixed 12 bytes), answers Binding only, rate-limits per source /24 (/48 for IPv6), drops requests from private, loopback and reserved ranges when public. | CWE-406 (amplification), CWE-770 |
| `SWM-SR-3` | STUN client accepts a response only from the server it asked, with the matching 96-bit CSPRNG transaction id, and refuses a mapped address in a reserved range unless in lab mode. | CWE-290, CWE-330 |
| `SWM-SR-4` | All peer traffic is mutually authenticated (pinned Ed25519 identity) and encrypted (TLS 1.3); relays see ciphertext only. | NIST SC-8, SC-23, IA-3 |
| `SWM-SR-5` | Every message signed with domain prefix `NEXUS-SWARM-V1\n<type>\n`; adverts expire (≤ 10 min) and carry a monotonic counter; replays refused. | CWE-347, CWE-294 |
| `SWM-SR-6` | Slices are verified by hash or chunk-tree proof **before** they are written outside quarantine; a peer that sends a bad chunk is banned for the session and lowered in reputation. Model files received are data: never executed, pickle never accepted. | CWE-345, CWE-494, CWE-502 |
| `SWM-SR-7` | No outbound swarm traffic until `swarm.enabled` consent; kill switch closes everything; the desktop shows every peer, byte count and the public address that others can see. | NIST AC-3, AU-2, CISA Secure by Design |
| `SWM-SR-8` | Rendezvous and directories are not trust anchors; addresses they return are dialled only if public (SSRF guard) and only on the swarm port. | CWE-918 |
| `SWM-SR-9` | Sybil limits: per-key and per-/24 caps on connections and requests, new keys get small quotas, trusted-peers-only mode. | CWE-770, OWASP API4 |
| `SWM-SR-10` | Security events (consent changes, bans, verification failures, kill switch) are logged with timestamps, sanitized, no secrets. | NIST AU-3, CWE-117 |

---

## 6. Architecture

```mermaid
flowchart LR
  subgraph Node[NEXUS node]
    CFG[swarm settings + consent] --> MGR[swarm manager]
    MGR --> DISC[discovery: LAN / rendezvous / peers]
    MGR --> XCH[slice exchange: have / want / chunk]
    XCH --> Q[quarantine + verify] --> STORE[component store]
    SOCK[one UDP socket] --- STUNC[STUN client]
    SOCK --- QUIC[QUIC + TLS 1.3 sessions]
    QUIC --- XCH
  end
  STUNC -.Binding.-> STUNS[(NEXUS STUN servers + listed public STUN)]
  DISC -.signed advert.-> RDV[(NEXUS rendezvous)]
  QUIC <-.direct after punch.-> PEER[other NEXUS node]
  QUIC <-.fallback.-> RELAY[(NEXUS relay, ciphertext only)]
```

Code home: a new workspace crate **`crates/nexus-swarm`** (no dependency on `nexus-runtime`; the runtime depends on
it). Routes and CLI live in `nexus-runtime`.

---

## 7. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `SWM-0` | This plan, index links, changelog. | Docs checks pass. | `[x]` this PR |
| `SWM-1` | `nexus-swarm` crate: STUN codec (RFC 8489 Binding, XOR-MAPPED-ADDRESS, FINGERPRINT), client (CSPRNG transaction id, retransmit schedule, source check), responder (no amplification, rate limit, reserved-range drop). Fuzz target. | Unit tests with RFC 5769 test vectors; loopback client↔responder; real query to listed public servers from the cloud; fuzz run archived. | `[ ]` |
| `SWM-2` | `nexus-stuns` server binary + UBI micro Containerfile (rootless, read-only rootfs, only UDP 3478), command and configuration pages, signed NEXUS STUN list format and verifier, `docs/files/nexus-stun-servers.md`. | Container runs rootless; abuse tests (spoofed sources, floods, oversize) archived. | `[ ]` |
| `SWM-3` | Node identity (Ed25519, `<config>/nexus/swarm/identity.pk8`, 0600), signed envelope (`NEXUS-SWARM-V1`), canonical JSON, adverts with expiry + counter; P2P-AI cross-rejection tests. | Vectors; a P2P-AI-signed advert and a `.nxu` signature are both refused. | `[ ]` |
| `SWM-4` | Swarm ids and slice manifests: from a `big_model` slice plan (GGUF) or a `.nxm` chunk tree; `have` bitmaps. | Same model on two machines yields the same swarm id; a changed byte yields a different id. | `[ ]` |
| `SWM-5` | Settings + consent (`swarm.json`: enabled, seed, lan, rendezvous list, STUN list, caps, trusted peers), kill switch, routes `GET/POST /v1/nexus/swarm/{settings,status,peers}` (bearer token, POST toggles listed keys only), CLI `swarm`. | Default config produces no outbound traffic (captured); consent audited. | `[ ]` |
| `SWM-6` | Transport: QUIC + TLS 1.3 on the STUN socket, identity-pinned certificates, UDP hole punching with candidate pairing. | Two-node loopback lab with simulated NATs (network namespaces where available); mutual-auth failure cases refused. | `[ ]` |
| `SWM-7` | Discovery: LAN multicast (listen by default, announce after consent), NEXUS rendezvous service (`nexus-stuns --rendezvous` or a route on `serve`), peer exchange. | Two nodes find each other with no address typed. | `[ ]` |
| `SWM-8` | Slice exchange: `have / want / chunk / cancel`, per-chunk verify, quarantine, resumable `.part`, bans and reputation, rate limits, caps. | Partial model completes from two peers; a lying peer is caught; outputs identical after load. | `[ ]` |
| `SWM-9` | Swarm manager: auto-join eligible models after consent, rarest-first seeding within caps, leave on model delete, dynamic membership. | Lab with 3+ nodes joining and leaving; caps never exceeded. | `[ ]` |
| `SWM-10` | Desktop Swarm view (claude-ui / claude-rust): consent screen, peers, swarms, bytes, public address, kill switch. | UI tests; click-through on cloud and PC. | `[ ]` |
| `SWM-11` | Distributed sliced inference across trusted peers (network half of `RCR-10`): pipeline stages on peers holding slices. Separate switch, trusted peers only. | Same tokens as local run on a small model across two nodes; latency reported honestly. | `[ ]` research |
| `SWM-12` | NEXUS relay (ciphertext-only forwarding, quotas) for peers that cannot punch. | Relay lab; relay cannot read payloads. | `[ ]` |
| `SWM-13` | Dual verification: cloud lab and owner's PC on A: with a real model swarm. | Runs archived on both. | `[ ]` |
| `SWM-14` | Network training over the swarm (`NT-08` rewired): `.nxz` updates on a topic per base model. | Round exchanged and aggregated between lab nodes. | `[ ]` |

Order: `SWM-1` → `SWM-3` → `SWM-4` → `SWM-5` → `SWM-6` → `SWM-8` → `SWM-7` → `SWM-9` → `SWM-2` (server image once the
codec is stable) → `SWM-12` → `SWM-10` → `SWM-14` → `SWM-13` → `SWM-11`.

---

## 8. Limitations and honest notes

- Symmetric NATs on both sides cannot hole-punch; those peers need the relay (`SWM-12`).
- STUN and rendezvous servers always learn the node's public address; the consent screen says so.
- A swarm proves **integrity** of slices, not that the model is safe or licensed for sharing: sharing is only offered for
  models whose licence allows redistribution (the composite licence aggregate, `UNX-CMP-06`); others never join.
- Distributed inference leaks prompts to the peers that run the stages; it stays off and trusted-only.
- Formal compliance with NIST / STIG needs an assessment; this plan only follows those controls.

## 9. Related plans

- [`NETWORK-TRAINING-ROADMAP.md`](NETWORK-TRAINING-ROADMAP.md) (`NT-08`, `NT-11` change as described in section 1.1)
- [`RUBIKS-CUBE-RUNTIME-PLAN.md`](RUBIKS-CUBE-RUNTIME-PLAN.md) (`RCR-7`, `RCR-10`)
- [`SWEEP-MODES-ROADMAP.md`](SWEEP-MODES-ROADMAP.md)
