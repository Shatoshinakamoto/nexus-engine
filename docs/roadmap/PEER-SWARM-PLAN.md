# Automatic peering and model slice swarms: plan, decisions and tasks

Started 2026-12-01 at the owner's request: "include an automatic peering capability and model sharing capability for
nexus-engine users to automatically join model dynamic slice swarms and allow the nexus-engine itself to have its own
internal public stun server communication usage internally separate from the p2p-ai network communications."

Ids in this plan: tasks `SWM-<n>` (`SWM-0`..`SWM-20`), goals `SWM-G<n>`, decisions `SWM-D<n>`, security rules `SWM-SR-<n>`. They never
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
| `SWM-D6` | **Peer sessions: QUIC with TLS 1.3 (`quinn` + `rustls`, ring provider) over the punched UDP socket**, self-signed certificates whose Ed25519 key is the node identity, pinned from the signed advert. Dependency CVE check at the time `SWM-6` lands. Built (2026-12-01) with RFC 7250 raw public keys instead of self-signed certificates: same pinning, no X.509 parsing; quinn 0.11.12 / rustls 0.23.46 checked on OSV, no open advisories. | Vetted protocol, stream multiplexing for many slices, congestion control, one socket for STUN + punch + data; TLS 1.3 meets the project crypto rules (NIST SC-8, SC-13). |
| `SWM-D7` | **Content and inference are separate switches.** Sharing model slices (public data) is automatic after consent. **Distributed inference** sends activations, which reveal prompts, to the peers running the stages; the owner accepted that on 2026-12-01 ("it is fine that it is sharing prompts with peers for that to work"). It has its own switch `swarm.inference.enabled` and a peer scope `swarm.inference.peers`: `trusted` (default, only keys the user added) or `all` (**any authenticated peer**, owner-requested 2026-12-01). Choosing `all` shows a plain warning that strangers can read the prompts they help answer, and is logged (`SWM-SR-10`). Traffic stays encrypted and authenticated in both modes; `all` widens who may compute, not who may listen. | Owner decision; the warning and audit keep the choice informed (NIST AC-3, AU-2, CISA Secure by Design). |
| `SWM-D8` | **NEXUS STUN server = the same Rust responder in a `nexus-stuns` binary**, UBI micro image, rootless, UDP 3478 (configurable, 3479 suggested where a P2P-AI-Stuns already runs on the host). Its listing in the NEXUS STUN list is signed by a NEXUS list key (offline, owner-held). | Owner asked for NEXUS's own STUN service; same code as the client side means one fuzzed parser. |
| `SWM-D9` | **Default STUN list** until a NEXUS server is deployed: well-known public servers (Cloudflare, Google), each probed and listed in `docs/files/nexus-stun-servers.md` with why and date. The user may replace the list. | Works on day one; documented allowlist per project rules. |
| `SWM-D10` | **Storage for swarms obeys the growth caps** (disk cap and free-space floor) and a per-swarm cap; a swarm never evicts a model the user loaded. | Resource exhaustion (CWE-400). |
| `SWM-D11` | **Every peer message is compressed, then encrypted** (owner 2026-12-01: "make it in a compressed encrypted format"). Frames are compressed per message (DEFLATE via the already pinned `miniz_oxide`, with the `.nxz` byte-shuffle for tensors from `NT-13`), then sent inside the TLS 1.3 QUIC session (AES-GCM or ChaCha20-Poly1305 AEAD), so relays and on-path observers see only ciphertext. Compression uses no dictionary shared between messages, is skipped when it does not shrink the frame, and has a decompressed-size cap. Slices at rest stay in their own formats. | Smaller transfers for slices and activations; AEAD gives confidentiality and integrity (NIST SC-8, SC-13); per-message compression with no cross-message state avoids CRIME-style mixing of secrets with attacker data; the size cap blocks decompression bombs (CWE-409). |
| `SWM-D12` | **A copy with its own data folder is its own peer** (2026-12-22, `SWM-20`; chosen by the project's coordinator on the finding of the PC check CSH-PC-3b). NEXUS Desktop started with `--nexus-data-dir` points its runtime at `<data folder>/peer-swarm/swarm.json`. The usual data folder keeps the usual swarm folder; nothing is moved, copied or deleted. Not chosen: copying the usual identity into the new folder (two running peers with one key, CWE-294) and asking at start (a test copy would still see the person's packages and hub key until answered). | A test or portable copy acted as the person's computer: same node id, same consent, same shared packages, same saved hub key. Consent and identity belong to one installation (NIST AC-3, SP 800-57 key separation). |

---

## 5. Security rules (ASVS L3 target, same as network training)

| Id | Rule | Standard |
|---|---|---|
| `SWM-SR-1` | Every inbound byte is parsed with explicit length and count limits before allocation; parsers are fuzzed. | CWE-20, CWE-787, CWE-400 |
| `SWM-SR-2` | STUN responder never answers with more bytes than the request (+ fixed 12 bytes), answers Binding only, rate-limits per source /24 (/48 for IPv6), drops requests from private, loopback and reserved ranges when public. | CWE-406 (amplification), CWE-770 |
| `SWM-SR-3` | STUN client accepts a response only from the server it asked, with the matching 96-bit CSPRNG transaction id, and refuses a mapped address in a reserved range unless in lab mode. | CWE-290, CWE-330 |
| `SWM-SR-4` | All peer traffic is mutually authenticated (pinned Ed25519 identity), compressed per message and then encrypted (TLS 1.3 AEAD, `SWM-D11`); relays see ciphertext only; decompression has a size cap. | NIST SC-8, SC-13, SC-23, IA-3; CWE-409 |
| `SWM-SR-5` | Every message signed with domain prefix `NEXUS-SWARM-V1\n<type>\n`; adverts expire (≤ 10 min) and carry a monotonic counter; replays refused. | CWE-347, CWE-294 |
| `SWM-SR-6` | Slices are verified by hash or chunk-tree proof **before** they are written outside quarantine; a peer that sends a bad chunk is banned for the session and lowered in reputation. Model files received are data: never executed, pickle never accepted. | CWE-345, CWE-494, CWE-502 |
| `SWM-SR-7` | No outbound swarm traffic until `swarm.enabled` consent; kill switch closes everything; the desktop shows every peer, byte count and the public address that others can see. | NIST AC-3, AU-2, CISA Secure by Design |
| `SWM-SR-8` | Rendezvous and directories are not trust anchors; addresses they return are dialled only if public (SSRF guard) and only on the swarm port. | CWE-918 |
| `SWM-SR-9` | Sybil limits: per-key and per-/24 caps on connections and requests, new keys get small quotas, trusted-peers-only mode. | CWE-770, OWASP API4 |
| `SWM-SR-10` | Security events (consent changes, bans, verification failures, kill switch) are logged with timestamps, sanitized, no secrets. | NIST AU-3, CWE-117 |
| `SWM-SR-11` | The settings folder, the node key and the hub settings are readable and writable by their owner only on every platform, also when `NEXUS_SWARM_SETTINGS` or `--settings` names a place outside the user profile; consent and identity are never taken over from another settings folder. | CWE-732, CWE-276, CWE-668, NIST AC-3, SC-12 |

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

## 6.1 Runtime coverage and capability adverts (owner request 2026-12-01)

The owner asked that swarms cover "all the newly added runtimes with their secured capabilities", with plans for a
dynamic sliced Rubik's Cube across peers, the Omnimodal Generative Efferent Cortex (OGEC, including its unified
spatio-temporal continuous latent and spike synthesis engine), the Nexus Neuro-Synaptic Runtime (NNSR) with its
`.nxn` container, and `.nxu` training, including swarmed, dynamically sliced training.

**Capability adverts.** Each node's signed advert (`SWM-3`) lists what it can do, per model, as a closed set of
capability names (no free text): `share.slices`, `share.nxn`, `share.nxu`, `run.engine.<arch>`, `run.direct`,
`run.cube.stage`, `run.nnsr.stage`, `run.ogec.<modality>`, `train.lora.slice`, `train.aggregate`. A capability is
advertised only when the matching local switch is on **and** that runtime's own security rules hold on that node
(for example the OGEC media gate and the locked child-safety rule, project decision D10). Peers only ask for what is
advertised; a node re-checks its own switches on every request (deny by default, NIST AC-3).

| Runtime / format | Plan | What the swarm shares | What can run across peers | Security kept |
|---|---|---|---|---|
| Native per-architecture engines (`.nexus`, `.nxm`) | `NRT-*` | Slices by sha256 / chunk-tree proof | Layer stages (`SWM-11`) | `SWM-SR-6`; engines load data only |
| Direct GGUF / safetensors loading | `NFL-*` | GGUF slice-plan slices; safetensors tensors by byte range | Layer stages | Same; slice plan digest is part of the swarm id (`SWM-D4`) |
| Rubik's Cube runtime: dynamic sliced cube | `RCR-*` (`RCR-7`, `RCR-10`) | Slices | **Cube stages across peers** (`SWM-16`): each peer owns a band of slices; tiles of many sessions cross peers in ring order; slices move between peers when load changes (dynamic) | Activations compressed + encrypted (`SWM-D11`); peer scope `trusted` / `all` (`SWM-D7`); KV stays on the stage that made it |
| Neuro-Synaptic Runtime and `.nxn` (NNSC) | `NNS-*` | Signed `.nxn` profiles for a base digest (`SWM-17`) | Gated sparse stages (NNSR gating decides which slices a token needs; only those peers are asked) | `.nxn` is data only, signature and base digest checked before use (`NNS-SR-*`); a bad profile changes speed, never content (verified against gate-off output in the lab) |
| OGEC (text, speech, music, image, video; continuous latent and spike synthesis) | `OGEC-*` | Generator weights as slices | Generator stages for large media models (`SWM-18`) | The **requesting** node runs the OGEC media gate (`OGEC-SR-*`) before anything is shown; the locked child-safety rule cannot be turned off by any peer; peers never receive the user's unrelated history |
| `.nxu` / `.nxz` updates (training) | `NT-*` | Signed adapter updates on a topic per base model (`SWM-14`) | — | `nxu` verifier, robust aggregation (`NT-04`), growth caps |
| Swarmed dynamically sliced training | `NT-13`, `NT-14`, `NRT-9..11` | Per-slice `.nxu` deltas | **Each peer trains LoRA on the slices it holds** (attention or expert slices), forward and backward activations pass between stage peers like inference (`SWM-19`); deltas aggregate per target | Same as inference plus `.nxu` signing per slice, held-out gate before a merged update is kept, DP option (`NT-06`) |

Order inside this section: capability adverts land with `SWM-3`; `SWM-17` after `SWM-8`; `SWM-16` replaces the
simple pipeline of `SWM-11` once that works; `SWM-18` and `SWM-19` follow the matching runtime threads' native
kernels (OGEC generators, `NRT-9..11` backprop). Rows are **done** only with a native NEXUS run on real model files
across two nodes, archived, with output equal to (or quality measured against) the same run on one node.

## 7. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `SWM-0` | This plan, index links, changelog. | Docs checks pass. | `[x]` this PR |
| `SWM-1` | `nexus-swarm` crate: STUN codec (RFC 8489 Binding, XOR-MAPPED-ADDRESS, FINGERPRINT), client (CSPRNG transaction id, retransmit schedule, source check), responder (no amplification, rate limit, reserved-range drop). Fuzz target. | Unit tests with RFC 5769 test vectors; loopback client↔responder; real query to listed public servers from the cloud; fuzz run archived. | `[x]` codec, client, responder ([feature page](../features/peer-swarm.md)); 20 tests cloud + PC; real STUN 3 of 3 on the owner's PC (endpoint-independent NAT); fuzz 42.2M inputs clean |
| `SWM-2` | `nexus-stuns` server binary + UBI micro Containerfile (rootless, read-only rootfs, only UDP 3478), command and configuration pages, signed NEXUS STUN list format and verifier, `docs/files/nexus-stun-servers.md`. | Container runs rootless; abuse tests (spoofed sources, floods, oversize) archived. | `[x]` 2026-12-01: `nexus-stuns` (public STUN, `--rendezvous-listen`, `list sign/verify`), `servers::verify_list`, [`Containerfile`](../../deploy/nexus-stuns/Containerfile) (UBI 9 micro, static musl, UID 10001); abuse tests [`2026-12-01_100710Z_swarm_b4a28eb`](../../HistoryTest/runs/2026-12-01_100710Z_swarm_b4a28eb/RUN.md); unprivileged run [`2026-12-01_100744Z_swarm_b4a28eb`](../../HistoryTest/runs/2026-12-01_100744Z_swarm_b4a28eb/RUN.md). Image build + rootless podman run and public deployment: `SWM-13` on the PC; no list key yet. |
| `SWM-3` | Node identity (Ed25519, `<config>/nexus/swarm/identity.pk8`, 0600), signed envelope (`NEXUS-SWARM-V1`), canonical JSON, adverts with expiry + counter; P2P-AI cross-rejection tests. | Vectors; a P2P-AI-signed advert and a `.nxu` signature are both refused. | `[x]` `identity.rs`, `envelope.rs`, `advert.rs`; cross-rejection of P2P-AI-style and `.nxu` signatures tested; fuzz target `fuzz_swarm_advert` |
| `SWM-4` | Swarm ids and slice manifests: from a `big_model` slice plan (GGUF) or a `.nxm` chunk tree; `have` bitmaps. | Same model on two machines yields the same swarm id; a changed byte yields a different id. | `[x]` GGUF, `.nxm`/`.nexus`, and safetensors (single or sharded): `manifest.rs` + `swarm_manifest.rs` (`gguf_manifest`, `nxm_manifest`, `safetensors_manifest`; slices tile every byte; meta slices for gaps; `HaveMap`, `rarest_first`). The running node shares GGUF models only; the `.nxm` and safetensors builders have unit tests and no caller yet |
| `SWM-5` | Settings + consent (`swarm.json`: enabled, seed, lan, rendezvous list, STUN list, caps, trusted peers), kill switch, routes `GET/POST /v1/nexus/swarm/{settings,status,peers}` (bearer token, POST toggles listed keys only), CLI `swarm`. | Default config produces no outbound traffic (captured); consent audited. | `[x]` settings, consent, kill switch, status/settings/kill routes, CLI (2026-12-01); the `peers` route moves to `SWM-7` with discovery. |
| `SWM-6` | Transport: QUIC + TLS 1.3 on the STUN socket, identity-pinned certificates, UDP hole punching with candidate pairing. | Two-node loopback lab with simulated NATs (network namespaces where available); mutual-auth failure cases refused. | `[x]` 2026-12-01: raw Ed25519 keys (RFC 7250) instead of self-signed certificates; NATs simulated in userspace (no namespaces in the cloud container); real two-machine check in `SWM-13`. |
| `SWM-7` | Discovery: LAN multicast (listen by default, announce after consent), NEXUS rendezvous service (`nexus-stuns --rendezvous` or a route on `serve`), peer exchange. | Two nodes find each other with no address typed. | `[x]` 2026-12-01: IPv4 multicast `239.255.78.83:37478` TTL 1, rendezvous and peer exchange as a `Directory` over swarm sessions (the `nexus-stuns --rendezvous` binary comes with `SWM-2`); persistent advert counter. |
| `SWM-8` | Slice exchange: `have / want / chunk / cancel`, per-chunk verify, quarantine, resumable `.part`, bans and reputation, rate limits, caps. | Partial model completes from two peers; a lying peer is caught; outputs identical after load. | `[x]` 2026-12-01 (manifest builders expanded 2026-12-25): per-slice verify (one peer per slice) plus whole-file verify; partial folder quarantine; bans per run (lasting reputation in `SWM-9`); `gguf_manifest`, `nxm_manifest`, and `safetensors_manifest` builders all present in `swarm_manifest.rs`. The exchange itself is used for GGUF models only (`swarm_node.rs`). |
| `SWM-9` | Swarm manager: auto-join eligible models after consent, rarest-first seeding within caps, leave on model delete, dynamic membership. | Lab with 3+ nodes joining and leaving; caps never exceeded. | `[x]` 2026-12-01: `nexus_swarm::manager` + `serve` integration (`swarm_node.rs`, `POST /v1/nexus/swarm/fetch`); 3-node LAN lab, rendezvous lab (keys pinned as `<node id>@host:port`), cumulative disk cap, kill; strikes last for the manager's life; GGUF in the models folder only. [`2026-12-01_090814Z_swarm_3a9fd15`](../../HistoryTest/runs/2026-12-01_090814Z_swarm_3a9fd15/RUN.md) |
| `SWM-10` | Desktop Swarm view (claude-ui / claude-rust): consent screen, peers, swarms, bytes, public address, kill switch. | UI tests; click-through on cloud and PC. | `[x]` 2026-12-02: the Peer swarm card (PR #417) covers consent, switches, kill switch, bytes, public address and fetch; SWM-10 adds the known-peers list (`GET /v1/nexus/swarm/peers`, no addresses), the swarm ids and the relay row, with UI, parity and route tests. The click-through check is extended; cloud and PC runs passed 2026-12-06 (`SWM-13`). |
| `SWM-11` | Distributed sliced inference across peers (network half of `RCR-10`): pipeline stages on peers holding slices. Switch `swarm.inference.enabled`; peer scope `trusted` (default) or `all` (trust every authenticated peer, `SWM-D7`). Activations travel compressed and encrypted (`SWM-D11`). Mid-answer injection (`MPI`, MID-PROMPT-INJECTION-PLAN section 3): the requesting node keeps the GenSession and Injector; an injected delta is prefilled through the same stages as a prompt chunk at the next step boundary (stage requests carry a batch of positions); the injection id never leaves the requesting node. | Same tokens as a local run on a small model across two nodes, in both scopes, and the same tokens as a local run for the same mid-answer injection; the `all` warning and audit entry tested; latency reported honestly. | [x] Closed 2026-12-12 (partial-row review): stage protocol, split generation, batched stage rows, chat route, desktop form and failover are built; same tokens as local on real Qwen3-0.6B. remaining work: PRC-31 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-07: stage protocol `nexus_swarm::stage` (open/run/close, scope checked per request, stage bound to its opener, positions only grow, caps), runtime `swarm_stage` (`EngineStageBackend` runs a layer range with `forward_token_layers`; `StagedGeneration` keeps embedding, head, sampler and session; an injection is a delta prefill through the same stages), `SwarmManager::open_stage` finds a `run.cube.stage` peer by swarm id; served only with `swarm.inference.enabled`. Same tokens as local on a synthetic model and real Qwen3-0.6B split 14/28, with an injection, scopes trusted/all with one audit entry ([`064044Z`](../../HistoryTest/runs/2026-12-07_064044Z_swarm_f203b5c/RUN.md)); loopback 0.78 s vs 0.64 s local for 12 tokens. 2026-12-07 part 2: `POST /v1/nexus/swarm/generate` (management) splits a shared model across up to 4 peer stages; splits across two peers give the local tokens (real Qwen3-0.6B 9/9/10 with an injection, [`065628Z`](../../HistoryTest/runs/2026-12-07_065628Z_swarm_c6b1f56/RUN.md)). 2026-12-07 part 3: stage rows run batched (`run_rows`, 128 per batch, context-length bound), bit-identical; 225-token split prefill 2.66 s vs 6.88 s ([`072240Z`](../../HistoryTest/runs/2026-12-07_072240Z_swarm_726be87/RUN.md)). Part 4: chat messages (model template) and seeded sampling on the generate route, same tokens as a local session ([`073902Z`](../../HistoryTest/runs/2026-12-07_073902Z_swarm_17cae8d/RUN.md)). Part 5: desktop **Run a model split across peers** form on the Peer swarm card (sensitive action `swarmGenerate`; real window [`075503Z`](../../HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e/RUN.md)). 2026-12-07: OpenAI-style route `POST /v1/nexus/swarm/chat/completions` (JSON + SSE + stop strings; equals the local chat answer end to end through the relay, [`211038Z`](../../HistoryTest/runs/2026-12-07_211038Z_swarm_d4791e0/RUN.md)). Open: PC pass with two machines and a real model. |
| `SWM-12` | NEXUS relay (ciphertext-only forwarding, quotas) for peers that cannot punch. | Relay lab; relay cannot read payloads. | `[x]` 2026-12-02: `nexus_swarm::relay` (stream splice at the relay, end-to-end TLS 1.3 inside it with pinned node keys, quotas), `nexus-stuns serve --relay-listen`, `swarm.json` `relays`, manager falls back to the relay when direct dials fail; lab shows a payload marker never appears in the relayed bytes. Real NAT run in `SWM-13`. |
| `SWM-13` | Dual verification: cloud lab and owner's PC on A: with a real model swarm. | Runs archived on both. | [x] Closed 2026-12-12 (partial-row review): cloud and PC runs archived: relayed 676 MB GGUF byte-identical, two-NAT run, desktop click-through 3 of 3. remaining work: PRC-32 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-05: cloud: whole suite on main, and a real Qwen3-0.6B GGUF (610 MiB) shared directly and through a relay, byte-identical with the same native tokens ([`143145Z`](../../HistoryTest/runs/2026-12-05_143145Z_swarm_6d9c684/RUN.md)); PC (Windows, A:): 88 of 88 swarm tests, real STUN (NAT now endpoint-dependent, so the relay is needed there), `nexus-stuns` with STUN + rendezvous + relay. 2026-12-05 PC: `nexus-stuns` image built in a Podman machine on A: (28.2 MB, 13 of 13 rootless/read-only/no-capability smoke checks, [`195948Z`](../../HistoryTest/runs/2026-12-05_195948Z_swarm_0b589c4/RUN.md)). 2026-12-06 cloud: desktop click-through of the Peer swarm screen 3 of 3 ([`201929Z`](../../HistoryTest/runs/2026-12-06_201929Z_swarm_3f2bc9d/RUN.md)). 2026-12-06 PC (Windows, WebView2): the same click-through 3 of 3 ([`203325Z`](../../HistoryTest/runs/2026-12-06_203325Z_swarm_71bf439/RUN.md)); the kill-switch wait now waits for `Swarm killed` ([`203641Z`](../../HistoryTest/runs/2026-12-06_203641Z_swarm_0a2c593/RUN.md)). 2026-12-07 PC two-NAT run (Windows node + Linux node behind Podman and WSL NAT, server in the VM, `NEXUS_SWARM_PRIVATE_SERVERS=1`): no direct path, relayed 676 MB GGUF byte-identical in 316 s ([`032800Z`](../../HistoryTest/runs/2026-12-07_032800Z_swarm_01aac3c/RUN.md)); it found and led to the fix of the IPv6-first STUN address bug on Windows. Open: a run between two separate sites/routers (true cross-internet hole punching). |
| `SWM-14` | Network training over the swarm (`NT-08` rewired): `.nxz` updates on a topic per base model. | Round exchanged and aggregated between lab nodes. | `[x]` 2026-12-01: transport half (`nexus_swarm::topic`, `publish_blob` / `subscribe_blobs` / `report_bad_blob`, 256 MiB blobs, `share_nxu` gate) [`093818Z`](../../HistoryTest/runs/2026-12-01_093818Z_swarm_062173e/RUN.md); update side (quarantine, verify, robust rounds) by the network-training thread (`network_training_lab`, five real serve processes on the PC 2026-12-05); 2026-12-07 relay half: updates between relay-only nodes found at the rendezvous ([`211204Z`](../../HistoryTest/runs/2026-12-07_211204Z_swarm_d4791e0/RUN.md)). Real two-site run rides on `SWM-13`. |
| `SWM-15` | Capability adverts: closed capability set per model in the signed advert; request-time re-check of local switches and runtime rules. | A request for an unadvertised or switched-off capability is refused; adverts with unknown names are refused. | `[x]` `capability.rs` (closed set, switches, `Trusted` / `All` scope, OGEC gate rule); adverts filtered by switches; requests re-checked |
| `SWM-16` | Dynamic sliced Rubik's Cube across peers (`RCR-10` network half): ring of stage peers, tiles of many sessions, slice re-placement when peers join, leave or slow down. | Same tokens as one node on a small model; a peer leaving mid-answer is recovered by re-placing its slices; throughput per extra peer reported. | [x] Closed 2026-12-12 (partial-row review): stage failover, slow-peer re-placement and shared stage peers built with archived runs. remaining work: PRC-33, PRC-34 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: first step on main 2026-12-07: stage failover (`StagedGeneration::set_reopen`, replay of kept inputs onto another peer, failed peers excluded, same tokens greedy/sampled/injected; route field `failovers`). 2026-12-07 step 2: slow-peer re-placement (3 slow decode steps over 2 s move the stage, same tokens), up to 4 staged runs per node sharing stage peers, throughput of 1 vs 3 sessions reported ([`212410Z`](../../HistoryTest/runs/2026-12-07_212410Z_swarm_de73b27/RUN.md)). 2026-12-12 ring scheduler built (PRC-33): `nexus_swarm::ring::RingScheduler` (FIFO tile slots per peer, tiles of at most `tile_rows`), `StagedGeneration::set_ring`, opt-in node-wide ring on the split routes (`NEXUS_SWARM_RING=1`); 4 sessions on a 2-peer ring give the one-node tokens each at 2.0x the throughput of one session, both peers busy at once ([`130839Z`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md)). Open: throughput per extra peer on real separate machines (PC pass, PRC-34) |
| `SWM-17` | `.nxn` profile sharing and NNSR gated stages: signed profiles fetched per base digest; only the peers holding the slices the gate picks are asked. | Bad signature or wrong base refused; outputs equal NNSR on one node. | [x] Closed 2026-12-12 (partial-row review): profile sharing, gated stages and per-state `profile=<id>` gates built; real Qwen3-0.6B split equals one profiled node. remaining work: PRC-35 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: profile sharing done 2026-12-07 (`share.nxn` topics, verify + strike, run `2026-12-07_070607Z_swarm_8827081`); 2026-12-07 part 2: gated stages: the requester's activation gate travels with each stage open and runs on that stage's own state; a split gives the tokens of one node with the gate on (real Qwen3-0.6B `sffn=0.75`, `pred=0.5`; [`080717Z`](../../HistoryTest/runs/2026-12-07_080717Z_swarm_0b9d1c2/RUN.md)). 2026-12-07 part 3: `profile=<id>` gates on peers (verified `.nxn` held per swarm, per-state profile; real Qwen3-0.6B split equals one profiled node, [`213412Z`](../../HistoryTest/runs/2026-12-07_213412Z_swarm_84b9f77/RUN.md)). 2026-12-12 expert-sharded MoE stages built (PRC-35): stage type 44 expert calls, engine `ExpertOffload` hook, `swarm_experts::RemoteExperts` + `shard_experts`; the router's top-k decides which experts a token needs and only the peers holding them are asked (synthetic DeepSeek-V2 shape, 8 experts on 4 peers: 1.81 peers per step on average, never more than top-k 2; tokens equal one node; [`130839Z`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md)). Open: a real MoE model across real machines (PC pass, PRC-35b) |
| `SWM-18` | OGEC across peers: generator stages for large media models, media gate, locked child-safety rule and mid-run media edits (`media_inject.rs`) gated and applied on the requesting node. | A gated test prompt is refused before any peer output is shown; a picture or audio clip equals the single-node run. | [x] Closed 2026-12-12 (partial-row review): gate prompts are refused before any peer is dialed, answers are checked, and media generator stages open on the swarm card. remaining work: PRC-36 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: 2026-12-07 first step: the split text routes gate prompts on the requesting node before any peer is dialed and gate answers (streamed in checked windows) before they are shown (`swarm_node::a_gated_prompt_is_refused_before_any_peer_is_asked`); media generator stages open |
| `SWM-19` | Swarmed dynamically sliced training: per-slice LoRA on the peers holding each slice, activations and gradients between stage peers, per-slice `.nxu`, robust aggregation per target. | Loss falls on a real small model trained across two nodes, matching a one-node run within tolerance; adapters verify and load. | [x] Closed 2026-12-12 (partial-row review): training stages (type 43) built; split loss and peer adapters equal one node on real Qwen2.5-0.5B and Qwen3-0.6B. remaining work: PRC-37 in the [closure page](PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: training stages built 2026-12-07 (type 43, `train.lora.slice`, `LoraTrainer::split_*`): split loss and peer adapters equal one node exactly (synthetic lab model; real Qwen2.5-0.5B split 12/24 and Qwen3-0.6B split 14/28 over two nodes: loss 1.333 to 0.447 and 1.487 to 0.306 in 3 steps, same as one node, adapter difference 0); 2026-12-12 robust per-target aggregation of several trainers built (PRC-37): `swarm_train_agg::aggregate_slice` (median-norm clip + trimmed mean / median / Multi-Krum on `(alpha/r) B A`, re-factored to the trainers' rank); 4 honest trainers + 1 poisoned (B x -60): the poisoned one is clipped (Multi-Krum drops it), combined loss 3.86 to 4.02 vs base 4.88 and poisoned 5.39 ([`130839Z`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md)). Open: trainers on separate machines exchanging signed slice `.nxu` (PC pass, PRC-37b) |
| `SWM-20` | A NEXUS Desktop copy started with `--nexus-data-dir` keeps its peer swarm in its own data folder: own settings and consent, node key, packages and hub settings (`SWM-D12`, `SWM-SR-11`). A new settings folder outside the usual place, and the node key file on Windows, are made owner-only. | On a real runtime started with the values of the desktop's launch plan: swarm off, no node identity and no hub until set there; turning it on asks for consent again; the usual swarm folder is byte for byte unchanged; the usual data folder sets nothing. On Windows: the same with the real app, and the new folder's access list names only the owner. | [~] Built 2026-12-22 (community hub thread): launch plan in Rust and TypeScript, `swarm_api::prepare_settings_folder`, `identity` through `nexus_pq_sign::key_file`; checked in the cloud with `scripts/real/csh_keys_check.sh` (runs in the [feature page](../features/community-sharing-hub.md), section 8). Left: the Windows check, section 8a item 16 |

Order: `SWM-1` → `SWM-3` → `SWM-4` → `SWM-5` → `SWM-6` → `SWM-8` → `SWM-7` → `SWM-9` → `SWM-2` (server image once the
codec is stable) → `SWM-12` → `SWM-10` → `SWM-14` → `SWM-13` → `SWM-11`.

---

## 8. Limitations and honest notes

- Symmetric NATs on both sides cannot hole-punch; those peers need the relay (`SWM-12`).
- STUN and rendezvous servers always learn the node's public address; the consent screen says so.
- A swarm proves **integrity** of slices, not that the model is safe or licensed for sharing: sharing is only offered for
  models whose licence allows redistribution (the composite licence aggregate, `UNX-CMP-06`); others never join.
- `SWM-20` separates the peer swarm, not everything: growth limits, retrieval settings and 9router settings are still
  per account and shared by all copies. Two copies that are told to use one settings folder (a link, or a copied
  `identity.pk8`) are one identity; running both at once makes other peers drop one of them as a replay.
- Distributed inference shows prompts to the peers that run the stages. With `swarm.inference.peers = all` that can be any stranger who joins the swarm; a malicious stage can also return wrong activations (results can be spot-checked against a local run, planned in `SWM-11`).
- Formal compliance with NIST / STIG needs an assessment; this plan only follows those controls.

## 8a. Checks for the later full PC pass (owner 2026-12-07: one full local PC test pass later)

Run on the owner's PC from `A:` with the commit then on `main`; archive each with `scripts/history_test.py`.

1. `cargo test -p nexus-swarm` and `-p nexus-runtime --lib swarm` on Windows (88+ tests; `stuns_bin.rs` and
   `swarm_routes.rs` are Unix-only).
2. `swarm_real_model.rs` with `NEXUS_SWARM_REAL_GGUF` (direct + relay, byte-identical, same tokens).
3. `swarm_stage_lab.rs` with `NEXUS_SWARM_REAL_GGUF` (SWM-11 splits 14/14 and 9/9/10 with an injection).
4. Default STUN list from Windows: the node now learns its public address (IPv6-first fix, 2026-12-07).
5. Two-NAT run on one PC (Windows node + Podman VM node, `NEXUS_SWARM_PRIVATE_SERVERS=1`), plus
   `POST /v1/nexus/swarm/generate` from the Windows node with the VM node as stage peer.
6. Desktop click-through `--only "Peer swarm:"` in the Windows app (now includes the split-generation form), and one
   real **Run split across peers** from the Windows app with the VM node as stage peer.
7. `nexus-stuns` image build in Podman machine `nexus-a` (needs a Rust 1.99 builder if the image ever builds the
   runtime; the current Containerfile builds only `nexus-stuns`).
8. Still needs a second site: two machines behind different routers (real hole punching).
9. Stage failover (`SWM-16`): Windows node + two VM stage peers; stop the first peer's node mid-answer during
   `POST /v1/nexus/swarm/generate` and check the answer completes with `failovers: 1` and the same tokens as a run
   without the stop. Also: put the VM peer under load (a second run) and check the answer reports `migrations: 1` when a faster peer exists; report tokens per second with 1 and 2 peers.
10. OpenAI-style split chat (`SWM-11`): `tests/real/runtime/swarm_chat_e2e.sh` on the Windows node (bash from Git, or the VM) with the VM node as stage peer, then a desktop-style client streaming from `/v1/nexus/swarm/chat/completions`.
11. Profile gate across machines (`SWM-17`): put a signed `<model>.nxn` next to the model on both nodes with
    `NEXUS_NNS_NXN=auto` and the signer in `NEXUS_NNS_NXN_TRUST`, then run `generate` with `gate: "profile=<16 hex of
    the file's SHA-256>"`; the answer must equal one node with the profile on.
12. Split LoRA training (`SWM-19`): `swarm_stage_lab.rs real_model_split_lora_training_matches_one_node` with
    `NEXUS_SWARM_REAL_TRAIN_MODEL` set to a real `.nexus` model the one-node trainer handles (Qwen2.5-0.5B and Qwen3-0.6B are
    checked), in `--release`; then a Windows node training layers `0..k` with the VM node holding `k..L`
    (training switch on, scope trusted), loss falling over 20 steps.

13. Ring scheduler (`SWM-16`, PRC-34): Windows node with `NEXUS_SWARM_RING=1` and two VM stage peers (layers split in
    two bands); run 1, then 4 concurrent `POST /v1/nexus/swarm/generate` calls and report total tokens per second and
    the answers' `ring` statistics (`max_busy_peers` 2); answers equal the runs without the ring.
14. Expert-sharded MoE stages (`SWM-17`, PRC-35b): a real small MoE model (for example OLMoE-1B-7B or Qwen1.5-MoE-A2.7B
    GGUF) on the Windows node and the VM node; `swarm_shard_ring_lab.rs`-style run with the experts split between the
    two nodes; same tokens as one node; mean peers asked per step below the peer count; tokens per second reported.
15. Several trainers (`SWM-19`, PRC-37b): three or more nodes (Windows + VM nodes) train the same slice of a real
    small model on different shares of the examples, sign their slices as `.nxu`, share them on the update topic, and
    one node combines them with `swarm_train_agg::aggregate_slice`; the held-out loss falls and a deliberately
    poisoned trainer is clipped or dropped.
16. A copy with its own data folder (`SWM-20`), part of the community hub check CSH-PC-3c in
    [`COMMUNITY-SHARING-HUB-PLAN.md`](COMMUNITY-SHARING-HUB-PLAN.md): start NEXUS Desktop with
    `--nexus-data-dir=A:\nexus-tests\<new folder>`; its swarm is off and has no node id, `peer-swarm` lists only the
    person's account in its permissions, and `%APPDATA%\nexus\swarm.json` and `%APPDATA%\nexus\swarm` have the same
    file hashes before and after.

## 9. Related plans

- [`NETWORK-TRAINING-ROADMAP.md`](NETWORK-TRAINING-ROADMAP.md) (`NT-08`, `NT-11` change as described in section 1.1)
- [`RUBIKS-CUBE-RUNTIME-PLAN.md`](RUBIKS-CUBE-RUNTIME-PLAN.md) (`RCR-7`, `RCR-10`)
- [`SWEEP-MODES-ROADMAP.md`](SWEEP-MODES-ROADMAP.md)
