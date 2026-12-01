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

Built in `SWM-3` / `SWM-15`: node identity and signed adverts.

- `identity`: one Ed25519 swarm key per installation (`<config>/nexus/swarm/identity.pk8`, chosen by the caller
  until settings land in `SWM-5`); node id = hex of the public key.
- `envelope`: canonical JSON and the signed envelope; signed bytes start with `NEXUS-SWARM-V1\n<type>\n<node>\n`.
- `advert`: adverts with addresses and, per model swarm, the capabilities offered; valid at most 600 s; replay-
  protected counter in `AdvertBook`.
- `capability`: the closed capability set for every runtime (`share.slices`, `share.nxn`, `share.nxu`,
  `run.engine.<arch>`, `run.direct`, `run.cube.stage`, `run.nnsr.stage`, `run.ogec.<text|speech|music|image|video>`,
  `train.lora.slice`, `train.aggregate`) and the switches: consent, seeding, `.nxn` / `.nxu` sharing, inference and
  training each with peer scope `Trusted` or `All`, and the OGEC gate requirement.

Built in `SWM-4`: slice manifests and swarm ids.

- `nexus_swarm::manifest`: a manifest lists every slice of a model as byte ranges plus SHA-256; tensor slices
  come from the runtime's slice plan and `meta.<file>.<n>` slices cover headers and padding, so the slices tile
  every byte of every file. Swarm id = SHA-256(`NEXUS-SWARM-V1\nswarm\n` + model identity + manifest digest).
  `HaveMap` bitmaps and `rarest_first` ordering prepare slice exchange (`SWM-8`).
- `nexus_runtime::swarm_manifest::gguf_manifest`: builds the manifest of a GGUF model (single or split) from
  `big_model::plan_slices`; the model identity defaults to the file's SHA-256 (equal to its Ollama blob digest).

Built in `SWM-5`: settings, consent, kill switch, routes and CLI.

- `nexus_swarm::settings`: `swarm.json` ([`configuration/swarm-json.md`](../configuration/swarm-json.md)); every
  switch is off until the user accepts the current consent text; inference and training sharing each have a peer
  scope (`trusted` by default, `all` on request); a process-wide kill switch overrides every switch.
- `nexus_runtime::swarm_api`: `GET /v1/nexus/swarm/status`, `GET/POST /v1/nexus/swarm/settings`,
  `POST /v1/nexus/swarm/kill` (POSTs need the management token), and the shared code for the CLI.
- `nexus-runtime swarm` ([`commands/swarm.md`](../commands/swarm.md)): `status`, `consent`, `enable --accept`,
  `disable`, `kill`, `set`, `trust`, `stun`, `identity`.

Peer networking is not started yet (`SWM-6` / `SWM-7`): turning the swarm on today only records the choice. A default
install sends nothing.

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

### Adverts and capabilities

```mermaid
flowchart LR
  SW[local switches] -->|filter| B[advert::build] --> E[envelope::seal: sign NEXUS-SWARM-V1 + type + node + canonical body]
  E -->|LAN / rendezvous / peer| O[envelope::open: size cap, exact keys, verify]
  O --> V[advert::verify: network, node, time, caps] --> K[AdvertBook: newer seq only]
  K --> R[request arrives] --> A[CapabilitySwitches::authorize: re-check now]
```

A node advertises only what its switches allow, and every request is checked again on arrival, so a stale advert
grants nothing. `All` scope lets any authenticated peer use the node for inference or training (owner decision
2026-12-01, `SWM-D7`); they can see the prompts or data they compute on.

### Slices and swarm ids

```mermaid
flowchart LR
  F[model files] --> P[big_model::plan_slices] --> M[manifest::build: tensor slices + meta gaps, SHA-256 each]
  M --> D[digest] --> S[swarm id = H(domain, model id, digest)]
  R[slice bytes from a peer] --> V[verify_slice: length + SHA-256] -->|ok| W[write into the file ranges]
```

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

| Separate swarm key; 0700 folder / 0600 file; atomic create; never replaced or printed | `identity` | CWE-732, CWE-532; NIST SC-12; SP 800-57 5.2 |
| Domain-separated signatures (`NEXUS-SWARM-V1`, type, node id); P2P-AI and `.nxu` signatures cannot verify | `envelope` | CWE-347; `SWM-D2`, `SWM-SR-5` |
| Canonical JSON (sorted keys, integers only, ASCII, depth / item caps), verified over the parsed value | `envelope` | CWE-347, CWE-436, CWE-400 |
| Exact key sets, closed capability names, count caps, network must be `nexus-swarm/1` | `envelope`, `advert`, `capability` | CWE-20; `SWM-D1` |
| Validity ≤ 600 s, 60 s skew, increasing counter per key, capped book | `advert` | CWE-294, CWE-400 |
| Content addressing: slice SHA-256 from the user's own files, checked before a slice leaves quarantine; swarm id bound to model identity and manifest | `manifest`, `swarm_manifest` | CWE-345, CWE-494; `SWM-SR-6`, `SWM-D4` |
| Manifest decode: caps checked against remaining bytes before allocation, ranges in bounds, ranges tile every file (no gap, no overlap), exact length, one encoding | `manifest::decode` | CWE-20, CWE-400, CWE-789, CWE-190 |
| Deny by default; re-check on each request; `Trusted` / `All` scope; OGEC needs the local gate | `capability` | NIST AC-3; `SWM-D7`, `SWM-SR-7` |
| Everything off until the current consent version is accepted; strict settings file (size cap, regular file, unknown keys refused, validated lists); broken file = off | `settings` | CISA Secure by Design; NIST CM-7, AC-8; CWE-20, CWE-1188 |
| Kill switch: in-process stop first, then saved off (stop holds even if the write fails) | `settings::kill`, `swarm_api::kill_now` | NIST SC-24 (fail secure), `SWM-SR-7` |
| Changes need the management token; only listed switches change over HTTP (no trusted peers, STUN list or limits); unknown keys refused | `server.rs` guard, `swarm_api::SettingsChange` | NIST AC-3, CWE-306, CWE-915 |
| Every consent, switch, trust and kill change is a security event (no free text) | `swarm_api::record_events` | NIST AU-2, AU-3; `SWM-SR-10` |
| HTTP views carry no file paths or key material | `swarm_api` | CWE-200 |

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

Sign and check an advert:

```rust
use nexus_swarm::{advert, capability::*, identity::NodeIdentity};
let id = NodeIdentity::load_or_create(&config_dir.join("nexus/swarm/identity.pk8"))?;
let switches = CapabilitySwitches { enabled: true, seed: true, ..Default::default() };
let wire = advert::build(&id, seq, now, 300, &addrs, &models, &switches)?;
let mut book = advert::AdvertBook::new(10_000);
let ad = book.accept(&wire, now)?;              // verified, newer than any earlier advert from that key
switches.authorize(&Capability::ShareSlices, &ad.node, &trusted)?;   // on every request
```

Build a model's manifest and swarm id:

```rust
let m = nexus_runtime::swarm_manifest::gguf_manifest(&gguf_path, 256 << 20, None)?;
let swarm = m.swarm_id();             // advertise this in the node's advert
let wire = m.encode();                // sent to peers in SWM-8
let back = nexus_swarm::manifest::decode(&wire)?;
assert!(back.verify_slice(3, &bytes_from_peer));
```

Turn the swarm on and off (see [`commands/swarm.md`](../commands/swarm.md)):

```bash
nexus-runtime swarm consent            # read the text
nexus-runtime swarm enable --accept    # on; sharing compute stays off
nexus-runtime swarm set inference on   # optional; trusted peers only by default
nexus-runtime swarm kill               # stop everything now
```

Run a responder for LAN peers in code: `responder::serve(&sock, Responder::new(ResponderConfig { public_only: false,
..Default::default() }), shutdown)`.

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| `tokio` | workspace `1.40` (lockfile) | UDP sockets, timers, DNS | Already in the workspace; no new version added (2026-12-01) |
| `ring` | `=0.17.14` | OS CSPRNG | Already pinned; no new version added (2026-12-01) |
| `thiserror` | workspace `1.0` | Error types | Already in the workspace |
| `serde_json`, `hex` | workspace `1.0`, `0.4` | Envelope parsing, hex ids | Already in the workspace; no new version (2026-12-01) |
| `serde` | workspace `1.0` | `swarm.json` with `deny_unknown_fields` (`SWM-5`) | Already in the workspace; no new version (2026-12-01) |

No new third-party crate: CRC-32 is a 20-line table function (not cryptography).

## 6. Limitations and known risks

- The cloud container cannot send UDP (HTTPS proxy only), so real-server checks run on the owner's PC.
- `stun.l.google.com` and `stun1.l.google.com` can resolve to one IP; then the mapping class rests on Cloudflare vs Google.
- Only the first RFC 5780 test (mapping) is done; filtering behaviour is learned by trying to punch (`SWM-6`).
- Requests with unknown comprehension-required attributes are dropped rather than answered with 420 (deliberate,
  no reflection material).
- Every STUN server learns the node's public address; nothing is sent before the user opts in (`SWM-D3`).
- Manifests are built for GGUF today; `.nxm` chunk-tree and safetensors builders come with `SWM-8` (the format
  enum already has them). Building a manifest hashes the whole model once (minutes for very large models).
- On Windows the identity key relies on the per-user profile folder's ACL (no extra ACL is set yet).
- The replay counter is remembered only while an advert is unexpired; a node must persist its own counter
  (with advert sending in `SWM-7`) so a restart does not reuse numbers.
- Turning the swarm on records the choice only; nothing networks until `SWM-6` / `SWM-7`. The plan's
  `GET /v1/nexus/swarm/peers` route comes with discovery (`SWM-7`); `status` reports `peers: 0` until then.
- The kill switch is per process: a second running server reads the saved `enabled: false` on its next request
  but has no in-memory signal (one server per machine is the normal setup).
- With scope `All`, any authenticated stranger can see prompts they help compute and can return wrong results;
  spot checks against a local run are planned in `SWM-11`.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `no valid answer before the deadline` for every server | UDP blocked (proxy-only network, firewall) | Allow outbound UDP to the listed ports, or wait for the relay (`SWM-12`) |
| `STUN server address is not public` | A LAN / loopback server without lab mode | Use a public server; lab mode is for tests only |
| `STUN server reported a non-public address` | Server lying or a LAN STUN server | Remove that server from the list |
| `advert-replayed` | The same or an older counter from that key | Increase the counter on every new advert |
| `advert-bad-time` / `advert-expired` | Clock skew over 60 s or validity over 600 s | Fix the clock; keep validity ≤ 600 s |
| `swarm-key-malformed` | Key file damaged | Restore it from backup; deleting it creates a new identity (peers must re-trust it) |
| `turning the swarm on needs "accept_consent"` (422) or `consent not given` | Consent missing or for an older text | Read `swarm consent`, then `swarm enable --accept` or POST `{"enabled": true, "accept_consent": 1}` |
| `swarm settings: ...` error, swarm reported `off` | `swarm.json` invalid (unknown key, bad host:port, bad node id) | Fix the named rule; see [`configuration/swarm-json.md`](../configuration/swarm-json.md) |
| 401 on POST routes | Missing or wrong management token | Send `Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN` |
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
- [`2026-12-01_070406Z_swarm_b25a362`](../../HistoryTest/runs/2026-12-01_070406Z_swarm_b25a362/RUN.md): `SWM-3` / `SWM-15`: 33 of 33 tests (27 unit, 6 loopback), clippy
  clean: key handling, canonical JSON, envelope tampering, foreign-domain signatures refused, advert rules, replay
  book, capability switches and scopes.
- [`2026-12-01_071242Z_swarm_b25a362`](../../HistoryTest/runs/2026-12-01_071242Z_swarm_b25a362/RUN.md): `fuzz_swarm_advert`, 300 s, 3,472,450 inputs, no crash.
- [`2026-12-01_072635Z_swarm_d009259`](../../HistoryTest/runs/2026-12-01_072635Z_swarm_d009259/RUN.md): `SWM-4`: 38 of 38 `nexus-swarm` tests and the runtime GGUF manifest
  test (copy = same swarm id, one flipped byte = different id), clippy clean.
- [`2026-12-01_073523Z_swarm_d009259`](../../HistoryTest/runs/2026-12-01_073523Z_swarm_d009259/RUN.md): `fuzz_swarm_manifest`, 300 s, 19,111,974 inputs, no crash or failed
  property.
