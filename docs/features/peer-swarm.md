# Automatic peering and model slice swarms (`nexus-swarm`)

Plan, decisions and the full task list: [`docs/roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md)
(`SWM-*`). This page describes what is **built** so far and is updated with each task.

## 1. Overview

After you accept the consent text, a NEXUS node finds other nodes and can download a model from them in verified
slices. Everything this computer gives to others has a switch of its own, and all of them start off: uploading model
slices (`seed`, off by default since 2026-12-26), sharing updates and profiles, and running sliced inference and sliced
training for peers. All of it runs on NEXUS's **own** network stack, separate from the P2P-AI network: its own STUN
client and server, its own rendezvous and relays, its own keys and signing domain.

`nexus-runtime serve` runs the swarm through one manager (`SWM-9`, below). It starts only after consent; before that
the swarm sends nothing and listens for nothing. **Two computers behind two home routers probably need a relay**,
and no test between two separate computers is archived yet (section 6).

Built first (`SWM-1`): the crate `crates/nexus-swarm` with NEXUS's STUN stack.

- `stun`: RFC 8489 Binding codec (XOR-MAPPED-ADDRESS, MAPPED-ADDRESS, ERROR-CODE, SOFTWARE, FINGERPRINT).
- `client`: learns this node's public address and port; classifies the NAT mapping from two servers.
- `responder`: answers Binding requests for peers or as a public NEXUS STUN server (`SWM-2` wraps it in a binary).
- `addr`: public / reserved address rules used everywhere in the swarm.
- `servers`: the default NEXUS STUN list ([`docs/files/nexus-stun-servers.md`](../files/nexus-stun-servers.md)).

Built in `SWM-3` / `SWM-15`: node identity and signed adverts.

- `identity`: one Ed25519 swarm key per installation (`swarm/identity.pk8` next to the settings file, so usually
  `<config>/nexus/swarm/identity.pk8`); node id = hex of the public key. A NEXUS Desktop copy started with
  `--nexus-data-dir=<folder>` is an installation of its own since 2026-12-22 (`SWM-20`): its settings, consent, node key,
  packages and hub settings are in `<folder>/peer-swarm`
  ([commands/claude-rust.md](../commands/claude-rust.md#a-copy-with-its-own-data-folder)).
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

Built in `SWM-6`: peer sessions.

- `nexus_swarm::transport`: QUIC with TLS 1.3 (quinn + rustls, ring provider) on the socket the STUN client used.
  Both ends authenticate with their swarm node keys as raw public keys (RFC 7250; no certificates, no authority): the
  dialer pins the key from the peer's signed advert, the listener learns the caller's node id from the handshake and
  can be limited to trusted peers. Request / response messages on bidirectional streams. `punch_connect` races dials
  to every candidate address of a peer; when both peers do it at once, each side's packets open its own NAT. **The
  manager does not do that yet:** only the side that fetches or asks for a stage dials, and nothing tells the other
  side to dial back (section 6).
- `nexus_swarm::frame`: every message is compressed on its own (DEFLATE, only when smaller), then encrypted by the
  session (`SWM-D11`); inflating is capped at the declared size.

Built in `SWM-8`: slice exchange.

- `nexus_swarm::exchange`: the `manifest / have / chunk` requests over a session; `SliceServer` shares complete or
  partly downloaded models (switches checked on every request, upload capped by `max_upload_kbps`); `Download`
  fetches the missing slices rarest first from several peers at once, each slice from one peer, hashed as it arrives,
  into a private `.nexus-swarm-partial/<swarm id>/` folder; progress survives restarts; when every slice is held, each
  file is hashed in full and only then moved to its final name (never overwriting). A peer whose slice does not match
  is banned for the run and its slices go to other peers. `fetch_manifest` accepts a peer's manifest only if it
  hashes to the swarm id the user asked for.

Built in `SWM-7`: discovery.

- `nexus_swarm::discovery`: LAN discovery over multicast (`239.255.78.83:37478`, TTL 1): while the swarm is on, the
  node listens (unless `lan_listen` is off) and announces a signed advert every 30 s; a `PeerTable` of verified adverts
  (signature, time window, replay per node, capped); a `Directory` that answers `lookup` (peer exchange, any node)
  and, on a rendezvous, `register` (a node may register only its own advert; the answer reports the address the
  rendezvous saw, a public-address hint); `SeqCounter` keeps advert numbers increasing across restarts;
  `serve_node_session` routes one session's requests to the slice server and the directory.

Built in `SWM-9`: the manager in the runtime.

- `nexus_swarm::manager::SwarmManager` starts the transport, the slice exchange and the discovery, and
  `nexus_runtime::swarm_node` runs it inside `nexus-runtime serve` while the swarm is on. See "Swarm manager" in
  section 2. Relay, stages, blob topics and split training, which came later, are described there too.

## 2. How it works

```mermaid
sequenceDiagram
  participant N as NEXUS node (one UDP socket)
  participant S as STUN server (NEXUS list)
  N->>S: Binding request (CSPRNG txid, SOFTWARE nexus-swarm/1, FINGERPRINT)
  S-->>N: Binding success (XOR-MAPPED-ADDRESS = address S saw)
  Note over N: accept only from S, same txid, public address
  N->>S: second server on another IP
  Note over N: same mapping = punchable, different = needs relay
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
grants nothing.

**Fit facts (`RTM-19`, opt-in).** `advert::build_full(..., fit)` adds an optional `fit` key: the SHA-256 of the node's
signed machine fit card ([fit cards](../files/fit-cards.md)), its measured bandwidth (MB/s), RAM (GiB) and its
measured median decode speed per listed swarm (milli tok/s). `fit_route::rank(adverts, swarm, Heavy|Light, floor)`
orders the nodes offering a swarm: heavy jobs to the fastest measured node, light jobs to the node whose speed costs
the least bandwidth (big nodes stay free); measured nodes below the floor next; nodes without fit facts last, never
dropped. Older readers refuse unknown keys, so like `work` it is only sent when turned on; since 2026-12-12 `manager.rs`
sends it when the setting `advert_fit` is on: it reads `<swarm state dir>/fit-summary.json` once at start (the same
JSON shape as the advert key, at most 64 KiB, exact keys and ranges; a bad file only leaves the key out) and drops
rows for swarms the advert does not list ([run](../../HistoryTest/runs/2026-12-12_123252Z_swarm-fitroute_fee4345/RUN.md)). The P2P-AI gateway side is a separate row. `All` scope lets any authenticated peer use the node for inference or training (owner decision
2026-12-01, `SWM-D7`); they can see the prompts or data they compute on.

### Sessions (`SWM-6`)

This is what the transport does when **both** nodes call `punch_connect` towards each other. It is tested on one
computer through simulated routers. The manager calls it only on the side that wants something, so in real use the
step "B to A" does not happen today.

```mermaid
sequenceDiagram
  participant A as Node A (behind NAT)
  participant NA as NAT A
  participant NB as NAT B
  participant B as Node B (behind NAT)
  Note over A,B: both learned candidates from adverts (STUN address, LAN address)
  A->>NA: QUIC Initial to B's candidates (opens NAT A for B)
  NA->>NB: dropped by NAT B (B has not sent yet)
  B->>NB: QUIC Initial to A's candidates (opens NAT B for A)
  NB->>NA: passes NAT A (A sent first)
  A-->>B: A retransmits, now passes NAT B
  Note over A,B: TLS 1.3, raw Ed25519 keys both ways, ALPN nexus-swarm/1
  A->>B: request = frame(DEFLATE if smaller) inside AEAD
  B-->>A: answer frame
```

### Slices and swarm ids

```mermaid
flowchart LR
  F[model files] --> P[big_model::plan_slices] --> M[manifest::build: tensor slices + meta gaps, SHA-256 each]
  M --> D[digest] --> S["swarm id = H(domain, model id, digest)"]
  R[slice bytes from a peer] --> V[verify_slice: length + SHA-256] -->|ok| W[write into the file ranges]
```

### Discovery (`SWM-7`)

```mermaid
flowchart LR
  subgraph LAN
    A[node A] -- "signed advert, multicast TTL 1 (after consent)" --> B[node B: swarm on, lan_listen on]
  end
  A -- register own advert --> R[rendezvous: Directory, rendezvous on]
  C[node C] -- "lookup(swarm)" --> R
  R -- "signed adverts + observed addresses" --> C
  C -- "verify each advert, then punch_connect" --> A
  C -- "lookup(swarm) (peer exchange)" --> B
```

| Port / address | Protocol | Direction | Purpose |
|---|---|---|---|
| `239.255.78.83:37478` | UDP multicast, TTL 1 | LAN only | Advert listen and announce, both only while the swarm is on |
| `swarm.json` `port` (0 = any) | UDP (QUIC) | in and out | Sessions, slices, directory; same socket as STUN |
| `swarm.json` `rendezvous` entries | UDP (QUIC) | out | Register and look up |

### Slice exchange (`SWM-8`)

```mermaid
flowchart LR
  ID[swarm id the user chose] --> FM[fetch_manifest from any peer] -->|digest matches id| M[manifest]
  M --> H[have from each peer] --> RF[rarest first queue]
  RF --> W1[worker: peer A] & W2[worker: peer B]
  W1 -->|chunks of 1 MiB, hash as they arrive| P[partial folder]
  P -->|slice hash = manifest| OK[held, progress saved]
  P -->|mismatch| BAN[ban that peer, requeue slice]
  OK -->|all held| F[hash each file in full] -->|match| MV[hard link to final name, no overwrite]
```

A download asks for chunks of 1 MiB. A node that serves slices refuses requests for more than 4 MiB at once
(`CHUNK_BYTES`).

### Swarm manager (`SWM-9`)

`nexus_swarm::manager::SwarmManager` runs everything above as one service; `nexus-runtime serve` owns one
(`swarm_node.rs`) and reconciles it with `swarm.json` every minute and after every settings change.

```mermaid
flowchart TB
  S[swarm.json: enabled + consent, kill released, NEXUS_SWARM_NETWORK not 0] --> ST[start: one UDP socket]
  ST --> STUN[STUN on that socket: public address] --> EP[QUIC endpoint, LAN dials only if lan_listen]
  EP --> ACC[accept: slices + directory, banned peers refused]
  EP --> LAN[LAN listen + announce every 30 s]
  EP --> RV[rendezvous: register + look up joined swarms]
  MD[models folder: *.gguf] -->|seed or shared compute on: manifest, cached by path/size/mtime| SH[join swarm]
  F[POST /v1/nexus/swarm/fetch] --> LK[look up swarm at rendezvous] --> DL[dial up to 8 offering peers, Download within disk room]
  DL -->|complete, seed on| SH
  K[kill switch] -->|abort tasks, close endpoint, drop manager| X[stopped]
```

- Joins the swarm of every GGUF model directly in the models folder (split sets by their first file) when `seed`,
  shared inference or shared training is on. With `seed` off it offers only the compute you turned on, and its slice
  server refuses every request for slices. The manifest uses the `SWM-4` builder with one swarm-wide slice size
  (`SWARM_SLICE_BYTES`, 64 MiB), so every node holding the same files derives the same swarm id. Manifests are cached
  in `swarm/manifests/`.
- Restarts the manager when a switch or the list of trusted peers changes, so a switch that is turned off stops
  working at once (since 2026-12-26; before that, uploading went on until the swarm was started again).
- Leaves the swarm of a model whose file is gone (checked on every rescan).
- Peers heard on the LAN may be dialed on private addresses; peers learned from a rendezvous or another peer only on
  public ones.
- Each rendezvous entry pins the rendezvous's key: `<node id>@host:port`.
- A peer that sends a bad slice gets a strike per run; at three strikes it is refused for the life of the manager.
- `max_disk_mb` covers every model the manager downloads in a run, not just one.

### NEXUS server: `nexus-stuns` (`SWM-2`)

`nexus-stuns serve` runs the same `responder` the library uses, in public mode, with its rate limits. With
`--rendezvous-listen` it also runs a rendezvous directory: a QUIC endpoint whose `Directory` accepts registrations of
each node's own advert and answers lookups. Its startup line prints the pin users put in `swarm.json`
(`<node id>@host:port`). `nexus-stuns list sign / verify` handles the signed server list
([`files/nexus-stun-servers.md`](../files/nexus-stun-servers.md)). The image
([`deploy/nexus-stuns/Containerfile`](../../deploy/nexus-stuns/Containerfile)) is UBI 9 micro with a static
binary, UID 10001, a read-only root and only UDP 3478 exposed. Command page:
[`commands/nexus-stuns.md`](../commands/nexus-stuns.md).

### Relay for peers that cannot connect directly (`SWM-12`)

When a direct dial fails, two nodes meet at a NEXUS relay. That is probably the normal case for two computers behind
two home routers, because only one side dials today (section 6), and always the case with symmetric NATs on both sides.
The relay is `nexus-stuns serve --relay-listen`, or `relay::RelayServer` in code. Each node keeps a QUIC session to the relay,
pinned by the relay's key from `swarm.json` `relays`. The relay splices one stream from the caller to one stream
towards the callee and only copies bytes. The two nodes run **their own TLS 1.3 handshake inside that stream**, with
the same pinned Ed25519 node keys as a direct session (ALPN `nexus-swarm-relayed/1`), so the relay sees ciphertext
only and cannot pretend to be either side.

```mermaid
sequenceDiagram
  participant A as node A (caller)
  participant R as NEXUS relay
  participant B as node B (callee)
  B->>R: QUIC (B proves its key) + LISTEN
  A->>R: QUIC (A proves its key) + CONNECT(B's key)
  R->>B: new stream: INCOMING(A's key, a hint only)
  B-->>R: OK (or REFUSED in trusted-only mode)
  R-->>A: OK, then copy bytes both ways (quotas)
  A->>B: TLS 1.3 inside the stream: A pins B's key, B requires A's key
  A->>B: request / answer records (compressed frames, encrypted end to end)
```

- Inside a relayed session, requests and answers are records (`kind`, `id`, `length`, one compressed frame), so up to
  32 requests can be in flight each way, like the 32 QUIC streams of a direct session. `Session` hides the
  difference: slices, the directory and topics work unchanged (`Session::is_relayed` tells them apart).
- The manager registers at the first pinned relay that answers, serves relayed callers exactly like direct ones
  (same caller policy and ban list), and calls a peer through its relay when every direct dial fails. Status shows
  `relay_connected`.
- Relay quotas (defaults): 10,000 listeners, 1,000 splices at once, 8 per node, 1 GiB per splice, 2 MiB/s per node,
  120 s idle. `nexus-stuns` flags set them.
- The relay learns who talks to whom and how much (not what). A relayed session shows the relay's address as the
  remote address; the peer's own address is not learned.

### Inference stages across peers (`SWM-11`)

A requesting node keeps the model's embedding, output head, sampler and session, and sends the residual stream of
its tokens to a peer that runs a contiguous layer range of the same model (a stage). The peer keeps that stage's KV
cache for the sequence, so each call carries only new positions.

```mermaid
sequenceDiagram
  participant A as Requesting node (embedding, head, sampler, session)
  participant B as Stage peer (layers k..L)
  A->>B: open(swarm id, k..L, width)  [scope checked]
  B-->>A: stage id (CSPRNG)
  loop prompt chunk, each new token, an injected delta
    A->>A: embed + layers 0..k
    A->>B: run(positions, residuals)
    B-->>A: residuals after layer L-1
    A->>A: head + greedy sample
  end
  A->>B: close
```

- Wire format and limits: `nexus_swarm::stage` (types 40/41/42; 512 positions per call, width up to 16,384, 4 open
  stages per peer, 32 in total, idle stages dropped after 10 minutes).
- Runtime: `swarm_stage::EngineStageBackend` (stages of shared models, loaded on first use, one at a time) and
  `swarm_stage::StagedGeneration` (local ranges + remote stages; `generate_greedy`, or `generate` with the runtime sampler). `SwarmManager::open_stage` finds a peer
  advertising `run.cube.stage` for the swarm id (LAN, rendezvous; direct, then relay).
- Mid-answer injection (`MPI`): the injected tokens are fed through the same stages at the next step boundary, where
  `GenSession::inject_tokens` puts them; peers only see more positions.
- Served only while `swarm.inference.enabled` is on; scope `trusted` (default) or `all` per request.
- Batched rows: the positions of one call (a prompt chunk or an injection) run through `forward_batch_layers` in chunks of 128 on both sides when the model supports the batched path and fits in RAM (`swarm_stage::run_rows`), bit-identical to one row at a time; a 225-token prompt split across two nodes prefills in 2.7 s instead of 6.9 s on real Qwen3-0.6B. Positions at or past the context length are refused, so a stage's KV cache never grows past one context.
- Load re-placement and many sessions (`SWM-16` step 2): with `StagedGeneration::set_slow_limit` (the routes use 2 s), a peer whose one-token decode step is slower than the limit three times in a row has its stage moved to another peer (inputs replayed, same tokens; the slow peer is not asked again; with no other peer it keeps the stage). Moves and failovers share the limit of 4 per generation; answers report `migrations`. Up to 4 staged generations run at once on a node (`MAX_STAGED_RUNS`), each with its own stage and KV state on the peers (a peer caps its own open stages at 4, 32 in total). In the cloud lab three sessions sharing one stage peer gave 1.8 to 3 times the tokens per second of one session (one CPU host; numbers show sharing, not extra hardware).
- `POST /v1/nexus/swarm/chat/completions` (management token) takes an OpenAI Chat Completions body and answers `chat.completion` JSON or `chat.completion.chunk` server-sent events, so OpenAI clients can use a peer split unchanged (`swarm_chat.rs`): stop strings (held back while undecided when streaming), `n` = 1 only, and tools, response formats and logprobs refused rather than ignored. End to end with two real `serve` nodes through the relay, the answer equals the local chat route at temperature 0 (`tests/real/runtime/swarm_chat_e2e.sh`). `nexus-proxy` serves the same route (`crates/nexus-proxy/src/routes/swarm.rs`): it forwards to its runtime upstream behind its own management gate (Origin check, `NEXUS_MANAGEMENT_TOKEN`), sends `NEXUS_RUNTIME_MANAGEMENT_TOKEN` (else `NEXUS_MANAGEMENT_TOKEN`) to the runtime, caps bodies at 1 MiB and answers 404 `swarm_off` with no runtime upstream; through the proxy the answer and stream equal the direct split (run `HistoryTest/runs/2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8`). The Swarm & Graph editor drives the same split: a router node (model file) -> cluster node -> 1 to 4 peer-stage nodes compiles to a split run (`compileSwarmRun`, `claude-ui/src/lib/swarmGraph.ts`) that "Run graph" sends through the confirmed `swarmGenerate` call; peer nodes hold no addresses, so an imported graph cannot pick hosts (run `HistoryTest/runs/2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2`).
- Failover when a peer leaves (`SWM-16` first step): with `StagedGeneration::set_reopen` (the generate route turns it on), the inputs each peer stage has run are kept (up to 256 MiB per generation). When a stage call fails, the same layer range is opened on another peer offering it (with the same gate; peers that failed in this generation are never dialed again, `open_stage_excluding`), the kept inputs are replayed so the new peer rebuilds the same KV cache, and the failed call runs there. At most 2 replacement peers per failure and 4 failovers per generation; the tokens equal an uninterrupted run (greedy, sampled and with an injection). Past the cache cap, or with no other peer, the run fails as before. The route's answer counts `failovers`.
- `POST /v1/nexus/swarm/generate` (management token) runs a shared model with its layers split between this node and up to four peer stages (up to 256 tokens; a plain prompt or chat messages through the model's template; greedy, or sampled with temperature / top-k / top-p and a seed, giving the same tokens as a local session with the same settings); see `docs/commands/swarm.md`.

### Blob topics for training updates (`SWM-14`, transport half)

Signed `.nxu` / `.nxz` updates travel on a topic per base model: `topic_id(base) = SHA-256("NEXUS-SWARM-V1\nnxu-topic\n"
|| base)`. A node holding updates advertises the topic with `share.nxu`; a subscriber pulls.

```mermaid
sequenceDiagram
  participant T as trainer (network-training)
  participant A as manager A
  participant B as manager B
  participant U as B's training inbox
  T->>A: publish_blob(base, .nxz bytes)
  A-->>B: advert: topic, share.nxu (LAN / rendezvous)
  B->>A: have(topic)
  A->>B: [sha256, size] x <=256
  B->>A: get(topic, sha, offset, <=4 MiB) ...
  B->>B: SHA-256 of whole blob = have entry?
  B->>U: ReceivedBlob { sha256, from_node, bytes }
  U-->>B: report_bad_blob(from_node) if the update fails its checks
```

- API: `SwarmManager::publish_blob`, `subscribe_blobs` (a `tokio` channel of `topic::ReceivedBlob`),
  `report_bad_blob`; wire helpers in `nexus_swarm::topic` (`have_list`, `get_blob`, `TopicServer`).
- Request types 32 (`have`) and 33 (`get`) on the same sessions as slices; blobs at most 256 MiB (`MAX_BLOB_BYTES`),
  256 per topic, 1 GiB held in all; one upload cap for slices and blobs.
- The swarm checks only the hash. Signature, base model, one-update-per-signer and aggregation are the training side
  (`NT-*`), which also decides when to report a peer.


Training updates also travel between nodes that cannot reach each other directly: they find each other at the rendezvous and the blobs go through the relay as ciphertext (`relay_lab::training_updates_travel_through_the_relay`, SWM-14 / NT-08 relay half).

### Shared `.nxn` profiles (`SWM-17`)

Signed Neuro-Synaptic profiles (`.nxn`, `docs/features/` NNS pages) travel on a second topic per base model,
`profile_topic_id(base) = SHA-256("NEXUS-SWARM-V1\nnxn-topic\n" || base)`, with the same `have` / `get` requests as
updates. The topic kind (`topic::TopicKind::Nxn`) decides the switch (`share.nxn`, off by default, separate from
`share.nxu`) and the size cap (4 MiB, `MAX_PROFILE_BYTES`, the `.nxn` file cap).

```mermaid
sequenceDiagram
  participant A as node A (has a profile)
  participant B as node B (base loaded)
  participant V as B: swarm_profile::verify_received
  A-->>B: advert: profile topic, share.nxn
  B->>A: have(topic) / get(...) (A checks share.nxn, scope, consent, kill)
  B->>B: SHA-256 of the blob, size <= 4 MiB
  B->>V: ReceivedBlob
  V->>V: nxn::parse_and_verify(bytes, loaded base digest, trusted key ids)
  V-->>B: profile (suggests only, NNS-D3) or refusal + strike on the sender
```

- API: `SwarmManager::publish_profile(base, bytes)`, `subscribe_profiles(base)`; runtime
  `nexus_runtime::swarm_profile::{verify_received, accept_profile}`.
- A peer allowed neither topic kind gets "denied" for every topic, never "unknown topic", so it cannot probe which
  profiles a node holds.
- Gated stages: a stage open may carry the requesting node's activation gate (`sffn=`, `sdown=`, `pred=`, `keep=`,
  `tau=` or `off`; `RemoteStage::open_gated`, `SwarmManager::open_stage_gated`, route field `gate`). The peer runs it
  on that stage's own state only (the shared engine's gate is unchanged) and the requesting node runs it on its local
  layers (`StagedGeneration::set_gate`), so a split run gives the tokens of one node with that gate on (checked on
  real Qwen3-0.6B with `sffn=0.75` and `pred=0.5`). Measurement and research modes are refused.
- Profile gates on peers: `profile=<first 16 hex of the profile id>` names a calibrated `.nxn` gate profile, where the
  id is the SHA-256 of the `.nxn` bytes. A stage peer runs it only when it holds that verified profile for the
  model, either the model's own `.nxn` that the operator turned on with `NEXUS_NNS_NXN` (`install_autoloaded_profile`)
  or one received on a `share.nxn` topic and verified (`swarm_profile::offer_to_stages`). It is kept per stage
  state (`InferenceState` gate profile), so other users of the engine are not affected. A peer without it refuses
  with `slice-not-held` before loading anything; a bare `profile` is refused because it would mean whatever profile the
  peer happens to have. On real Qwen3-0.6B a profile-gated split gives the tokens of one node running the same
  profile, which differ from the dense answer.
- Not done: asking only the peers whose slices the gate picks. With layer-range stages every token needs every stage;
  that saving needs expert-sharded stages for MoE models (a later step).

### LoRA training split across peers (`SWM-19`)

A training stage is a stage opened with the gate setting `train` (request type 43, `TYPE_STAGE_TRAIN`). The requesting
node keeps the embedding, the output head, the loss and layers `0..k`; the peer trains the LoRA adapters of its own
layer range `k..L` on the residuals it is sent and sends back the gradient at its input.

```mermaid
sequenceDiagram
  participant A as Requesting node (embedding, head, loss, layers 0..k)
  participant B as Training stage peer (layers k..L)
  A->>B: open(swarm id, k..L, width, "train")  [training switch + scope checked]
  A->>B: config(rank, alpha, lr, weight decay, seed, roles)
  loop each step
    loop each example
      A->>A: embed + layers 0..k
      A->>B: forward(example, rows)
      B-->>A: residuals after layer L-1
      A->>A: head, loss, gradient at the top
      A->>B: backward(example, gradient)
      B-->>A: gradient at layer k
      A->>A: backward through layers 0..k
    end
    A->>B: apply  (AdamW on the peer's adapters)
    A->>A: apply  (AdamW on the local adapters)
  end
  A->>B: save  (peer keeps its slice's adapters for its owner to sign as .nxu)
```

- Wire format (`nexus_swarm::stage::TrainOp`): `config` (rank 1..64, alpha, learning rate, weight decay, seed, role
  bits), `forward` / `backward` (example index below 64, positions, `positions x width` finite f32), `apply`, `save`.
  Every field is range-checked by the swarm layer before the runtime sees it.
- Runtime: `LoraTrainer::split_embed`, `split_forward`, `split_head`, `split_backward`, `split_apply` and
  `adapter_tensors_for` cut the trainer's swept backward pass at range boundaries; each training stage runs its own
  `LoraTrainer` on a worker thread (resident when the model fits the RAM budget, else swept one layer at a time).
  `EngineStageBackend::trained_adapters(swarm)` hands the saved slice to the node owner, who signs it as a `.nxu`
  (`nxu::build_update`) and shares it on the update topic (`SWM-14`).
- Same math as one node: with the same seed and settings the split loss equals `LoraTrainer::step` on one node and
  the peer's adapters equal the one-node adapters of its layers (difference 0 on the synthetic lab model at cut 1 of 2
  and at cut 0, the peer training every layer; on real Qwen2.5-0.5B split 12/24 the loss fell from 1.333 to 0.447 in
  three steps, the same as one node, with adapter difference 0). On real Qwen3-0.6B split 14/28 the loss fell from 1.487 to
  0.306 in three steps, also the same as one node.
- Served only while `swarm.training.enabled` is on (capability `train.lora.slice`, scope `trusted` or `all`), checked
  separately from inference: a peer with only inference sharing refuses a training stage with `denied`. A training
  stage takes only training requests and an inference stage none (`CWE-664`).
- Several trainers of one slice (PRC-37, 2026-12-12): `swarm_train_agg::aggregate_slice(trainers, alpha, method)`
  combines the adapters of three or more trainers of the same layer range target by target with the network-training
  robust aggregator (`aggregate.rs`): every target is clipped to the round's median norm, then combined by trimmed
  mean, median or Multi-Krum on the effective delta `(alpha/r) B A`, and re-factored to the trainers' rank so it
  loads like one trainer's adapter. One input per signer key; all trainers must name the same range, rank and alpha;
  every tensor is checked (complete `lora_A` / `lora_B` pairs, shapes, byte length, finite values) before any math.
  In the lab four honest trainers and one poisoned trainer (its `lora_B` times -60): the poisoned one is clipped
  (Multi-Krum drops it), and the combined adapter lowers the loss from 4.88 to 3.86 (Multi-Krum), 4.00 (median) or
  4.02 (trimmed mean); the poisoned adapter alone gives 5.39. The held-out keep gate (`NT-*`) still decides whether a
  combined adapter is kept.
- Not done yet: training expert slices of MoE models, and data-parallel batches spread over several requesting
  nodes. The rank-r re-factoring of a combined round loses detail (relative error 0.38 to 0.54 in the lab), as in
  `NT-04`.

### Ring scheduler for many sessions (`SWM-16`, PRC-33)

Many split runs on the same stage peers take turns tile by tile instead of each holding a peer for a whole pass:

- `nexus_swarm::ring::RingScheduler::new(window, tile_rows)`: one FIFO slot set per peer (`window` 1..=8 tiles in
  flight, default use 1) and tiles of at most `tile_rows` rows (1..=512). `StagedGeneration::set_ring(ring.session())`
  makes a generation cut its prompt into tiles of that size and wait its turn on each peer. A session has at most one
  tile waiting per peer, and tokio's semaphore is first come first served, so waiting sessions are served in turn.
- On the split routes the node-wide ring is opt-in: `NEXUS_SWARM_RING=1` (tile size `NEXUS_SWARM_RING_TILE`, default
  64). Answers then carry `ring` statistics (tiles, rows, busy time and sessions per peer, most peers busy at once).
- Same tokens: stage rows give the same bits batched or one by one, so tiling does not change any token.
- Lab: two stage peers (each run takes 15 ms), four sessions: every peer served all four, both peers were busy at the
  same time, 46.4 tokens/s in total vs 23.2 tokens/s for one session alone (2.0x).

### Expert-sharded MoE stages (`SWM-17`, PRC-35)

For sparse MoE models the routed experts can live on peers while this node keeps attention, the router, the shared
expert and the weighting:

- Wire: on an open inference stage, request type 44 `[VERSION, 44, id u64, layer u32, k u8, k x expert u16, dim x
  f32]` asks for the unweighted outputs of `k` (1..=16) distinct experts of one MoE layer (inside the stage's range)
  for one normed row; the answer is `k x dim` finite f32. Expert calls carry no position and touch no KV cache.
- Engine: `ExpertOffload` (`owns`, `run`) on an inference state; inside a sparse MoE layer the selected experts the
  offload owns are sent to their peers (one call per peer, in parallel) and every expert's output is added in routing
  order, so the sum is bit-identical to one node. `moe_expert_outputs` is the serving side (same per-expert code).
  Gemma 4's combined dense + expert block is not sharded; a generation with its own activation gate refuses an offload.
- Driver: `swarm_experts::shard_experts(engine, peers, keep_local)` spreads each layer's experts in contiguous blocks;
  `RemoteExperts::new(engine, [(stage, pairs)])` checks the placement (each expert once, inside its stage's range,
  only experts the model has); `StagedGeneration::set_expert_offload`.
- Only the peers the router needs are asked: synthetic DeepSeek-V2 shape (8 experts, top 2) on 4 peers asked 1.81
  peers per layer step on average, never more than 2; Llama-style packed MoE (3 experts, top 2) on 3 peers asked 2.
  Tokens equal one node in every case, also with a local share of the experts.

### Content gate on the requesting node (`SWM-18` first step)

The split routes (`/v1/nexus/swarm/generate` and `/v1/nexus/swarm/chat/completions`) now run the same content gate as
the local chat routes, on the requesting node:

- The prompt (or every chat message) is checked before any peer is dialed, so a refused prompt never leaves the node
  as residuals; the answer is `403` with the rule name (`ms-child-safety-block` for the locked rule).
- The whole answer is checked before it is returned. Streaming chat releases only text its stream gate has checked
  (in windows, `media_stream_gate`), sends the held-back rest only after the final check, and ends with
  `finish_reason: content_filter` on a block.
- The locked child-safety rule cannot be switched off by the node or by any peer, and a missing or failing classifier
  is a refusal (fail closed).
- Not done yet: generator stages for large media models (pictures, audio, video) across peers, and mid-run media
  edits (`media_inject.rs`) applied through stages.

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

| Separate swarm key; owner-only folder and file (0700 / 0600; on Windows an owner-only access list, set before the first key byte is written, `SWM-20`); atomic create; never replaced or printed | `identity`, `nexus_pq_sign::key_file` | CWE-732, CWE-532; NIST SC-12; SP 800-57 5.2 |
| A settings folder outside the usual place is made owner-only when it is new; consent and identity belong to one settings folder and are never taken over from another (`SWM-SR-11`) | `nexus-runtime` `swarm_api::prepare_settings_folder`, the desktop's launch plan | CWE-732, CWE-668; NIST AC-3 |
| Domain-separated signatures (`NEXUS-SWARM-V1`, type, node id); P2P-AI and `.nxu` signatures cannot verify | `envelope` | CWE-347; `SWM-D2`, `SWM-SR-5` |
| Canonical JSON (sorted keys, integers only, ASCII, depth / item caps), verified over the parsed value | `envelope` | CWE-347, CWE-436, CWE-400 |
| Exact key sets, closed capability names, count caps, network must be `nexus-swarm/1` | `envelope`, `advert`, `capability` | CWE-20; `SWM-D1` |
| Validity ≤ 600 s, 60 s skew, increasing counter per key, capped book | `advert` | CWE-294, CWE-400 |
| Fit facts: exact keys, 64-hex ids, ranges (bandwidth <= 10 TB/s, RAM <= 1 PiB, decode <= 1M tok/s), rows only for listed swarms, no duplicates; checked before sending too; ranking only prefers, never excludes | `fit_route`, `advert` | CWE-20, CWE-400, CWE-345 |
| Content addressing: slice SHA-256 from the user's own files, checked before a slice leaves quarantine; swarm id bound to model identity and manifest | `manifest`, `swarm_manifest` | CWE-345, CWE-494; `SWM-SR-6`, `SWM-D4` |
| Manifest decode: caps checked against remaining bytes before allocation, ranges in bounds, ranges tile every file (no gap, no overlap), exact length, one encoding | `manifest::decode` | CWE-20, CWE-400, CWE-789, CWE-190 |
| Deny by default; re-check on each request; `Trusted` / `All` scope; OGEC needs the local gate | `capability` | NIST AC-3; `SWM-D7`, `SWM-SR-7` |
| Everything off until the current consent version is accepted; strict settings file (size cap, regular file, unknown keys refused, validated lists); broken file = off | `settings` | CISA Secure by Design; NIST CM-7, AC-8; CWE-20, CWE-1188 |
| Kill switch: in-process stop first, then saved off (stop holds even if the write fails) | `settings::kill`, `swarm_api::kill_now` | NIST SC-24 (fail secure), `SWM-SR-7` |
| Changes need the management token; only listed switches change over HTTP (no trusted peers, STUN list or limits); unknown keys refused | `server.rs` guard, `swarm_api::SettingsChange` | NIST AC-3, CWE-306, CWE-915 |
| Every consent, switch, trust and kill change is a security event (no free text) | `swarm_api::record_events` | NIST AU-2, AU-3; `SWM-SR-10` |
| HTTP views carry no file paths or key material | `swarm_api` | CWE-200 |

| TLS 1.3 only (ring provider, AEAD suites), no 0-RTT data, ALPN `nexus-swarm/1` | `transport` | NIST SC-8, SC-13, SP 800-52r2; CWE-319, CWE-294 |
| Mutual authentication with Ed25519 raw public keys: exact SPKI parse, one key, no chain; dialer pins the advert's key, listener requires a key (optionally trusted only) | `transport::PeerVerifier` | NIST IA-3, SC-23; CWE-295, CWE-287; `SWM-SR-4`, `SWM-SR-9` |
| TLS signs through `NodeIdentity`; the private key is never copied into rustls | `transport::IdentityKey` | CWE-321; SP 800-57 |
| No endpoint without consent; kill switch closes the endpoint and all sessions | `transport::SwarmEndpoint::bind` | NIST SC-24; `SWM-SR-7` |
| Public addresses only outside lab mode; at most 8 punch candidates | `transport` | CWE-918, CWE-406; `SWM-SR-8` |
| QUIC Retry (address validation) before a handshake from an unproven source | `transport::accept` | CWE-406 |
| 32 streams per session, capped windows, idle timeout, message cap | `transport` | CWE-400, CWE-770 |
| Nothing runs before consent; listening, announcing, registering and directory answers stop under the kill switch | `manager`, `discovery` | NIST AC-3, CM-7; `SWM-D3`, `SWM-SR-7` |
| Adverts verified one by one wherever they come from (LAN, rendezvous, peers), replay-checked per node; directories are not trust anchors | `discovery::PeerTable`, `lookup` | CWE-345, CWE-294; `SWM-SR-5`, `SWM-SR-8` |
| A node may register only its own advert (session key = advert node) | `discovery::Directory` | CWE-290 |
| LAN packets only from non-public sources; TTL 1; size cap; per-source rate limit; capped table and answers | `discovery` | CWE-400, CWE-770; NIST SC-7; `SWM-SR-9` |
| Advert counter saved before use, above both the last value and the clock | `discovery::SeqCounter` | CWE-294 |
| Peer manifests accepted only if they hash to the chosen swarm id; slices hashed on arrival; every file hashed in full before it leaves the partial folder | `exchange` | CWE-345, CWE-494; `SWM-D4`, `SWM-SR-6` |
| One peer per slice, so a bad slice bans exactly that peer for the run | `exchange::Download::run` | `SWM-SR-6` |
| Peers send numbers only; slice / offset / length checked against the manifest with checked arithmetic before any file is opened; paths never come from the network | `exchange::slice_pieces`, `SliceServer::handle` | CWE-20, CWE-22, CWE-125, CWE-190 |
| `share.slices` authorized on every request; kill switch denies; upload token bucket | `SliceServer::handle` | NIST AC-3; CWE-770; `SWM-SR-7` |
| Private partial folder (0700), safe single-component file names, no overwrite (hard link), disk cap before space is reserved | `exchange::Download` | CWE-732, CWE-22, CWE-367, CWE-400 |
| Per-message DEFLATE, no shared dictionary, inflate capped at the declared size, payload must be smaller than the message | `frame` | CWE-409; `SWM-D11` |
| Manager starts only with consent, a released kill switch and `NEXUS_SWARM_NETWORK` not `0`; checks the kill switch again after STUN; the kill route drops it at once without waiting for a start in progress | `manager::SwarmManager::start`, `swarm_node::reconcile`, `stop_now` | NIST SC-24, CM-7; `SWM-D3`, `SWM-SR-7` |
| Private addresses dialed only for peers heard on the LAN; others public only | `manager`, `transport::punch_connect_lan` | CWE-918; `SWM-SR-8` |
| Pinned rendezvous/relay servers dialed at public addresses only; the operator-only `NEXUS_SWARM_PRIVATE_SERVERS=1` (INSECURE — DEV ONLY, SWM-13) also admits private LAN addresses for those pinned servers only, never loopback and never addresses from adverts; logged as `private-servers-on` | `manager::pinned_server_addr`, `transport::connect_server`, `swarm_node::private_servers_allowed` | CWE-918; NIST SC-7, AU-2 |
| Inference stages: `run.cube.stage` authorized per request with the current switches and scope; stage ids from the CSPRNG and bound to the opening peer; positions must grow; exact lengths with checked arithmetic, finite values only, both directions; caps on stages per peer/total, items, width; one audit event per untrusted peer under scope `all`; models loaded only from files the node already shares, one at a time | `stage::StageServer`, `stage::RemoteStage`, `swarm_stage` | NIST AC-3, AU-2; CWE-639, CWE-330, CWE-664, CWE-20, CWE-190, CWE-400; `SWM-D7`, `SWM-SR-7` |
| Rendezvous key pinned in settings (`<node id>@host:port`); unpinned entries refused | `settings::parse_rendezvous` | CWE-295; NIST IA-3 |
| Strikes for bad slices; three strikes = refused on accept and never dialed | `manager` | `SWM-SR-6`, `SWM-SR-9` |
| Cumulative disk cap across downloads; one fetch at a time; fetch body allow-listed (hex id, 1 to 16 plain names), management token | `manager::fetch`, `swarm_node::handle_fetch` | CWE-400, CWE-770, CWE-20, CWE-22, CWE-306 |
| Only GGUF files directly in the models folder are listed, only with `seed` or shared compute on; slices are uploaded only with `seed` on, which is off by default; status shows the public address as a port only and no paths | `swarm_node`, `exchange::SliceServer` | CWE-200; NIST AC-6, CM-7 |
| A changed switch or trusted-peers list restarts the manager, so access that is taken away ends at once | `swarm_node::reconcile` | NIST AC-3 |
| Start, stop and fetch results are security events with fixed text | `swarm_node::record` | NIST AU-2; CWE-117 |
| Blob topics: `share.nxu` (off by default) needed to publish, subscribe or answer, checked per request with scope, consent and kill | `topic::TopicServer::handle`, `manager` | NIST AC-3; `SWM-D3`, `SWM-SR-7` |
| Blob delivered only when the whole blob hashes to the have-list entry; exact chunk sizes; mismatch = strike | `topic::get_blob`, `manager::pull_round` | CWE-345, CWE-494; `SWM-SR-6` |
| Fixed-length requests, have-list capped at 256 entries and exact length, blob size checked before allocation, checked offsets, held bytes capped, bounded seen-set | `topic` | CWE-20, CWE-190, CWE-400, CWE-770 |
| Topic ids domain-separated from model swarm ids | `topic::topic_id` | CWE-347 (domain separation) |
| Profile topics: own domain, `share.nxn` switch per request, 4 MiB cap before allocation; no topic-existence answer to a peer allowed neither kind | `topic::TopicKind`, `TopicServer::handle`, `get_blob_capped` | NIST AC-3, CWE-200, CWE-400; `SWM-D3`, `SWM-SR-7` |
| Stage positions bounded by the model's context length and RoPE limit before compute; batched calls capped at 128 rows | `swarm_stage::run_rows` | CWE-400, CWE-20 |
| Split routes gate prompts before any peer is dialed and answers before they are shown (locked child-safety rule, fail closed; streamed text only after a window check) | `swarm_node::stage_generate_checked`, `swarm_chat::handle_chat`, `media_produce::gate_text`, `media_stream_gate::StreamGate` | UNX-D10, NIST SI-10, SC-24; CWE-636 |
| Training stages: `train.lora.slice` needs the training switch and scope (separate from inference); a training stage takes only training requests and an inference stage none; config ranges (rank 1..64, alpha (0, 1024], lr (0, 1], weight decay [0, 1], known role bits only), example index below 64, exact row lengths with checked arithmetic, finite values both ways; non-finite losses and gradients stop the step; one trainer per stage on its own thread, no shared mutable state | `stage::TrainOp::parse`, `StageServer::authorize`, `swarm_stage::train_worker`, `LoraTrainer::split_*` | NIST AC-3; CWE-664, CWE-20, CWE-190, CWE-754, CWE-400 |
| Gate settings on stage open: wire allow-list `[a-z0-9=.]{1,32}`, then the runtime parser and a stage allow-list (no `profile`, `ekeep`, `lpred`, calibration); applied to the stage's own state, never to the shared engine | `stage::gate_setting_ok`, `swarm_stage::stage_gate`, `InferenceState::set_gate` | CWE-20, NIST AC-3 |
| A received profile is used only after signature, trusted key and base digest pass; a refusal strikes the sender | `swarm_profile::verify_received` | CWE-345, CWE-347, NIST SI-7; `SWM-SR-6` |
| `nexus-stuns`: public mode by default (`--lab` is dev only), rate limits, bounded answers, counters-only logs, unknown flags refused, clean SIGTERM stop | `bin/nexus-stuns.rs`, `responder` | CWE-406, CWE-770, CWE-117, CWE-20; `SWM-SR-2` |
| Image: digest-pinned bases, UBI micro (no package manager and no download tool; `bash` and coreutils are in it), static binary, UID 10001, no capabilities, read-only root, one writable 0700 key volume | `deploy/nexus-stuns/Containerfile` | CIS Docker 4.1, 4.3, 5.3, 5.12; OpenShift restricted-v2; NIST AC-6, CM-7 |
| Relay sees ciphertext only: callers pin the callee's key in an inner TLS 1.3 handshake over the spliced stream, callees require the caller's key; the relay holds no session key | `relay::connect`, `relay::RelayListener` | NIST SC-8, SC-13, IA-3; CWE-300, CWE-319; `SWM-G4`, `SWM-SR-4` |
| The relay's claim of who is calling is only a hint; the callee checks the key from the inner handshake against its caller policy and bans | `relay::answer_call`, `manager::serve` | CWE-290 |
| A node registers at a relay only under the key its QUIC session proved; relay keys are pinned in `swarm.json` | `relay::RelayServer`, `settings` | CWE-290, CWE-295 |
| Relay quotas: listeners, splices in total and per node, bytes per splice, per-node byte rate, idle timeout, 5 s header deadlines; quota slots freed on every exit path | `relay::RelayServer` | CWE-400, CWE-770; NIST SC-5 |
| Relayed sessions: one capped frame per record, 32 requests in flight each way, unknown record kinds end the session, at most 16 inner handshakes at once per listener | `relay::RelayedLink`, `RelayListener` | CWE-400, CWE-409, CWE-20, CWE-770 |
| Signed server list: domain-separated envelope, pinned signer, exact body keys, at most 90-day window, entry checks, `seq` for rollback | `servers::verify_list` | CWE-347, CWE-295, CWE-294, CWE-20 |

STUN is unauthenticated by design; NEXUS uses an answer only as "what that server saw". Peers are authenticated by
the session handshake above.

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
nexus-runtime swarm enable --accept    # on; uploading and sharing compute stay off
nexus-runtime swarm set seed on        # optional; upload slices of the GGUF models in the models folder
nexus-runtime swarm set inference on   # optional; trusted peers only by default
nexus-runtime swarm kill               # stop everything now
```

Find peers with no address typed:

```rust
use nexus_swarm::discovery::{self, Directory, PeerTable, LAN_GROUP_V4, LAN_PORT};
let table = Arc::new(PeerTable::new(id.public_key(), 10_000));
let lan = Arc::new(discovery::lan_socket(LAN_GROUP_V4, LAN_PORT)?);
tokio::spawn(discovery::lan_listen(Arc::clone(&lan), Arc::clone(&table)));          // receive only
let r = ep.connect(rendezvous_addr, rendezvous_key).await?;                           // after consent
discovery::register(&r, &my_signed_advert).await?;
discovery::lookup(&r, &swarm_id, &table).await?;
for p in table.offering(&swarm_id, &Capability::ShareSlices, discovery::unix_now()) {
    let s = ep.punch_connect(&p.candidates(), p.advert.node, Duration::from_secs(10)).await?;
}
```

Download a model from the swarm, or share one:

```rust
use nexus_swarm::exchange::{fetch_manifest, Download, DownloadOptions, SliceServer};
let m = fetch_manifest(&sessions[0], swarm_id).await?;          // must hash to swarm_id
let mut d = Download::open(&models_dir, m, vec!["model.gguf".into()], DownloadOptions::default())?;
let report = d.run(sessions).await?;                            // resumable; report.banned lists liars
let server = Arc::new(SliceServer::new(switches, trusted, settings.max_upload_kbps));
server.add_complete(my_manifest, my_files)?;
tokio::spawn(Arc::clone(&server).serve_session(incoming_session));
```

With the runtime server, the manager does all of this itself (`SWM-9`):

```sh
nexus-runtime swarm consent && nexus-runtime swarm enable --accept    # consent, then on
nexus-runtime swarm set seed on                                       # only if this computer should upload
nexus-runtime serve --models-dir ~/models                             # with seed on: joins the swarm of every *.gguf
curl -s http://127.0.0.1:8080/v1/nexus/swarm/status                    # swarms, peers, public port
curl -s -X POST http://127.0.0.1:8080/v1/nexus/swarm/fetch -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  -H 'Content-Type: application/json' -d '{"swarm": "<64 hex>", "names": ["model.gguf"]}'
```

In code:

```rust
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
let m = SwarmManager::start(ManagerConfig::new(settings, Arc::new(id), swarm_dir)).await?;   // needs consent
m.share(manifest, files)?;                                                                  // join + seed
let report = m.fetch(swarm_id, &models_dir, vec!["model.gguf".into()], Duration::from_secs(10)).await?;
```

Open a session to a peer by hand (after consent):

```rust
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
let ep = SwarmEndpoint::bind(stun_socket.into_std()?, Arc::new(id), &settings.switches(false), EndpointOptions::default())?;
let s = ep.punch_connect(&advert_candidates, peer_key, Duration::from_secs(10)).await?;
let answer = s.request(b"...").await?;                 // compressed, then encrypted
while let Some(s) = ep.accept().await { /* s.peer_node_id(), s.next_request() */ }
```

Call a peer through a relay (after consent; the manager does this itself when `relays` is set):

```rust
use nexus_swarm::relay::{self, RelayListener};
// Callee: stay registered and accept relayed callers.
let r = ep.connect(relay_addr, relay_key).await?;           // relay key pinned from swarm.json
relay::listen(&r).await?;
let incoming = RelayListener::start(r, Arc::clone(&ep))?;
while let Some(s) = incoming.accept().await { /* s.peer_node_id(), s.next_request() */ }
// Caller: the callee's key comes from its signed advert.
let s = relay::connect(&my_relay_session, &ep, peer_key, Duration::from_secs(10)).await?;
let answer = s.request(b"...").await?;                      // end to end encrypted; the relay sees ciphertext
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
| `quinn` | `=0.11.12` (quinn-proto 0.11.19, quinn-udp 0.5.16) | QUIC sessions (`SWM-6`) | Already in Cargo.lock; OSV 2026-12-01: no open advisories (RUSTSEC-2026-0538 is fixed in quinn-udp 0.5.16) |
| `rustls` | `=0.23.46` (ring provider, no default features) | TLS 1.3 with raw public keys | Already in Cargo.lock; OSV 2026-12-01: no advisories |
| `miniz_oxide` | `=0.9.1` | Per-message DEFLATE | Already pinned for `.nxz`; OSV 2026-12-01: no advisories |
| `serde` | workspace `1.0` | `swarm.json` with `deny_unknown_fields` (`SWM-5`) | Already in the workspace; no new version (2026-12-01) |
| `tokio-rustls` | `=0.26.6` (ring feature only, no default features) | TLS 1.3 over the spliced relay stream (`SWM-12`) | Already in Cargo.lock (no new crate); OSV 2026-12-02: no advisories for 0.26.6 (the two known ones affect 0.12 and 0.13 only) |

No crate outside the existing lockfile: CRC-32 is a 20-line table function (not cryptography).

## 6. Limitations and known risks

- **Direct connections over the internet.** Only the node that wants something (a model, an update, a stage) dials.
  The other node does not dial back at the same moment, although hole punching needs that with most routers. A direct
  connection therefore works on one local network, and when the other node can be reached from outside (a public
  address, a forwarded port, or a router that lets any sender use an open mapping). In other cases, so probably with
  two ordinary home routers, the nodes need a relay that both have in `relays`, and there is no public NEXUS relay
  yet. Without a relay the fetch ends with `swarm-no-peers`.
- **No test with two separate computers is archived.** The archived tests ran on one computer: through loopback, a
  local network, simulated routers and a relay.
- Training stages (`SWM-19`): a training peer sees the residuals of the training examples (text can be inferred from them) and the requesting node sees the peer's output residuals; keep `swarm.training` on scope `trusted` unless every authenticated peer may see the data. A peer's adapters are trained on whatever the requester sends, so a slice update must pass the `.nxu` signature, held-out and aggregation checks (`NT-*`) like any other update before anyone merges it. Each training stage holds one trainer (one model copy in resident mode) while it is open; the 4-per-peer stage cap and the idle timeout bound that.
- Gated stages (`SWM-17`): the read-saving gates (`sffn=`, `sdown=`, `pred=`) build input-major weight copies on the stage peer the first time they run, bounded by the engine's cap; a peer allowed to use stages can make this node build them.

- Fit facts (`RTM-19`) are the node's own signed claim: a node can overstate its speed and attract heavy jobs it
  then serves slowly. The routing score only orders nodes; the gateway should still watch real latencies
  (`SWM-16` re-placement) and can fetch and verify the full card by its hash.
- The cloud container cannot send UDP (HTTPS proxy only), so real-server checks run on the owner's PC.
- Inference stages (`SWM-11`): a stage peer sees the residuals of the prompt and answer, from which text can be inferred; keep scope `trusted` unless every authenticated peer may see prompts. Each remote stage costs one round trip per step, so over the internet it is slower than a local run unless the model does not fit locally. Split runs have no tool calls, response formats or logprobs (`/v1/nexus/swarm/chat/completions` refuses them); the main `/v1/chat/completions` route stays local. A stage peer holds a full-size KV state for its sequence. Failover replays every input the failed stage had seen, so a late failure in a long answer costs one prefill on the new peer; re-placement looks only at one-token decode steps of the running generation, not at a peer's load before a run starts; the ring scheduler (PRC-33) is opt-in (`NEXUS_SWARM_RING=1`) and orders tiles first come first served; it does not yet weigh sessions by priority or size.
- Two nodes on one PC (Windows host and its WSL/Podman VM) cannot hole-punch to each other through the home router (no hairpin path found on 2026-12-07); they meet through the relay, which caps each node at about 2 MiB/s by default. A rendezvous/relay server on a private address needs `NEXUS_SWARM_PRIVATE_SERVERS=1` on the nodes (INSECURE — DEV ONLY) and `--lab` on the server, whose public mode refuses private sources.
- `stun.l.google.com` and `stun1.l.google.com` can resolve to one IP; then the mapping class rests on Cloudflare vs Google.
- Only the first RFC 5780 test (mapping) is done; filtering behaviour is learned by trying to punch (`SWM-6`).
- Requests with unknown comprehension-required attributes are dropped rather than answered with 420 (deliberate,
  no reflection material).
- Every STUN server learns the node's public address; nothing is sent before the user opts in (`SWM-D3`).
- Only GGUF models can be shared today. `swarm_manifest.rs` also has builders for `.nxm` and safetensors manifests,
  with unit tests, but nothing in the program calls them yet. Building a manifest hashes the whole model once
  (minutes for very large models).
- On Windows a node key made before 2026-12-22 keeps the permissions of the user profile folder; newer keys are
  owner-only by themselves. A key is never re-permissioned or replaced. A drive without access rights (FAT32, exFAT)
  cannot protect it at all.
- Two copies that use one node key (a copied `identity.pk8`, or a link to the usual folder) are one peer to others.
  Run only one of them at a time.
- The replay counter is remembered only while an advert is unexpired; a node must persist its own counter
  (with advert sending in `SWM-7`) so a restart does not reuse numbers.
- LAN discovery is IPv4 multicast only; IPv6 link-local discovery is not built. Some routers and Wi-Fi access
  points drop multicast between clients; the rendezvous still works then. A host firewall must allow inbound UDP
  37478 from the local network for listening.
- A rendezvous learns which nodes are in which swarms (adverts are public to peers by design once a user consents);
  run your own rendezvous if that matters (`SWM-2`).
- Rendezvous keys are pinned in `swarm.json` (`<node id>@host:port`); there is no signed default list yet, so the list
  is empty until NEXUS runs public rendezvous servers (`SWM-2`).
- A slice is verified as a whole: a liar is caught after one slice (up to the slice size, 256 MiB at most with the
  default plan), not after one chunk. Finer checks (chunk-tree proofs) are not built.
- Strikes last for the life of the manager (a restart forgets them); a peer is refused after three bad slices. A
  liar can still waste up to one slice (64 MiB) of download per strike.
- The manager shares GGUF files directly in the models folder only; Ollama blobs, `.nxm`, safetensors and `.nxn` are
  not shared yet. A fetch names its files; there is no browse-by-name of what peers offer (swarm ids come from the
  sharing user).
- `nexus-stuns` has not been deployed on a public host yet, and no signed list has been published (there is no list
  key yet). The container image was built and run in the cloud with Docker on 2026-12-22 (read-only disk, no capabilities,
  user 10001, key on a volume); a run with rootless Podman has not been done yet. Clients do not read signed lists yet;
  that comes with the first published list.
- The rendezvous keeps its peer table in memory; a restart forgets registrations until nodes register again (every
  30 s).
- Blob topics are pull-only from the node that published: a subscriber does not re-share what it received, so an
  update reaches only nodes that can reach its publisher (or a later aggregator that republishes it). The have-list
  parser and topic requests are unit-tested but have no fuzz target yet.
- The run between two computers over real NATs is still open (`SWM-13`); the cloud blocks outbound UDP, so cloud
  tests use loopback and LAN multicast.
- The request decoder is fixed-length and unit-tested but has no fuzz target of its own; the complex peer inputs
  (manifest, have map, frames) are fuzzed.
- Symmetric NATs (a new mapping per destination) defeat hole punching; those peers use a relay (`SWM-12`). The
  owner's PC NAT was endpoint-independent on 2026-12-01 and endpoint-dependent on 2026-12-05 (3 of 3 servers, two
  runs): NAT behaviour can change, so keep a relay configured.
- Download speed from one seeder is bounded by that seeder's `max_upload_kbps` (default 20,000 kbit/s, about
  2.4 MiB/s): a 610 MiB model took about 4.5 minutes from one peer in the 2026-12-05 run. More seeders add up.
- `tests/stuns_bin.rs` and the runtime's `tests/swarm_routes.rs` are Unix-only (they use signals and Unix paths),
  so Windows runs cover them only through the cloud half.
- Relay: both peers must be registered at the same relay (adverts do not name a relay yet), there is no default
  relay list until NEXUS runs public relays, and the manager uses one relay at a time. A relayed session closes after
  120 s with no traffic and is dialed again when needed. The relay is tested on loopback; the real run over NATs is
  part of `SWM-13`.
- Once QUIC owns the socket, the STUN client cannot use it again; keep-alives hold the NAT mapping, and the manager
  (`SWM-9`) rebinds if the mapping is lost.
- Punching was tested through a simulated address-restricted NAT on loopback, with both sides dialing at once.
- Turning the swarm on starts networking only in a running `nexus-runtime serve`; the `swarm` command itself only
  saves the choice. `status` reports `peers: 0` until the manager has heard a peer.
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
| `swarm-key-not-private` (the swarm stays off) | Another account can read or change `identity.pk8`: group or other mode bits on Unix, an entry such as `Authenticated Users` on Windows. Checked at every start since 2026-12-26 | Treat the identity as copied: move the file away and a new one is made at the next start (peers must trust the new node id). Only if you are sure that nobody used the access, lock it: Unix `chmod 600 identity.pk8`, Windows `icacls identity.pk8 /inheritance:r /grant:r "%USERNAME%:F"` |
| `swarm-key-malformed` | Key file damaged | Restore it from backup; deleting it creates a new identity (peers must re-trust it) |
| `swarm-key-permissions`, `swarm-key-folder-permissions` or `swarm settings: the folder could not be made private` | The drive or share does not let NEXUS limit who can read the folder | Put the settings (or the data folder of the desktop copy) on a local drive with access rights, such as NTFS |
| The swarm is off and the node id is new in a desktop copy started with `--nexus-data-dir` | That copy has its own swarm folder since 2026-12-22 (`SWM-20`) | Accept the consent there, or keep the old folder: [commands/claude-rust.md](../commands/claude-rust.md#a-copy-with-its-own-data-folder) |
| `turning the swarm on needs "accept_consent"` (422) or `consent not given` | Consent missing or for an older text | Read `swarm consent`, then `swarm enable --accept` or POST `{"enabled": true, "accept_consent": 1}` |
| `swarm settings: ...` error, swarm reported `off` | `swarm.json` invalid (unknown key, bad host:port, bad node id) | Fix the named rule; see [`configuration/swarm-json.md`](../configuration/swarm-json.md) |
| 401 on POST routes | Missing or wrong management token | Send `Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN` |
| Peers on the same network never appear | Multicast blocked by the router or a firewall drops UDP 37478 | Allow UDP 37478 inbound on the private network profile, or add a rendezvous |
| `register` answers `denied` | The rendezvous is not accepting (no consent there) or the advert is not yours | Check the rendezvous is run with registrations on; register only your own advert |
| `exchange-manifest-refused` | The peer's manifest does not hash to the swarm id (wrong model or a forgery) | Ask another peer; check the swarm id came from your own model or a signed catalog |
| `exchange-target-exists` | A file with the final name is already there | Move or delete it yourself; downloads never overwrite |
| Download ends with `complete: false` | No connected peer holds the missing slices, or every holder lied | Run again later with more peers; progress is kept |
| `exchange-final-hash-mismatch` | A finished file did not match although every slice did (disk fault) | Delete the partial folder and download again |
| `swarm-handshake-failed` | The peer's key is not the one in its advert, the listener trusts only other keys, or one side is not NEXUS | Re-fetch the advert; check `trusted_peers` on the other side |
| `swarm-timeout` from `punch_connect` | The other peer did not dial at the same time, or a symmetric NAT | Both sides must punch together (the manager does this); otherwise use the relay (`SWM-12`) |
| `swarm-disabled` / `swarm-killed` | No consent, or the kill switch is engaged | `nexus-runtime swarm enable --accept` |
| Status `networking: not running` with the swarm on | `NEXUS_SWARM_NETWORK=0`, the port in use (`last_event: swarm-socket`) or an unreadable key | Unset the variable, set `port` to 0 or a free port, check `swarm/identity.pk8` |
| `last_event: swarm-fetch-failed: swarm-no-peers` | Nobody offering that swarm was heard on the LAN or at a rendezvous | Check the id; add the sharer's rendezvous; wait a minute for LAN adverts |
| `last_event: ...exchange-too-large` | The model is larger than the room left in `max_disk_mb` | Raise `max_disk_mb` or delete downloaded models |
| `nexus-stuns: cannot bind --listen ADDRESS` | Port in use, a port below 1024 without privileges, or an IPv6 address on a machine (or in a container network) without IPv6 | Use 3478 (no privileges needed), free the port, or leave out the IPv6 address |
| `nexus-stuns` answers nothing from the internet | Firewall or the container port not published as UDP | Publish `-p 3478:3478/udp`; allow inbound UDP 3478 |
| `list-untrusted-signer` | The list was signed with another key | Check `--signer` is the list key's node id |
| `swarm settings: a rendezvous entry is not <64-hex node id>@host:port` | An old `host:port` entry | Prefix it with the rendezvous's node id |
| `relay-not-found` | The peer is not registered at your relay | Both sides need the same relay in `relays`; wait for its next registration (5 s) |
| `relay-refused` | A relay quota (splices per node, total, listeners) or the callee's trusted-only mode | Retry later; ask the relay operator about `--relay-per-node`; check `trusted_peers` on the callee |
| `relay-handshake-failed` | The far end did not prove the key you asked for (a misrouting relay or a stale advert) | Re-fetch the advert; if it repeats, stop using that relay |
| `swarm settings: a relay entry is not <64-hex node id>@host:port` | A relay entry without the relay's node id | Use the pin printed by `nexus-stuns serve --relay-listen` |
| `mapping: Unknown` | Fewer than two servers on different IPs answered | Check the list has two operators |

## 8. Test evidence

- `SWM-20`, an own peer for a copy with its own data folder (commit `0ad5296b`, 2026-12-22): 59 checks on a real
  runtime ([`2026-12-22_143439Z_share_0ad5296`](../../HistoryTest/runs/2026-12-22_143439Z_share_0ad5296/RUN.md), pass)
  and the Rust and desktop unit tests
  ([`2026-12-22_142259Z_share_0ad5296`](../../HistoryTest/runs/2026-12-22_142259Z_share_0ad5296/RUN.md), 982 passed,
  0 failed, its compile check repeated in
  [`2026-12-22_143219Z_share_0ad5296`](../../HistoryTest/runs/2026-12-22_143219Z_share_0ad5296/RUN.md);
  [`2026-12-22_143153Z_desktop_0ad5296`](../../HistoryTest/runs/2026-12-22_143153Z_desktop_0ad5296/RUN.md), 663 passed).
  Windows 11 is a PC check (hub plan, CSH-PC-3c).

- [`2026-12-12_130839Z_swarm_ca1a408`](../../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md): PRC-33 ring scheduler, PRC-35 expert-sharded MoE stages, PRC-37
  robust aggregation of several trainers, plus nexus-swarm lib, `swarm_stage_lab`, `nns_moe` and `cube_moe_batch`
  regressions: 123 passed, 0 failed.

- `2026-12-07_224927Z_swarm-fitroute_c37cad1`: `RTM-19` fit facts round-trip through a signed advert, bad fit facts refused on build and read, heavy/light ranking; whole nexus-swarm suite passes.

- `2026-12-07_213412Z_swarm_84b9f77`: SWM-17 profile gates on peer stages (real Qwen3-0.6B split equals one node running the profile; missing profile refused); NNS gate tests; 72 passed.
- `2026-12-07_212410Z_swarm_de73b27`: SWM-16 slow-peer re-placement and three sessions on one stage peer; whole stage lab incl. real Qwen3-0.6B, 23 passed.
- `2026-12-07_211038Z_swarm_d4791e0`: SWM-11 chat route end to end (two real serve nodes, lab rendezvous + relay, real Qwen3-0.6B): JSON, SSE and stop strings equal the local chat route; tools 422, no token 401.
- `2026-12-07_211204Z_swarm_d4791e0`: SWM-14 training updates through the relay; chat parser and text stream; 123 passed.
- `2026-12-07_082451Z_swarm_3c96576`: SWM-16 stage failover (peer failing mid-prompt, after the prompt, mid-answer; greedy + injection and sampled give the uninterrupted tokens), 116 passed.
- [`2026-12-07_080717Z_swarm_0b9d1c2`](../../HistoryTest/runs/2026-12-07_080717Z_swarm_0b9d1c2/RUN.md): `SWM-17` gated stages: 173 passed, 1 skipped; gated split equals one gated node (synthetic `sffn`/`sdown`/`keep`, real Qwen3-0.6B `sffn=0.75`, `pred=0.5`) and differs from dense; refused gates; NNS gate tests unchanged. Timings in this run overlap (tests ran concurrently).
- [`2026-12-07_075503Z_swarm_35e957e`](../../HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e/RUN.md): `SWM-11` desktop split-generation form in the real Tauri window (3 of 3; an earlier run with the same checks, [`2026-12-07_075420Z_swarm_caed411`](../../HistoryTest/runs/2026-12-07_075420Z_swarm_caed411/RUN.md), passed too but its screenshot showed the top of the card).
- [`2026-12-07_073902Z_swarm_17cae8d`](../../HistoryTest/runs/2026-12-07_073902Z_swarm_17cae8d/RUN.md): `SWM-11` chat and sampling: 15 of 15; sampled split equals a local session for two seeds (synthetic); real Qwen3-0.6B chat messages sampled with a seed give the local tokens; greedy, three-way and long-prompt checks repeated with batching on and off.
- [`2026-12-07_072240Z_swarm_726be87`](../../HistoryTest/runs/2026-12-07_072240Z_swarm_726be87/RUN.md): `SWM-11` batched stage rows: 14 of 14; batched rows equal single rows bit for bit; real Qwen3-0.6B same tokens split 14/14, 9/9/10 and with a 225-token prompt; that prompt's split prefill + 4 tokens 2.66 s batched vs 6.88 s one row at a time.
- [`2026-12-07_070607Z_swarm_8827081`](../../HistoryTest/runs/2026-12-07_070607Z_swarm_8827081/RUN.md): `SWM-17` profile sharing: 114 of 114 (whole
  `nexus-swarm` suite, `swarm_profile_lab`, `network_training_lab`, `swarm_stage_lab`, runtime swarm unit tests).
- [`2026-12-07_065628Z_swarm_c6b1f56`](../../HistoryTest/runs/2026-12-07_065628Z_swarm_c6b1f56/RUN.md): `SWM-11` part 2: generate route checks, splits across two peers; real Qwen3-0.6B 14/14 and 9/9/10 give the local tokens.

- [`2026-12-07_064044Z_swarm_f203b5c`](../../HistoryTest/runs/2026-12-07_064044Z_swarm_f203b5c/RUN.md): `SWM-11` 108 of 108 (swarm suite, runtime swarm tests, `swarm_stage_lab`), real Qwen3-0.6B split across two nodes with an injection gives the local tokens.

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
- [`2026-12-01_075715Z_swarm_b3b8878`](../../HistoryTest/runs/2026-12-01_075715Z_swarm_b3b8878/RUN.md): `SWM-5`: 47 of 47 tests, including the real `serve`
  binary (off by default, token, consent, unknown keys, kill saved off) and the `swarm` CLI end to end.
- [`2026-12-01_080742Z_swarm_2fefbfe`](../../HistoryTest/runs/2026-12-01_080742Z_swarm_2fefbfe/RUN.md): `SWM-6`: 52 of 52 tests: pinned mutual auth, compressed
  round trips, refusals (wrong pin, untrusted caller, private address, no consent, message cap), one-sided dial
  through simulated NATs times out, simultaneous punch connects both ways, kill switch closes live sessions.
- [`2026-12-01_081800Z_swarm_2fefbfe`](../../HistoryTest/runs/2026-12-01_081800Z_swarm_2fefbfe/RUN.md): `fuzz_swarm_frame`, 300 s, 2,803,320 inputs, no crash or failed
  property.
- [`2026-12-01_082855Z_swarm_0694f1d`](../../HistoryTest/runs/2026-12-01_082855Z_swarm_0694f1d/RUN.md): `SWM-8`: 59 of 59 tests: a model completes from a full and a half
  seeder, a lying peer is banned and its slices refetched, a forged manifest is refused, a download resumes and
  fetches only what is missing, the server refuses bad, unauthorized and over-cap requests.
- [`2026-12-01_083419Z_swarm_8f251da`](../../HistoryTest/runs/2026-12-01_083419Z_swarm_8f251da/RUN.md): `SWM-7`: 66 of 66 tests: two nodes find each other over real LAN
  multicast and connect, nothing is announced without consent, a rendezvous introduces two nodes and refuses forged
  registrations, a fake directory cannot invent or alter peers.
- [`2026-12-01_084304Z_swarm_8f251da`](../../HistoryTest/runs/2026-12-01_084304Z_swarm_8f251da/RUN.md): `fuzz_swarm_directory`, 300 s, 47,353,629 inputs, no crash or
  failed property.
- [`2026-12-01_090447Z_swarm_12e230e`](../../HistoryTest/runs/2026-12-01_090447Z_swarm_12e230e/RUN.md): `SWM-9` first commit, 81 of 81; superseded by the next run after
  switching to the `SWM-4` manifest builder.
- [`2026-12-01_090814Z_swarm_3a9fd15`](../../HistoryTest/runs/2026-12-01_090814Z_swarm_3a9fd15/RUN.md): `SWM-9`: 81 of 81 tests: three managers share over real LAN multicast (the
  second fetches from the first, the third from the second after the first leaves, a deleted model leaves its
  swarm), a pinned rendezvous introduces managers, the cumulative disk cap refuses over-cap models, the kill switch
  stops a manager and blocks a restart, and `serve` joins a GGUF model's swarm after consent, checks fetch requests
  and stops on kill.
- [`2026-12-01_093818Z_swarm_062173e`](../../HistoryTest/runs/2026-12-01_093818Z_swarm_062173e/RUN.md): `SWM-14` transport: 79 of 79 `nexus-swarm` tests: a 9 MiB update reaches two
  subscribers once, verified, with the sender's key; nothing flows without `share_nxu`; a peer serving altered bytes
  is struck out and nothing unverified is delivered.
- [`2026-12-01_100710Z_swarm_b4a28eb`](../../HistoryTest/runs/2026-12-01_100710Z_swarm_b4a28eb/RUN.md): `SWM-2`: 86 of 86 tests: `nexus-stuns` answers bounded, ignores
  oversize and malformed datagrams, answers at most the burst of a 300-request flood, ignores loopback in public
  mode, refuses bad flags, introduces two managers in rendezvous mode; server lists signed and verified with a pinned
  key; clippy clean.
- [`2026-12-01_100744Z_swarm_b4a28eb`](../../HistoryTest/runs/2026-12-01_100744Z_swarm_b4a28eb/RUN.md): the Containerfile's static musl build runs as UID 10001 with no capabilities
  and no-new-privs, answers STUN and stops cleanly on SIGTERM (no container engine in the cloud).
- [`2026-12-22_185833Z_ci-rust-toolchain_4bbd624`](../../HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md): the container
  image built with Docker and run as its page says (read-only disk, no capabilities, user 10001, key on a volume); IPv4
  and IPv6 on one port, before and after the fix, on a kernel with IPv6; 163 of 163 `nexus-swarm` tests.
- [`2026-12-02_005835Z_swarm_1f95f0e`](../../HistoryTest/runs/2026-12-02_005835Z_swarm_1f95f0e/RUN.md): `SWM-12` relay:
  103 of 103 (94 `nexus-swarm` including the relay lab and `nexus-stuns --relay-listen`, 9 runtime swarm tests),
  clippy clean. A random 48-byte marker in a 20 kB payload never appeared in the bytes the relay forwarded; two
  managers with direct dials turned off fetched a 1 MiB model through the relay only.
- [`2026-12-02_010042Z_swarm_1b54cb7`](../../HistoryTest/runs/2026-12-02_010042Z_swarm_1b54cb7/RUN.md): the same
  checks after merging `main`: 103 of 103, clippy clean.
- [`2026-12-02_010911Z_swarm_add8379`](../../HistoryTest/runs/2026-12-02_010911Z_swarm_add8379/RUN.md): 518 passed, 0 failed (94 `nexus-swarm`, 3 runtime swarm routes, 186 `claude-rust-core`, 235 `claude-ui`), typecheck, clippy and parity clean. (`SWM-10` desktop peer list).
- [`2026-12-02_033248Z_swarm_5775526`](../../HistoryTest/runs/2026-12-02_033248Z_swarm_5775526/RUN.md): `SWM-10` checks after merging `main`: 520 passed, 0 failed.
- [`2026-12-05_141005Z_swarm_69cf62b`](../../HistoryTest/runs/2026-12-05_141005Z_swarm_69cf62b/RUN.md): `SWM-13` cloud
  half on `main`: every swarm test, clippy clean.
- [`2026-12-05_143145Z_swarm_6d9c684`](../../HistoryTest/runs/2026-12-05_143145Z_swarm_6d9c684/RUN.md): `SWM-13` real
  model: Qwen3-0.6B Q8_0 GGUF shared directly and through a relay only; both copies byte-identical, same swarm id,
  same 12 greedy tokens natively (`tests/swarm_real_model.rs`, opt-in with `NEXUS_SWARM_REAL_GGUF`).
- PC half of `SWM-13` (Windows 11, A:): runs `2026-12-05_141543Z` (88 of 88), `141620Z` (swarm routes: 0 tests on
  Windows, partial), `141629Z` (public STUN, EndpointDependent), `141725Z` (`nexus-stuns` STUN + rendezvous + relay);
  kept on the PC under the test drive and brought into the repository with the next PC run.
