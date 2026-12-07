# Passive training and opt-in public network training: design and threat model

**Status: design, 2026-11-30. Nothing in this page is shipped unless the roadmap row says so and names the code
path.** Roadmap and TODO list: [`docs/roadmap/NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md).
Requested by the owner on 2026-11-30: models (`.nxm` and regular GGUF / safetensors files) should train and grow
passively, and an opt-in public network mode should let every NEXUS runtime share trained updates with others over
public STUN / NAT traversal, with strong corruption, malware and execution defenses, shown openly in the desktop app and
easy for developers to use.

This is a **high-risk, internet-facing feature**. It targets OWASP ASVS **Level 3** for the network parts and Level 2
for the local trainer. Following this design does not make the system certified against any standard; that needs an
assessment.

---

## 0. Decisions taken in this design

The owner asked threads to decide and keep moving, so these are decided here. Each can be changed later; the roadmap
records where.

| Id | Decision | Why |
|---|---|---|
| NTD-01 | **What is shared is a weight delta, never data.** Peers exchange signed low-rank adapter deltas (LoRA `A`, `B` per target tensor) for one exact base model. Raw prompts, chats, datasets, embeddings of user data and gradients of single examples are never sent. | Smallest useful unit (MB, not GB), easy to bound and check, and the least privacy-revealing thing that still lets models learn from each other. |
| NTD-02 | **A new data-only update file, `.nxu`** (NEXUS update): a safetensors body plus a canonical-JSON manifest, signed with Ed25519. No pickle, no code, no templates, no tokenizer changes, no free-text metadata. | Safetensors cannot carry code (CWE-502); a fixed manifest lets the verifier refuse everything it does not understand. |
| NTD-03 | **No central aggregation server, no global model.** Each peer decides on its own which verified updates to merge into its own local copy, with a robust aggregator and its own held-out check. A bad peer can at worst be ignored, never push a change. | Removes the single point of compromise and makes poisoning a per-peer, local decision (deny by default). |
| NTD-04 | **Reuse the P2P-AI network stack and protocol, not libp2p, for the first network phases.** Peer identity, canonical JSON signing, signed adverts, the signed STUN list, the HTTPS rendezvous and the relays already exist, are tested across languages and have threat models (section 2.2). | Proven code, one protocol family for the owner's projects, and no new large dependency tree. `libp2p-webrtc` is still described as alpha upstream, and `libp2p-quic` had a remote-panic advisory in 2026 (CVE-2026-61544, fixed in 0.13.1). libp2p stays a later option (NTD-09). |
| NTD-05 | **Off by default, twice.** Passive training is off until the user turns it on for a named model; public network mode is a separate switch, off by default, with its own consent screen. Turning either off stops it at once and the runtime refuses to start network mode without a stored, current consent record. | CISA Secure by Design (secure defaults); NIST AC-3. |
| NTD-06 | **Every learned change stays a separate file.** Base models are never overwritten. Training and network merges produce adapter generations next to the base (for `.nxm`, a linked generation); rolling back is deleting or disabling a generation. | Reversible by design; a poisoned update can be removed. |
| NTD-07 | **Growth caps from PR #332 are mandatory** for every passive or network path: `check_training_disk`, `check_live_b`, `check_free` and `DiskWatch` from `growth_limits.rs`. Refusal leaves state unchanged. | The owner wants growing models bounded (params and disk). |
| NTD-08 | **Transparency is public by design, privacy is the default.** Everything a node publishes (its peer id, adverts, the update hashes it offers, its verdicts) is public and is shown in the desktop Network panel and the developer API. The node's IP address is not published; a node can choose relay-only mode so peers never see it. | The owner asked to "publicly see this data and network communications"; what is public must be exactly what the protocol already sends. |
| NTD-09 | **Native networking in Rust comes after the sidecar phase.** Phase N1 drives the existing Go `p2preach` reach agent as a supervised helper (the supervisor already runs helpers); phase N4 ports STUN, hole punching and the relay client to Rust inside `nexus-runtime`, checked against the shared P2P-AI protocol vectors. | Ship something safe first; native comes with vectors that prove byte compatibility. |
| NTD-10 | **Implementation order is safest first**: (1) `.nxu` format, signer and verifier (no network, no training); (2) local passive trainer under caps; (3) local robust aggregator; only then (4+) any network code. | The owner's coordinator asked for it; each step is useful and testable alone. |
| NTD-11 | **One lossless compression pass, not several** (2026-11-30, measured in section 17.2): byte-shuffle + one codec, plus delta against the previous round. Lossy options off unless the owner enables them. | A second pass gains nothing on already-compressed data; the real savings are shuffle, round deltas and small payloads. |

---

## 1. Goals and non-goals

### 1.1 Goals

1. **Passive training and growth**: while the machine is idle (and, by default, on mains power), the runtime trains
   small adapters for user-chosen models on user-approved local data, checks they help on held-out data, and keeps or
   drops them. Optional growth (depth, widen, MoE from `grow_native.rs`) can be scheduled the same way, within caps.
2. **Model types**: `.nxm` (single and composite), GGUF and safetensors LLMs, plus the small native models the
   runtime already trains (`train_native.rs`).
3. **Opt-in public network training**: peers find each other through public directories and public STUN servers,
   connect directly (or via relays), and exchange signed, verified `.nxu` updates for the same base model.
4. **Defense in depth** against poisoning, malware, code execution, data leaks, Sybil floods and denial of service.
5. **Native runtime support**, a **desktop Network panel**, a **developer API and CLI**, and **docs**.

### 1.2 Non-goals (stated so nobody over-claims)

- Training a frontier model over the internet. Wide-area training of large models is slow and bandwidth-limited even
  with low-communication methods (DiLoCo, OpenDiLoCo, INTELLECT-1/2; section 15). This design shares small adapters.
- A guarantee that poisoning is impossible. Robust aggregation bounds the damage of a minority of bad updates under
  stated assumptions; it does not detect every backdoor (section 7.4).
- Running other people's code. No update, peer message or model file may cause code to run. Ever.
- A blockchain, tokens or payments.

---

## 2. What already exists (reuse, do not rebuild)

### 2.1 In `nexus-engine`

| Piece | Where | Reuse for |
|---|---|---|
| Growth caps (params, disk, free floor) | `crates/nexus-runtime/src/growth_limits.rs`, [feature](../features/growth-limits.md) | Every passive and network job (NTD-07). |
| Small CPU trainer and LoRA fine-tune (MLP models) | `train_native.rs` | First passive-trainer job kind; deterministic, bounded, measured held-out gate. |
| LoRA merge | `lora_native.rs` | Folding accepted adapters; output stays a new file. |
| Linear, SLERP, TIES, DARE merge | `merge_native.rs` | Building blocks for the local aggregator (TIES sign election is a known robustness aid). |
| Safetensors reader / streaming writer | `native_io.rs` (`StSource`, `write_streaming`) | `.nxu` body read/write, bounded. |
| Ed25519 installation key (ring 0.17.14) | `media_signing.rs` | Pattern and library for the peer / update signing key. |
| Production consent, training consent link | `production_consent.rs`, `training_consent_link.rs` | Consent records for passive training and network mode. |
| QA gate, fidelity gate | `qa_eval_gate.rs`, `fidelity_gate.rs` | Held-out non-regression gate before an adapter is kept. |
| Grow (depth / widen / MoE), `.nxm` linked generations | `grow_native.rs`, `grow_nxm.rs` | Passive growth and generation storage. |
| Supervisor (helper processes, isolation, orphan sweep) | `supervisor.rs`, `isolation.rs` | Running the reach helper (phase N1) and the trainer worker. |
| Security events log | `security_events.rs` | Audit of consent changes, refusals, peer bans (NIST AU-2). |
| P2P-AI profile (bearer token, deny-by-default routes) | `crates/nexus-p2p-profile` | Pattern for the network routes' auth. |
| Desktop app (Tauri shell, shared React UI) | `claude-rust/`, `claude-ui/` | The Network panel and Training panel. |

**Gap, stated plainly**: the native runtime does not yet do back-propagation for transformer LLMs. LLM-scale training
today goes through the reviewed external tools on the production route (TRL / PEFT / unsloth). The thread
"Build full native NEXUS runtime" owns native inference for all model types; native LLM LoRA training is a follow-on in
this roadmap (NT-07) and must reuse that thread's kernels, not duplicate them.

### 2.2 In the related repositories (read-only references)

| Piece | Where | What it gives us |
|---|---|---|
| Canonical JSON (sorted keys, integers only, depth cap) | `P2P-AI/decentralized/protocol/src/canonical.ts` | The exact signed byte string, already shared by every language with test vectors. `.nxu` manifests use the same rules. |
| Signed adverts, signed latency probes, placement | `P2P-AI/decentralized/protocol/src/` | Peer adverts for the training network. |
| Discovery directory | `P2P-AI/decentralized/directory/` | Where training peers publish signed adverts. |
| HTTPS reach rendezvous (hole-punch signaling) | `P2P-AI/decentralized/directory/src/rendezvous.ts` and Go `P2P-AI-Nodes/Go/internal/reach/rendezvous.go` | NAT traversal signaling, signed, short-lived, single-use, with CWE-406/918 guards. |
| STUN, hole punching, port mapping, relays | `P2P-AI-Nodes/Go/internal/reach/` (`stun.go`, `punch.go`, `portmap.go`, `relayserver.go`, `dial.go`) | The `p2preach` agent used by phase N1. |
| Signed STUN server registry | `P2P-AI-Private/master/registry/src/stuns.ts` | A master-signed list of probed STUN servers (project and volunteer), with SSRF / reflection guards. |
| Minimal STUN client (RFC 5389) | `TandemForge/packages/python/src/tandemforge/rooms/stun.py` | Second reference implementation for vectors. |
| Decentralized network threat model | `P2P-AI/docs/features/decentralized-network-design.md` | Shared assumptions (directories are not trust anchors, relays see ciphertext only). |

---

## 3. Architecture

```mermaid
flowchart TB
  subgraph Local["One NEXUS runtime (local, always)"]
    D[(User-approved datasets<br/>never chats by default)] --> PT[Passive trainer<br/>idle / power / thermal gates]
    PT -->|growth_limits checks| AG[Adapter generation<br/>.nxu, signed by this node]
    AG --> QG{Held-out gate<br/>+ safety probes}
    QG -->|pass| ST[(Local generations store)]
    QG -->|fail| DROP[Dropped, reason logged]
    ST --> SRV[Serving: base + enabled adapters]
  end
  subgraph Net["Opt-in public network mode (off by default)"]
    ST -->|offer hashes| GOS[Topic per base-model hash]
    GOS -->|fetch chunks| IN[Inbox: untrusted .nxu]
    IN --> VER[Verifier: structure, signature,<br/>base match, tensor allow-list, bounds]
    VER -->|ok| Q[(Quarantine)]
    VER -->|refused| BAN[Peer score down / ban]
    Q --> RA[Robust local aggregator<br/>clip, trimmed mean / median, Krum]
    RA --> QG
  end
  DIR[(Public directories:<br/>signed adverts)] -.-> GOS
  STUN[(Public STUN servers,<br/>signed list)] -.-> NAT[ICE-style hole punch<br/>or relay]
  NAT -.-> GOS
```

Three layers, each usable without the next:

1. **Local passive trainer** (section 4). Works offline. Produces signed adapter generations.
2. **Update format and verifier** (section 5). Used by the local trainer too, so the network path never gets a format
   the local path does not already exercise.
3. **Network** (section 6) and **aggregation** (section 7). Only moves `.nxu` files between peers and decides locally
   what to merge.

---

## 4. Passive trainer (local)

### 4.1 When it runs

A scheduler inside `nexus-runtime` (not the desktop UI, so it also works headless) starts a job only when **all** hold:

- the user turned passive training on for that model (per-model switch, stored consent record);
- the machine has been idle for `idle_minutes` (default 10) and no user request is in flight on the runtime;
- on mains power (`require_ac_power`, default true) and, where the OS reports it, CPU / GPU temperature below the
  configured limit;
- the growth caps allow the job's disk budget and parameter growth (`check_training_disk`, `check_live_b`), and free
  space stays above the floor during the run (`DiskWatch`);
- the daily budget (`max_minutes_per_day`, default 120) is not spent.

A user request preempts the job: the trainer checks a stop flag every few batches (the same stop callback
`train_native.rs` already polls) and checkpoints or discards.

### 4.2 What it learns from

Deny by default. Allowed sources are listed by the user, per model:

| Source | Default | Notes |
|---|---|---|
| A dataset file the user added (JSONL, bounded, `dataset_intake.rs` checks) | off until added | Same validation as production jobs. |
| A folder of the user's documents | off | Read through the existing document intake; no executable files; size and type allow-list. |
| The user's own conversations with this model | **off**; separate switch with its own warning | Local only. Even when on, conversations are never shared on the network (NTD-01). Secrets scrubbing (`metadata_hygiene.rs`) runs first. |
| Feedback (thumbs up / down, corrections) | off | Becomes preference pairs; local only. |
| Verified network updates | only in network mode | Section 7. |

Tool outputs, web pages and screen content are untrusted data and are not training sources unless the user adds them
explicitly as a dataset.

### 4.3 Job kinds by model type

| Model | Passive job | Status |
|---|---|---|
| Small native MLP (`.safetensors`, `fc1/fc2`) | LoRA fine-tune with `train_native::run_finetune`; held-out gate | Backend and scheduler built (NT-03). |
| `.nxm` (single or composite) | Adapter for one text component, stored as a linked generation; optional growth (`grow_native`) then adapter training | NT-05; LLM LoRA needs NT-07. |
| GGUF LLM | Train LoRA on the dequantized target tensors (F16 / F32 working copy, size-capped), export a GGUF LoRA adapter and a `.nxu`; base GGUF untouched | NT-07 (native) or the production route's reviewed external tool (TRL / PEFT) meanwhile. |
| safetensors LLM | Same as GGUF without the dequantize step | NT-07 or the production route. |
| Vision, audio, diffusion | Not in the first phases | Later; same format rules. |

**Keeping honest**: until NT-07 lands, passive LLM training means "the scheduler queues a production-route job with a
reviewed external trainer that the user installed". The UI must say so and show which backend ran.

### 4.4 Keep or drop

Every candidate adapter must, on a held-out split the trainer never trained on:

1. beat or match the current generation on the task metric (`qa_eval_gate`), with a minimum effect size;
2. not regress the general probe set (a fixed set of capability prompts per model family) by more than the threshold;
3. pass the safety probe set (refusal and child-safety probes; the child-safety rule is locked, D10);
4. stay inside the caps.

Otherwise it is dropped and the reason is logged. Kept adapters become a new generation with a provenance record
(parent generation hash, data source ids, not data, hyper-parameters, measured numbers).

### 4.5 Catastrophic forgetting and drift

Low-rank adapters on frozen bases limit drift by construction. The trainer also keeps a replay sample of the user's
approved data (local only), caps adapter norm relative to the base tensor norm, and keeps at most `max_generations`
(default 8) with the oldest pruned only after the user confirms.

---

## 5. The `.nxu` update format and verifier

### 5.1 Layout

A `.nxu` file is a **safetensors file**. Its `__metadata__` holds exactly one key, `nxu`, whose value is the canonical
JSON manifest (section 5.2). The tensors are the update itself. Nothing else is allowed in the file.

Tensor names follow PEFT LoRA naming for the base's target tensors:
`<target>.lora_A.weight` (shape `[r, in]`) and `<target>.lora_B.weight` (shape `[out, r]`). Allowed dtypes: `F32`,
`F16`, `BF16`.

### 5.2 Manifest fields (canonical JSON, integers only, sorted keys)

| Field | Type | Rule |
|---|---|---|
| `v` | int | `1` |
| `kind` | string | `"lora_delta"` (only kind in v1) |
| `base` | object | `{"sha256": "<64 hex>", "arch": "<family id>", "params": <int>}`; the exact base the delta applies to. Updates for another base are refused. |
| `targets` | array | Sorted list of target tensor names, each from the base's allow-list for its family (attention and MLP projections only; never embeddings, norms, output head or tokenizer). |
| `rank` | int | 1 to 64 |
| `alpha_milli` | int | LoRA alpha × 1000, 1 to 1,000,000 (integers only, so every language signs the same bytes) |
| `parent` | string or null | `sha256` of the generation this was trained from, for the provenance chain |
| `body_sha256` | string | SHA-256 over the canonical tensor body (names, dtypes, shapes, bytes in sorted order) |
| `stats` | object | `{"rows": <int>, "steps": <int>, "dp_epsilon_milli": <int or null>, "clip_norm_milli": <int>}`; claims, never trusted for decisions except as a hint |
| `peer` | string | Signer's Ed25519 public key, 64 hex |
| `issued_at`, `expires_at` | int | Unix seconds; at most 30 days apart |
| `sig` | string | Ed25519 over `"NEXUS-NXU-V1\n" + canonical(manifest without sig)` |

There is no free-text field: no names, descriptions, URLs, prompts or paths. A display label, if ever needed, is local.

### 5.3 Verifier (fail closed, in this order)

1. **Size**: file at most `max_update_bytes` (default 256 MiB); header at most 512 KiB (64 KiB until 2026-12-06; raised so a full-roles DeepSeek-V3 adapter fits).
2. **Structure**: valid safetensors header (strict JSON, no duplicate keys, offsets in bounds and non-overlapping, no
   trailing bytes); exactly one metadata key `nxu`.
3. **Manifest**: strict canonical JSON, exact field set (`deny_unknown_fields`), every value in range, and the bytes
   re-canonicalize to themselves (no alternative encodings).
4. **Signature**: Ed25519 verify with domain prefix; key id = SHA-256 of the public key. Expired or not-yet-valid
   updates are refused (5 minutes skew).
5. **Body hash**: recompute `body_sha256`.
6. **Base match**: `base.sha256` equals a base model this node has; otherwise refused (and not stored).
7. **Tensor allow-list**: tensor set equals exactly `{t.lora_A.weight, t.lora_B.weight : t in targets}`; shapes match
   the base tensor shapes and `rank`; dtype allowed.
8. **Values**: every value finite (no NaN / Inf); per-tensor Frobenius norm of `B·A` at most `max_rel_norm` (default
   0.05) of the base tensor's norm; per-element magnitude cap.
9. **Policy**: signer not banned (checked right after the signature, before any tensor work, because it is cheap);
   per-peer and global rate limits not exceeded (network layer, NT-08).

Passing the verifier means "well-formed and from that key". It does **not** mean "good"; that is section 7.

**Measured note (2026-11-30, NT-03a):** on the small test MLP a useful adapter moved weights by 7 % to 140 % of
their norm, so the 5 % default is a placeholder for the network path. It must be re-measured on real LLM adapters
before NT-08 (LoRA adapters on large models are usually a much smaller fraction). Local generations use 25 %.

### 5.4 Why this prevents code execution

- Safetensors is a JSON header plus raw little-endian numbers; reading it executes nothing (unlike pickle, CWE-502).
- The verifier never calls a converter, a Python process, a template engine or a shell.
- No field can name a file, a URL or a command. No tokenizer, chat template or config is ever taken from a peer
  (these are where prompt-injection and template-execution risks live).
- Updates are parsed in the runtime's Rust code with bounded allocations; a fuzz target (`fuzz/`) covers the parser
  (NT-02).

---

## 6. Network (opt-in public mode)

### 6.1 Identity

Each node has an Ed25519 key created from the OS random source, stored like the provenance key (0600 file in a 0700
folder, atomic write, never logged or served), separate from the media provenance key. Peer id = first 32 hex of the
SHA-256 of the public key. A node may rotate its key; reputation does not carry over (anti-whitewashing is section 9).

### 6.2 Discovery

- Peers publish **signed adverts** to one or more public discovery directories using the P2P-AI advert format, with a
  new `service: "nexus-train"` and the list of base-model hashes (topics) they train. No IP address in the advert when
  in relay-only mode.
- Directories are **not trust anchors**: the advert's signature is checked by every reader; a directory can hide peers
  but cannot forge them.
- Bootstrap: the user-configured directory list (default: the project's directory, once deployed) plus manually added
  peers. No hard-coded IPs.

### 6.3 NAT traversal over public STUN

- The node learns its public mapping with STUN Binding requests (RFC 8489) **from the same UDP socket** it will use for
  peer traffic (the TandemForge note: otherwise the mapping is useless).
- STUN servers come from the **master-signed STUN list** (`stuns.ts`) or the user's own list. Public STUN servers only
  reveal the node's public address to that server; no traffic is relayed through them.
- Hole punching uses the P2P-AI rendezvous (signed, host-bound, 120 s, single-use registrations) and ICE-style
  candidate pairing (RFC 8445). If punching fails, traffic goes through a **relay** (P2P-AI relays, or TURN, RFC 8656),
  which sees only ciphertext.
- Phase N1 runs the existing Go `p2preach` agent as a supervised helper; phase N4 ports it to Rust against the shared
  vectors.

### 6.4 Transport

- Every peer connection is mutually authenticated and encrypted: TLS 1.3 with the peer's Ed25519 key bound to the
  session (the P2P-AI node TLS pattern), or the WebRTC data channel's DTLS with the fingerprint signed by the peer key.
  TLS 1.2 is the floor; no plaintext mode exists.
- One connection per peer pair, bounded streams, message size cap (1 MiB per message, chunked fetches for files).

### 6.5 Protocol messages (all canonical JSON, signed, versioned)

| Message | Purpose | Bounds |
|---|---|---|
| `hello` | Peer id, protocol versions, topics | 4 KiB |
| `have` | Hashes of `.nxu` files offered for a topic, with manifest summaries | 64 entries |
| `want` | Request a file by hash | 8 in flight per peer |
| `chunk` | 256 KiB piece of a file, content-addressed (SHA-256 per chunk, list in the manifest's body hash tree) | rate-limited |
| `verdict` | Optional public signed statement "I verified / accepted / refused hash X, reason code Y" | 1 per hash per peer |

Messages carry no code and no free text; reason codes are an enum.

### 6.6 Rate limits and bounds (NIST SC-5, CWE-400, CWE-770)

Per peer: connections, messages per second, bytes per hour (default 512 MiB/h in, 256 MiB/h out), in-flight fetches.
Global: total bandwidth cap (`max_upload_kbps`, `max_download_kbps`), inbox size cap (counts toward the storage cap),
peer table cap, metered-connection detection (pause on metered by default).

---

## 7. Robust local aggregation

### 7.1 Rounds

Per topic (base-model hash), a node collects verified updates in its quarantine during a window (default 24 h), then
runs one aggregation round **locally**. No coordinator decides for everyone.

### 7.2 Aggregator

1. **Work on the effective delta** `ΔW = (alpha/r)·B·A` per target, not on `A` and `B` separately: averaging `A` and
   `B` independently is not the average of their products (a known LoRA federated-learning pitfall).
2. **Norm clipping** of each `ΔW` to the median norm of the round (bounds the influence of any one update).
3. **Robust combination**, configurable: coordinate-wise **trimmed mean** (default, trim 20 %), coordinate-wise
   **median**, or **Multi-Krum**; optional TIES-style sign election (already in `merge_native.rs`).
4. **Trust-scored weighting** (FLTrust idea): weight each update by cosine similarity to a delta the node computes on
   its own small trusted data, clipped at zero, so updates pointing away from the node's own direction count for nothing.
5. Re-factor the result back to rank `r` (truncated SVD) and write it as a candidate local generation.

### 7.3 Acceptance

The candidate goes through the same keep-or-drop gate as local training (section 4.4), plus **backdoor canaries**:
a fixed set of trigger-style probes whose answers must not change.

### 7.4 What this does and does not stop

- Bounds the effect of a minority of arbitrary updates when honest updates are similar enough (the usual
  assumption of trimmed mean / median / Krum).
- Does **not** guarantee detection of stealthy backdoors (model-replacement and distributed backdoor attacks are known
  to evade some robust aggregators), nor protect when bad peers are a majority of what a node sees. Hence: Sybil
  defenses (section 9), the canaries, small rank and norm caps, always-reversible generations, and a user-visible
  "network generations" switch that can disable everything learned from the network at once.

---

## 8. Privacy

- **Never shared**: prompts, conversations, datasets, documents, per-example gradients, embeddings of user data,
  file paths, user names. Enforced by the format (no field can hold them) and by the trainer (network mode exports
  only adapters trained on sources the user marked **shareable**; conversations can never be marked shareable in v1).
- **Gradient / weight leakage**: even adapters can leak training data (gradient inversion, membership inference). So
  network-shared adapters are trained with **DP-SGD** (per-example clipping + Gaussian noise) with a per-model privacy
  budget (default ε = 8 per 30 days, δ = 1/rows², tracked by an accountant; the manifest's `dp_epsilon_milli` is a
  claim, the local accountant is the truth for our own exports). Updates without DP can still be trained locally but
  are not offered on the network unless the user turns that off with a warning.
- **Network metadata**: peers see each other's IP unless relay-only mode is on. Topics reveal which base models a node
  trains; that is public by design and the consent screen says so.
- **Secure aggregation** (hiding individual updates from everyone) needs fixed cohorts and online coordination; it is a
  later research item (NT-12), not promised. Measured 2026-12-06 in
  [`research/nt12-secure-aggregation.md`](../research/nt12-secure-aggregation.md): not recommended for the public swarm.

---

## 9. Threat model

### 9.1 Assets

Model integrity (base and generations), the user's private data, the user's machine (no code execution, no disk
exhaustion), the node's signing key, network reputation, the user's bandwidth and IP privacy.

### 9.2 Attackers

A1 malicious peer sending crafted files; A2 Sybil swarm (many keys); A3 poisoning / backdoor peer with valid-looking
updates; A4 passive observer (on path or a peer) trying to learn user data; A5 malicious directory or STUN server;
A6 network DoS; A7 local malware with user rights (out of scope beyond file permissions); A8 a curious relay.

### 9.3 STRIDE

| Threat | Example | Controls | References |
|---|---|---|---|
| **S**poofing | Forged update or advert claiming another peer | Ed25519 signatures with domain prefixes, key-hash ids, mutually authenticated TLS 1.3 / DTLS | CWE-290, CWE-345, NIST IA-3, SC-8, ASVS V9 |
| **T**ampering | Modified chunk, replayed old update | Content hashes per chunk and body, signed manifest, `expires_at`, per-peer `issued_at` monotonicity | CWE-345, CWE-294, NIST SI-7 |
| **T**ampering (semantic) | Poisoned or backdoored delta | Base match, tensor allow-list, norm caps, robust aggregator, held-out + safety + canary gate, reversible generations | CWE-20, NIST SI-10, SI-7 |
| **R**epudiation | Peer denies sending a bad update | Signed updates and verdicts, local append-only audit (`security_events.rs`) | NIST AU-2, AU-10 |
| **I**nformation disclosure | Raw prompts sent; data reconstructed from adapters; IP exposed | Data-only format with no text fields, DP-SGD budget, shareable-source rule, relay-only mode, no secrets in logs | CWE-200, CWE-359, CWE-532, NIST SC-28 |
| **D**enial of service | Flood, huge files, decompression-style headers, slowloris | Size caps before parse, rate limits, timeouts, bounded tables, storage cap and free-space floor | CWE-400, CWE-770, CWE-409, NIST SC-5 |
| **E**levation of privilege | Pickle / template / converter execution; path traversal via names | Safetensors only, no executable fields, no paths in protocol, files stored by hash under a fixed folder, fuzzed parser | CWE-502, CWE-94, CWE-22, CWE-74 |
| Sybil | Thousands of keys outvote honest peers | Per-topic cap on how many updates from new keys enter a round, reputation that grows only with accepted-and-kept updates over time, optional proof-of-work on adverts, user allow-lists ("trusted peers only" mode), FLTrust weighting | — |
| SSRF / reflection | STUN or rendezvous used to hit internal hosts | Reuse the P2P-AI guards: public addresses only, one probe per target per minute | CWE-918, CWE-406 |
| Supply chain | A compromised dependency in the network stack | Minimal new crates, exact pins, `cargo audit`, SBOM, reuse ring already in tree | NIST SP 800-161, SLSA |

### 9.4 Residual risks (accepted until mitigated)

- Stealthy backdoors that pass canaries (7.4).
- DP with ε = 8 is meaningful but not strong; users who need stronger privacy must not enable sharing.
- Public topics and adverts reveal which models a node trains and when it is online.
- Directories and STUN servers learn the node's public address (relay-only hides it from peers, not from them).

---

## 10. Desktop app

A new **Network** view and a **Training** card in Model Workshop (`claude-ui/`, bridge methods in `claude-rust/core`):

- **Training card**: per-model passive-training switch, sources, schedule, budgets, the caps in effect, last runs with
  measured numbers, generations (enable, disable, delete), and "what ran" (native or external backend).
- **Network view** (shown even when off, with a big "Off" state and the consent button):
  - live peer table (peer id, topics, connection type direct / relay, reputation, bytes in / out);
  - topic list (base models) with update counts;
  - update feed: every `.nxu` seen, its manifest summary, verifier result and reason code, aggregation result;
  - traffic graph against the configured caps;
  - "public view" toggle that shows exactly what other peers can see about this node;
  - kill switch: stop network mode now; disable all network-learned generations.
- Consent screen: plain words on what is shared (adapters only), what is public (peer id, topics, offered hashes,
  verdicts), what is never shared, the privacy budget, bandwidth limits, and how to turn it off. Saving is a confirmed,
  audited sensitive action, like growth limits.

---

## 11. Developer API, CLI and SDK

All routes are on the runtime's HTTP server, loopback by default. Changing state needs the management token
(as `POST /v1/nexus/growth/limits` does); read-only routes are open on loopback.

| Route | Purpose |
|---|---|
| `POST /v1/nexus/updates/verify` | Verify a `.nxu` (path inside the models folder or upload); returns the verdict and reason codes. (NT-01) |
| `GET /v1/nexus/updates` | List local and quarantined updates. |
| `GET/POST /v1/nexus/training/passive` | Show / set passive training per model. (NT-03) |
| `GET /v1/nexus/training/runs` | Past runs with measured numbers. |
| `GET /v1/nexus/network/status` | Mode, consent, peers, topics, traffic. (NT-08) |
| `POST /v1/nexus/network/mode` | On / off (management token + stored consent). |
| `GET /v1/nexus/network/peers`, `/topics`, `/feed` | Transparency feeds; `feed` also as Server-Sent Events. |
| `GET /v1/nexus/network/public-view` | Exactly what peers see about this node. |

CLI (`nexus-runtime`):

```text
nexus-runtime update sign    --adapter A.safetensors --base B.gguf --out X.nxu      # NT-01
nexus-runtime update verify  X.nxu --base B.gguf                                   # NT-01
nexus-runtime update inspect X.nxu                                                 # NT-01
nexus-runtime passive  status | enable <model> | disable <model> | run-once <model> # NT-03
nexus-runtime update aggregate --base B.safetensors --inbox DIR --out Y.nxu        # NT-04 (built; GGUF bases later)
nexus-runtime net status | peers | topics | feed | up | down                       # NT-08
```

Docs per CLAUDE.md section 5: a feature page, a command page per command group, a config page per config file
(`passive-training.json`, `network-training.json`), and a file page for `.nxu`.

---

## 12. Configuration (planned keys)

| Key | Type | Default | Security note |
|---|---|---|---|
| `passive.enabled_models` | list of model ids | `[]` | Deny by default. |
| `passive.idle_minutes` | int 1-1440 | 10 | — |
| `passive.require_ac_power` | bool | true | — |
| `passive.max_minutes_per_day` | int | 120 | Resource cap (SC-5). |
| `passive.sources.<model>` | list | `[]` | Conversations need a separate switch. |
| `passive.max_generations` | int 1-64 | 8 | Storage cap still applies. |
| `network.enabled` | bool | false | Needs a stored, current consent record. |
| `network.directories` | list of https URLs | project directory | https only, public hosts only (CWE-918). |
| `network.stun_servers` | list | signed list | — |
| `network.relay_only` | bool | false | true hides IP from peers. |
| `network.trusted_peers_only` | bool | false | Allow-list mode. |
| `network.max_upload_kbps` / `max_download_kbps` | int | 512 / 2048 | — |
| `network.share_updates` | bool | false | Receive-only until the user opts in to share. |
| `network.require_dp` | bool | true | Refuse to share non-DP adapters. |
| `network.dp_epsilon_budget_milli` | int | 8000 | Per model per 30 days. |
| `aggregate.method` | `trimmed_mean` / `median` / `multi_krum` | `trimmed_mean` | — |
| `aggregate.max_rel_norm_milli` | int | 50 | Verifier norm cap. |

Every key is documented in `docs/configuration/` when its code lands. No key holds a secret; the signing key is a file.

---

## 13. Roadmap summary

See [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md) for the checklist, acceptance tests and
status. Order: NT-00 this design → NT-01 `.nxu` format, signer, verifier → NT-02 fuzzing → NT-03 passive scheduler under
caps → NT-04 local robust aggregator → NT-05 `.nxm` generations → NT-06 DP-SGD → NT-07 native LLM LoRA training →
NT-08 network N1 (sidecar reach, LAN / two-node lab) → NT-09 desktop panels → NT-10 public mode beta → NT-11 native
Rust reach → NT-12 research items.

---

## 14. Limitations and known risks

- Internet bandwidth makes this an adapter-sharing network, not a big-model training cluster.
- Robust aggregation helps against a minority of bad updates; it is not a proof against all poisoning (7.4).
- Peers with different hardware produce slightly different floating-point results; the verifier checks bounds, not
  bit-exact reproducibility, so a "proof that training happened" is out of scope (verifiable-training methods such as
  TOPLOC target inference / RL rollouts and are research items here).
- The first network phase depends on the Go `p2preach` helper, a second language runtime on the machine.
- Until NT-07, passive LLM training relies on external reviewed tools the user installs.

## 15. References (public)

- McMahan et al., 2017, *Communication-Efficient Learning of Deep Networks from Decentralized Data* (FedAvg).
- Blanchard et al., 2017, *Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent* (Krum).
- Yin et al., 2018, *Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates* (median, trimmed mean).
- Cao et al., 2021, *FLTrust: Byzantine-robust Federated Learning via Trust Bootstrapping*.
- Bagdasaryan et al., 2020, *How To Backdoor Federated Learning*.
- Fung et al., 2020, *The Limitations of Federated Learning in Sybil Settings* (FoolsGold).
- Zhu et al., 2019, *Deep Leakage from Gradients*.
- Abadi et al., 2016, *Deep Learning with Differential Privacy* (DP-SGD); McMahan et al., 2018, *Learning
  Differentially Private Recurrent Language Models* (DP-FedAvg).
- Bonawitz et al., 2017, *Practical Secure Aggregation for Privacy-Preserving Machine Learning*.
- Hu et al., 2021, *LoRA: Low-Rank Adaptation of Large Language Models*; Yadav et al., 2023, *TIES-Merging*.
- Douillard et al., 2023, *DiLoCo*; Jaghouar et al., 2024, *OpenDiLoCo* ([arXiv 2407.07852](https://arxiv.org/abs/2407.07852));
  Prime Intellect, 2025, *INTELLECT-2* ([arXiv 2505.07291](https://arxiv.org/abs/2505.07291)).
- Recent robust-FL work under heterogeneity, e.g. [arXiv 2508.03579](https://arxiv.org/abs/2508.03579).
- IETF RFC 8489 (STUN), RFC 8445 (ICE), RFC 8656 (TURN), RFC 8446 (TLS 1.3), RFC 8032 (Ed25519).
- libp2p releases and advisories: [libp2p blog](https://blog.libp2p.io/), [CVE-2026-61544 on OSV](https://osv.dev/vulnerability/CVE-2026-61544).

## 16. Dependencies and CVE status

- This design adds **no dependency**. NT-01 to NT-04 are planned with crates already in the tree (`ring` 0.17.14,
  `serde_json`, `sha2`, `hex`).
- Checked 2026-11-30 (live lookup, OSV): rust-libp2p's `libp2p-quic` before 0.13.1 is affected by CVE-2026-61544
  (remote panic, CVSS v4 8.2); `libp2p-webrtc` is published separately from the `libp2p` umbrella crate (removed from it
  in 0.52 while alpha). This is part of why NTD-04 reuses the P2P-AI stack first. Any network crate added later is
  checked with `cargo audit` and OSV at that time and recorded in `docs/SECURITY-LOG.md`.

## 17. Training 600B-class models over the network (owner request, 2026-11-30)

The owner asked for live training of models around 600B parameters over the STUN network, with lossless compression
(several passes if that helps) and safe, slice-swept execution so no machine is overloaded.

### 17.1 What moves on the wire

Full weights or full gradients of a 600B model (about 1.2 TB in bf16) cannot move between home connections every round.
What moves is the **adapter delta** (NTD-01). Estimated for DeepSeek-V3/R1 (671B, 61 layers, hidden 7168, MLA attention,
256 routed experts), rank 8, bf16:

| Adapter scope | Parameters | Raw size | After lossless pass (measured ratio 1.46x) |
|---|---|---|---|
| MLA attention only (`q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj`, `o_proj`) | ~49 M | ~98 MB | ~67 MB |
| Attention + all routed experts (gate/up/down) | ~3.3 B | ~6.6 GB | ~4.5 GB |

So attention-only adapters are practical per round over STUN or a relay. Expert adapters are shared **a few experts at a
time** (expert-sliced updates: each `.nxu` covers a subset of experts, the aggregator combines per expert).

### 17.2 Compression, measured (2026-11-30, 4 M bf16 values shaped like LoRA factors)

| Method | Ratio |
|---|---|
| zlib level 9 | 1.26x |
| lzma | 1.40x |
| bz2 | 1.45x |
| byte-shuffle (split high and low bytes) + lzma | 1.46x |
| the same, compressed a second time (lzma or zlib) | 1.46x (no gain) |
| next round sent as XOR against the previous round, shuffled + lzma | 1.80x |

**Decision NTD-11:** one lossless pass, not several. After a good pass the output is close to random, so a second
compressor finds nothing (measured above). The gains come from (1) byte-shuffling so the exponent bytes compress well,
(2) sending the **difference from the previous round** a peer already holds, and (3) keeping the payload small (rank,
target choice, expert slicing). Lossy, bounded options (int8 factors, top-k sparsification with error feedback,
2x to 50x) stay **off** unless the owner turns them on; they are lossless only in name otherwise.

**Real adapters (NRT-11 hand-off, 2026-12-07,** [`2026-12-07_205935Z_runtime-adapter-export_d763703`](../../HistoryTest/runs/2026-12-07_205935Z_runtime-adapter-export_d763703/RUN.md)**):** a rank-8
LoRA on Qwen 2.5 0.5B (4,399,104 trainable values, all attention and MLP projections), signed `.nxu`, packed with the
shipped `.nxz` codecs (shuffle + DEFLATE level 9):

| Export | `.nxu` | `.nxz` codec 1 (shuffle) | `.nxz` codec 2 (XOR with the previous round, 2 steps later) |
|---|---|---|---|
| f32 | 17,637,648 B | 14,836,789 B (1.19x) | 15,144,952 B (1.16x) |
| bf16 | 8,839,448 B | 6,033,558 B (1.47x) | 6,338,141 B (1.39x) |

Findings for the network plan: bf16 export plus codec 1 is the best lossless form (2.9x smaller than raw f32). On a
real adapter a round only two optimiser steps after the last one changes almost every value, so the XOR delta is
slightly **larger** than codec 1, unlike the synthetic 1.80x above; senders should pack both and send the smaller (or
use codec 2 only for rounds far apart in training, to be measured). DEFLATE is below the lzma ratios above.

### 17.3 Format and safety of compressed updates (NT-13)

- A compressed `.nxu` is a wrapper: a small fixed header (magic, codec id, exact uncompressed size, SHA-256 of the
  uncompressed `.nxu`), then the compressed bytes. The receiver checks the declared size against its cap **before**
  decompressing, decompresses into a buffer of exactly that size, refuses any extra or missing byte, then checks the
  hash and runs the normal verifier. This stops decompression bombs (CWE-409) and keeps the signature over the
  uncompressed, canonical file.
- Codec (chosen in NT-13, 2026-11-30): byte-shuffle + DEFLATE level 9 with `miniz_oxide` 0.9.1 (pure Rust,
  `forbid(unsafe_code)`, no advisories). `ruzstd` and `lz4_flex` were not chosen because of their recent
  decompression advisories (RUSTSEC-2026-0344, RUSTSEC-2026-0041) and, for LZ4, a lower ratio. Format:
  [`files/nxz-format.md`](../files/nxz-format.md).
- Delta rounds reference the previous `update_id`; a receiver without it asks for the full file.

### 17.4 Training at this size (runtime side)

Owned by the **Build full native NEXUS runtime** thread: NRT-9 native backward + LoRA (this design's NT-07 kernels),
NRT-10 slice-swept training (stream layer slices under the memory arbiter's budget so a 600B MoE `.nxm` trains adapters
on one machine without overloading it), NRT-11 adapter export through `nxu::build_update`. Exact MLA target names:
`q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj` (added to the `.nxu` allow-list in NT-14).

Honest limits: one slice-swept training step on a 600B model streams the whole model from disk, so steps are slow
(minutes each on an NVMe drive); that is why rounds are long (DiLoCo-style many local steps, rare sharing) and why only
adapters travel. Aggregation of 600B-size targets works on the LoRA factors directly (NT-14b): Gram-matrix norms, distances and
trust cosines, Multi-Krum selection and an exact rank-r re-factoring of the weighted mean, so memory stays the size
of the updates, never `out × in`.

Splitting one model's layers across several peers (pipeline training over the internet) is a research
item (NT-12), not planned for shipping.
