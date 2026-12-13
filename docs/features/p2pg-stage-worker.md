# NEXUS stage worker for P2P-AI split sessions (ADR-038 phase E4)

## 1. Overview

P2P-AI can split one model across two computers: the **head** node runs the first layers (and the tokenizer), the
**tail** node runs the rest plus the output head, and only the residual stream crosses the network. Until now both
halves had to be the C++ runtime in the P2P-AI repository (`p2p_stage_head`, `p2p_stage_worker`). Phase E4 of
P2P-AI's ADR-038 ("NEXUS Engine as the network's runtime", choice X2) adds a NEXUS implementation of both halves:

- `nexus-runtime stage worker ...`: the tail, a drop-in for `p2p_stage_worker`.
- `nexus-runtime stage head ...`: the head, a drop-in for `p2p_stage_head` (`--mode once` and the p2pshard
  `--mode serve` protocol).

Same flags, same key, trust and ledger files, same wire protocol. A NEXUS head can pair with a C++ tail and the other
way round, so the P2P-AI gateway can pick an engine per pipeline (phase E5) without changing plans or certificates.
The layers run on the NEXUS engine's layer-range path (`forward_token_layers`, the same one the peer swarm's
`SWM-11` stages use).

## 2. How it works

```mermaid
sequenceDiagram
  participant G as P2P-AI gateway
  participant H as head (stage 0)
  participant T as tail (stage 1)
  G->>H: plan_b64 (Ed25519-signed P2PGPU-PLAN-V1)
  H->>H: verify plan, load model (SHA-256 pinned), tokenize
  H->>T: mTLS 1.3 handshake (SPIFFE ids, pinned CA)
  H->>T: Hello seq 0 = seal(plan)
  T->>T: TLS id == plan head, Open signature, gateway signature, TTL, digest, layers, ledger
  T-->>H: Ack seq 0 = seal(session)
  loop prompt chunks, then one token per step
    H->>T: Activation seq n = seal(n_past, n_tokens, n_embd, f32 residuals)
    T-->>H: TokenEvent seq n = seal(pos, greedy token)
  end
  H->>T: Cancel = seal(empty)
```

Components:

| Piece | File | Role |
|---|---|---|
| Protocol crate | `crates/nexus-p2pg/` | `P2PG` v0.1 frames, `P2PGPU-PLAN-V1` plans and authorization, `P2PGPU-STAGE-V1` seals, activation codec, plan ledger, seed and trust files, SPIFFE ids, the head serve protocol. No sockets, no model. |
| TLS channel | `crates/nexus-runtime/src/p2pg_tls.rs` | rustls TLS 1.3, client certificates required, CRL, dialed-IP check, SPIFFE peer id, framed send/receive with deadlines. |
| Stages and CLI | `crates/nexus-runtime/src/p2pg_stage.rs` | `NexusStage` (layer range of a NEXUS engine model), `StageServer` (tail), `StageHead`, the two commands. |
| Vectors | `crates/nexus-p2pg/tests/vectors/` | `plan-v1.txt` and `frames.txt`, copied unchanged from `P2P-AI-Distributed/CPP/protocol/examples/` (Go gateway / C++ runtime vectors). |

The wire format and every check mirror `P2P-AI-Distributed/CPP/runtime/src/stage_protocol.cpp` (reference) and
`protocol/protocol-v0.1.md`, `protocol-v0.2.md` section 7 in the P2P-AI repository.

## 3. How it is secure

Threat model (STRIDE): an attacker on the network, a node with a valid certificate trying to act as another node,
a replayed or tampered plan, a malicious peer sending malformed frames, a curious peer reading logs.

| Threat | Control | Reference |
|---|---|---|
| Spoofing a stage | mTLS 1.3, client certificate required from the pinned CA; the certificate's one SPIFFE URI SAN must equal the plan's peer id for the other stage; every message Ed25519-sealed by the plan's peer | CWE-287, CWE-290, CWE-295, NIST IA-3 |
| Tampered plan / engine downgrade | Gateway Ed25519 signature over canonical bytes; only canonical encodings accepted; messages bound to the plan hash | CWE-345, CWE-347 |
| Replay | Strict sequence numbers, `n_past` continuity, replay cache plus persistent owner-only ledger; replay check, authorization and ledger record under one lock | CWE-294, CWE-362 |
| Burning a plan without the head key | The head's signature over the Open is checked before the plan is consumed | CWE-345 |
| Signing oracle | Before the Open verifies, refusals are an unsigned one-byte code; afterwards sealed `u16` codes | protocol-v0.2 s7 |
| Malformed frames, memory exhaustion | Header checked before the payload is read; payload cap from the limits; activation sizes checked before allocation; non-finite values refused; context cap; session slots bounded (no accept while all are busy) | CWE-20, CWE-130, CWE-400, CWE-770 |
| Swapped model file | SHA-256 of the file checked before the engine parses it; plans must name the same digest | CWE-494 |
| Information leaks | Error frames carry codes only; peer strings sanitized in logs; prompts only from files or stdin and never logged; model output stripped of terminal control characters | CWE-209, CWE-117, CWE-214, CWE-532, CWE-150 |
| Key files | Seed must be owner-only (0600; on Windows only this account, SYSTEM and Administrators in the DACL), trust file not writable by others (Windows: other accounts may hold read rights only), checked on the open handle; seed wiped after use; plan ledger owner-only (0600 / protected owner-only DACL) | CWE-732, CWE-367, CWE-226 |
| Weak crypto | TLS 1.3 only (rustls, ring provider); Ed25519 and SHA-256 from ring | NIST SC-8, SC-13, SP 800-52r2 |

Fuzz targets: `fuzz/fuzz_targets/fuzz_p2pg_frame.rs` (frames round-trip) and `fuzz_p2pg_plan.rs` (plans raw and
base64, activations, error bodies, token events, SPIFFE ids, certificate SAN walk, serve request lines).

Writing code to these controls does not by itself make a deployment compliant with any standard; that needs an
assessment.

## 4. How to use it

1. Get the same files a C++ stage needs (see P2P-AI `docs/files/stage-worker-files.md`): the cluster CA, a node
   certificate with `subjectAltName=IP:<node ip>,URI:spiffe://<trust-domain>/peer/<node-id>`, its key, an Ed25519
   seed (64 hex, mode 0600) and a trust file with the gateway's and the other stage's public keys.
2. Print this node's public key for the other side's trust file:
   `nexus-runtime stage print-public-key node-b.seed`
3. Start the tail:

```bash
nexus-runtime stage worker --listen 0.0.0.0:7400 --ca ca.pem --cert node-b.pem --key node-b.key \
  --trust-domain p2p.local --peer-id node-b --identity-seed node-b.seed --trust trust.txt \
  --trusted-gateway gw-1 --ledger node-b.ledger --model qwen2.5-0.5b-instruct-q8_0.gguf \
  --model-sha256 <hex> --layers 12:24 --sessions 2
```

4. Run a head with a plan from the gateway (`POST /v1/admin/plans`, field `plan_b64`):

```bash
nexus-runtime stage head --connect 10.0.0.2:7400 --ca ca.pem --cert node-a.pem --key node-a.key \
  --trust-domain p2p.local --peer-id node-a --identity-seed node-a.seed --trust trust.txt \
  --trusted-gateway gw-1 --model qwen2.5-0.5b-instruct-q8_0.gguf --model-sha256 <hex> \
  --plan plan.b64 --prompt-file prompt.txt --max-new-tokens 64
```

Every flag: [docs/commands/stage.md](../commands/stage.md).

## 4a. Latent thought packets between NEXUS peers (porting plan C1, 2026-12-08)

Two NEXUS peers can exchange fourth-mode `LatentThoughtPacket`s (the 512-D anchor vector, `NXLP\x00\x01`, CAP-406)
on the same mutual TLS 1.3 channel (`p2pg_tls::Channel`) the stage protocol uses.

* **Frame:** the normal 32-byte P2PG header with type `0x4E01` (`nexus_p2pg::latent::LATENT_TYPE`), outside P2P-AI's
  table (1..12). The C++ reference and `frame::decode_header` refuse it as an unknown type, so a C++ stage closes the
  channel instead of misreading it; `Channel::send_latent` / `recv_latent` send and accept latent frames only.
* **Payload:** `body || Ed25519 signature`. Body = `str sender_slice_id | str nxlp | u16 n | n x str provenance_id`;
  signed over `str("NEXUS-P2PG-LATENT-V1") | u16 type | u64 session | u64 seq | u32 len | body`. The NXLP bytes are
  byte-identical to `LatentThoughtPacket::to_wire_bytes` (a test checks it) and decoded strictly (exact length,
  finite values, sigma >= 0).
* **Runtime:** `nexus_runtime::p2pg_latent::{LatentSender, LatentReceiver}`. The receiver checks the signature
  against the channel's **TLS peer id** (never a name in the packet), then the session's sequence (first 0, then +1).
  Ids leaving the machine pass `mesh_egress` path `latent_packet` (refuse on a credential marker). Only
  `sigma_epistemic` travels from the estimate; the receiver recomputes the rest.
* **Limits** (`LatentLimits`, defaults): dimension 1..4096, ids 1..128 bytes of `[A-Za-z0-9._:/-]`, up to 32
  provenance ids; the channel's payload cap is `latent_max_payload(limits)` (20,824 bytes), checked from the header.
* **Ciphers:** TLS 1.3 negotiates AEAD suites only (AES-GCM or ChaCha20-Poly1305). The plan names
  ChaCha20-Poly1305; the project rules list it as non-FIPS, so AES-GCM stays allowed (the stricter rule wins).
* **Opt-in:** nothing opens a latent channel by itself; it is a library API for callers that already hold an
  authenticated channel to a NEXUS peer. `.nxm` slice pieces keep travelling on the swarm transport
  ([peer-swarm.md](peer-swarm.md): QUIC + TLS 1.3, mutual Ed25519 keys).

```rust
// Sender (node-a), on a connected Channel bound to session 7:
let mut tx = LatentSender::new(my_identity, LatentLimits::default());
tx.send(&mut channel, &thought, 5_000)?;
// Receiver (node-b): give the channel rx.max_payload() as its cap, then
let mut rx = LatentReceiver::new(verifier_from_trust_file, LatentLimits::default());
let thought = rx.recv(&mut channel, 5_000)?; // any error: close the channel
```

Tests: `cargo test -p nexus-p2pg --lib latent` (round trip, tamper, wrong signer/session/sequence, malformed bodies,
cap) and `cargo test -p nexus-runtime --test p2pg_stage latent` (real mutual TLS 1.3 on loopback: in-order delivery,
replay refused, a key that is not the TLS peer's refused, a stage frame on a latent channel refused).

## 5. Dependencies

No new third-party crate. Checked in `Cargo.lock` on 2026-12-07; all were already locked:

| Crate | Version | Purpose | CVE check (2026-12-07) |
|---|---|---|---|
| rustls | =0.23.46 (workspace, ring provider) | TLS 1.3 | OSV querybatch 2026-12-07: no advisory |
| rustls-webpki | 0.103.17 (via rustls) | certificate chain, CRL | OSV querybatch 2026-12-07: no advisory |
| ring | =0.17.14 (workspace) | Ed25519, SHA-256 | OSV querybatch 2026-12-07: no advisory |
| crc32fast | =1.5.6 | frame CRC (not a security control) | OSV querybatch 2026-12-07: no advisory |
| base64 | =0.22.1 | plan_b64, ChatML turns | OSV querybatch 2026-12-07: no advisory |

## 6. Limitations and known risks

- **Two stages only**, like the C++ runtime (more stages: phase E8).
- **CPU only.** `--backend` other than `cpu` is refused (fail closed); GPU work follows the GPU safety rules and needs
  the owner's yes.
- **Whole-model load.** The NEXUS engine maps the whole model file; only the stage's layers are computed. Memory use
  is higher than the C++ stage, which loads only its tensors. Memory-mapped weights that are never touched stay on
  disk.
- **URI name constraints.** rustls/webpki refuses a CA certificate with a critical URI name constraint (it does not
  implement them, fail closed). P2P-AI's `p2psplit` helper CA sets one, so a NEXUS stage cannot yet join a p2psplit
  session; the shard (two-computer) PKI from `shard_e2e.py` works. Fix planned in phase E5 (drop the URI constraint
  from the helper CA, keep DNS and IP constraints).
- **Unix and Windows.** Seed and trust file checks use Unix mode bits, or on Windows the owner and DACL of the open
  handle with the same rules as the C++ `secure_file.cpp` (`crates/nexus-p2pg/src/winacl.rs`, added 2026-12-13 after
  PC run NTI-PC-92 stopped at "permission checks are not implemented on this platform yet"). Other systems still
  refuse to start (fail closed). The Windows path is compile- and lint-checked in the cloud; its first real run is
  NTI-PC-92 on the owner's PC.
- **Different kernels, same tokens.** NEXUS and llama.cpp do not produce bit-identical residuals; conformance is on
  greedy tokens. A mixed pair can drift from a pure pair late in a long answer.
- **Privacy.** The tail sees residuals from which prompt content can be inferred (same as the C++ pair); use only
  tails you trust with the prompt.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `TLS: failed to load CA cert` | `--ca` is not a PEM certificate file. |
| Handshake failed in the worker log | The head's certificate is not from `--ca`, has no single SPIFFE URI SAN, or is in another trust domain. A CA with URI name constraints is refused (see limitations). |
| Head reports `NotAssigned` | The plan gives the tail other layers than `--layers`, or the certificate id is not the plan's head. |
| Head reports `PlanReplay` | A plan is single-use; ask the gateway for a new one. |
| `--identity-seed: file must not be readable...` | `chmod 600` the seed. |
| `file must be accessible only by this account, SYSTEM and Administrators` (Windows) | The seed's ACL lets another account in (often inherited from a shared drive such as `A:`). Run `icacls FILE /inheritance:r /grant:r %USERNAME%:F`. |
| `file must be writable only by this account, SYSTEM and Administrators` (Windows) | Another account can change the trust file. Same `icacls` command, or remove that account's write right. |
| `model file does not match --model-sha256` | Wrong file or digest; `sha256sum` the GGUF. |

## 8. Test evidence

- [`HistoryTest/runs/2026-12-07_073333Z_p2pg-stage_9198954`](../../HistoryTest/runs/2026-12-07_073333Z_p2pg-stage_9198954/RUN.md): `cargo test -p nexus-p2pg` (13: plan vector
  decode/verify/hash/authorize, 12 frame vectors, seals, ledger, files, SPIFFE, serve lines) and
  `cargo test -p nexus-runtime --test p2pg_stage` (6 loopback mutual-TLS tests). 19 passed, 0 failed.
- [`HistoryTest/runs/2026-12-07_073727Z_p2pg-stage-e2e_9198954`](../../HistoryTest/runs/2026-12-07_073727Z_p2pg-stage-e2e_9198954/RUN.md): `scripts/p2pg_stage_e2e.py`, qwen2.5 0.5B q8_0,
  every NEXUS/C++ pairing (exit 0, ChatML answers identical, pure pairs equal their single-process references,
  mixed pairs drift after ~15-20 tokens), replay refused. The C++ binaries were built against llama.cpp from
  llama-cpp-python 0.3.38, not the pinned commit: repeat on the PC with the pinned build.
