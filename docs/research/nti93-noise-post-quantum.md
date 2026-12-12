# NTI-93: a post-quantum hybrid for NEXUS's Noise channels (study)

Row `NTI-93` of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), follow-up of the
[NTI-24 inventory](nti24-post-quantum-inventory.md). Gate: a reviewed design and an interop test plan. Written
2026-12-12 from the source of `snow` 0.10.3 and `aws-lc-rs` 1.19.0 in the local cargo registry and the two NEXUS
users of Noise.

## 1. The two channels

| Channel | Pattern | What it protects | Lifetime of the secret |
|---|---|---|---|
| `nexus-mesh` `transport.rs` (private knowledge mesh, Domain VI) | `Noise_IK_25519_ChaChaPoly_SHA256` over TCP + an Ed25519 channel binding | passages and queries between a person's own devices | long: mesh content can stay sensitive for years |
| `nexus-runtime` `notify_push.rs` (push notifications to a paired device) | `Noise_N_25519_ChaChaPoly_SHA256`, one-way sealed messages | short notices | short |

Both rest on X25519 only. A recorded mesh session could be decrypted later by a quantum attacker
(harvest-now-decrypt-later); push notices are low value.

## 2. Options

| Option | How | Verdict |
|---|---|---|
| A. snow's built-in HFS (`Noise_IKhfs_25519+Kyber1024`) | snow features `hfs` + `pqclean_kyber1024` | **No.** It is round-3 **Kyber1024** through the `pqcrypto-kyber` crate, not FIPS 203 ML-KEM; that crate line is superseded, and the HFS pattern is a draft Noise extension. Pre-standard crypto fails SP 800-131A and FIPS 140-3 expectations. |
| B. ML-KEM-768 step inside the Noise channel | after the IK handshake, the initiator sends a fresh ML-KEM-768 encapsulation key over the encrypted channel; the responder encapsulates; both derive `k = HKDF-SHA256(salt = handshake hash, ikm = ML-KEM shared secret, info = "nexus-mesh-pq-v1")` and wrap every later frame in a second ChaCha20-Poly1305 layer keyed by `k` (counter nonces, one key per direction) | **Recommended for the mesh.** Stays as strong as today's Noise if ML-KEM fails, gains ML-KEM if X25519 falls; binds to the handshake hash so a man-in-the-middle cannot splice; one extra round trip and 1,184 + 1,088 bytes once per connection. `snow` cannot take an external key into its own CipherState, hence the second AEAD layer. |
| C. Move the mesh to TLS 1.3 with X25519MLKEM768 | rustls on aws-lc-rs (`NTI-92`) with the mesh's Ed25519 identities as raw public keys or self-signed certs | Possible later; larger change (identity model, framing) and depends on `NTI-92`. |
| D. Push notices: hybrid sealed box | publish an ML-KEM-768 key next to the X25519 key at pairing; sender encapsulates and mixes the secret into the Noise_N payload key the same way as B | Low priority (short-lived notices); do after B. |

**ML-KEM library:** `aws-lc-rs` 1.19.0 `kem::ML_KEM_768` (stable API, FIPS build available, already shipped in the
`claude-rust` apps, so its Windows build is proven). The pure-Rust `ml-kem` crate (0.3.8 on crates.io, 2026-12-12)
is pre-1.0; keep it as a fallback only for targets where the C build is a problem.

## 3. Design for option B (mesh)

1. Version flag: a `pq: 1` field in the existing Ed25519 channel-binding message, so old peers keep working
   (classical) and new peers upgrade; a peer that announced `pq: 1` and then skips the step is refused
   (downgrade protection, CWE-757).
2. Messages: `PQ_EK {ek: 1184 bytes}` initiator → responder; `PQ_CT {ct: 1088 bytes}` responder → initiator; both
   inside the Noise transport.
3. Keys: HKDF as above, split into `k_i2r` and `k_r2i`; nonces are 64-bit counters; a counter overflow closes the
   connection.
4. Secrets are zeroised after use; decapsulation failures close the connection with a fixed error (no oracle).
5. Settings: on by default once both ends support it; a switch only for testing, labelled insecure.

## 4. Interop test plan (gate)

- Two in-process peers, both `pq: 1`: frames decrypt; a recorded transcript replayed with a different ML-KEM
  ciphertext fails.
- `pq: 1` initiator against a classical responder: classical connection, logged as classical.
- Downgrade: a responder that announced `pq: 1` but never answers `PQ_CT` is refused within the timeout.
- Bit flips in `ek`, `ct` and in wrapped frames are refused.
- Cost measurement: handshake time and bytes, before and after, on the mesh's existing loopback test.

## 5. Order

`NTI-92` first (puts aws-lc-rs into the root workspace), then option B in `nexus-mesh`, then option D.
