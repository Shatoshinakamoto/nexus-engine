# .nxm v2 per-segment encryption (fourth mode CAP-028)

## 1. Overview

`crates/nexus-ollama/src/nxm_segment_crypto.rs` encrypts chosen segments of a `.nxm` v2 container
(for example SEG 4 engrams and SEG 7 adapters) while the base weights (SEG 2) and the readable superblock and
execution DAG (SEG 0/1) stay plain. Any single 4096-byte page can be decrypted on its own, so a loader never has to
decrypt a whole segment or file before it can map it. Opt-in: nothing in the runtime encrypts by default.

## 2. How it works

```mermaid
flowchart LR
  K[32-byte master key<br/>held by the caller] --> H[HKDF-SHA256<br/>salt = random 32 bytes per envelope<br/>info = segment index]
  H --> G[AES-256-GCM key]
  P[segment bytes] --> C[split into 4096-byte pages]
  C --> E[seal each page<br/>nonce = page index<br/>AAD = segment, page, length, count]
  G --> E
  E --> V[envelope: magic, salt, length, count, pages+tags]
  V --> M[container: segment replaced, mask bit set, Merkle root resealed over ciphertext]
```

Envelope layout (little-endian): `NXSEGv1\0` (8) | salt (32) | plaintext length u64 | page count u64 | pages, each
ciphertext (up to 4096 bytes) followed by a 16-byte GCM tag. API: `SegmentMasterKey::{generate, from_bytes}`,
`encrypt_segment`, `decrypt_segment_page`, `decrypt_segment`, `envelope_page_count`, and on
`NxmV2Container`: `encrypt_segments(key, mask)`, `decrypt_segment_page(key, idx, page)`, `decrypt_segment(key, idx)`.

## 3. How it is secure

- **Authenticated encryption (NIST SC-28, SC-13, SP 800-38D):** AES-256-GCM per page; any changed bit, swapped page,
  edited header, truncated or extended envelope, wrong key or wrong segment index fails closed (CWE-345).
- **No nonce reuse (CWE-323):** every encryption draws a fresh 32-byte salt from the OS CSPRNG, so the HKDF-derived
  key is new each time and the page index nonce is unique under it.
- **Key handling (NIST SC-12, CWE-532):** the master key is never stored in the container, is wiped with volatile
  writes on drop and prints as `<redacted>`.
- **Input validation (CWE-20, CWE-125, CWE-190, CWE-400):** header fields are checked before any page is read,
  offsets use checked arithmetic, segments over 64 GiB are refused.
- **Integrity without the key (NIST SI-7):** the container's global Merkle root covers the ciphertext and the mask.
- **Deviation:** the encyclopedia names AES-256-XTS or ChaCha20. XTS is not authenticated and this project prefers
  AES-GCM, so GCM is used; the cost is 16 bytes per 4096-byte page (0.39 %).

## 4. How to use it

```rust
use nexus_ollama::nxm_segment_crypto::SegmentMasterKey;
let key = SegmentMasterKey::generate()?;           // or from_bytes(&32_bytes_from_your_secret_store)
container.encrypt_segments(&key, 0b1001_0000)?;   // SEG 4 and SEG 7
let bytes = container.to_page_aligned_bytes()?;   // write to disk
let c = NxmV2Container::from_page_aligned_bytes_verified(&bytes)?; // checks the root, no key needed
let page = c.decrypt_segment_page(&key, 4, 0)?;   // one 4 KiB page
```

Keep the master key in a secrets manager or OS key store; never in the model folder.

## 5. Dependencies

`ring` 0.17.14 (already pinned in the workspace for Ed25519): AES-GCM, HKDF, CSPRNG. OSV query on 2026-12-07
returned no advisories for ring 0.17.14 (RUSTSEC-2025-0009 affected versions before 0.17.12).

## 6. Limitations and known risks

- No key rotation helper yet: re-encrypt by decrypting with the old key and encrypting with the new one.
- Pages are decrypted in user-space memory, not "in registers upon DMA read" as the encyclopedia describes.
- The runtime loader does not yet read encrypted segments; this is the container primitive only.

## 7. Troubleshooting

- "SEG 0 and SEG 1 must stay readable": remove bits 0 and 1 from the mask.
- "segment page failed authentication": wrong key, wrong segment index, or damaged bytes; do not use the page.
- "segment envelope length does not match its header": the file was truncated or appended to.

## 8. Test evidence

- [`HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd`](../../HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd) (`cap028_selective_segment_encryption_page_random_access`)
