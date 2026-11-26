## 2026-11-26T15:05:47Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust/Cargo.lock (565 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (101 packages); research/weight-compiler/requirements.txt (0 packages)
- Packages scanned: 796 unique; queried live: 796; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-11-26T15:06:35Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust/Cargo.lock (565 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (101 packages); research/weight-compiler/requirements.txt (0 packages)
- Packages scanned: 796 unique; queried live: 796; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-11-26T15:06:44Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust/Cargo.lock (565 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (101 packages); research/weight-compiler/requirements.txt (0 packages)
- Packages scanned: 796 unique; queried live: 796; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf WITHDRAWN)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-11-26T15:07:54Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust/Cargo.lock (565 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (100 packages); research/weight-compiler/requirements.txt (0 packages)
- Packages scanned: 795 unique; queried live: 795; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf WITHDRAWN)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-11-26T21:57:55Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust/Cargo.lock (565 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (100 packages); research/weight-compiler/requirements.txt (0 packages)
- Packages scanned: 795 unique; queried live: 795; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf WITHDRAWN)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-11-26 — UNX-SEC-04 signature-library advisory check (mode: live)

- Scope: the `.nxm` v2.1 signature module `crates/nexus-ollama/src/crypto_p256_jcs.rs`
  (`UNX-SEC-04`) and its dependency set.
- Library choice: **zero external crypto crates**. ECDSA P-256 (FIPS 186-5, SHA-256,
  RFC 6979 deterministic nonces), SEC1 curve-membership validation and the RFC 6962
  Merkle tree are implemented in-tree; the only dependencies the module pulls are the
  workspace-pinned `serde`, `serde_json`, `sha2` and `hex`.
- Pinned versions (root `Cargo.lock`): serde 1.0.229, serde_json 1.0.154, sha2 0.10.9,
  hex 0.4.3.
- Advisory verdict (live GHSA query of the same day, recorded by the UNX-SEC-11 scan
  entries above): **none of these four crates carries an advisory**; the only
  advisories in the whole workspace are `cargo|glib|0.18.5` (GHSA-wrw7-89jp-8q8g) and
  `npm|picomatch|4.0.7` (GHSA-fc5q-39xc-vjpf, withdrawn), neither in the signature
  module's dependency set.
- Design review pointers: page 05 §6.6 (signature structure, algorithm allow-list,
  `UNX-D4` P-256/SHA-256 owner decision of 2026-11-24, generation anti-rollback) and the
  independent review of 2026-11-24 (`review/2026-11-24-independent-review.md`), whose
  items on root semantics (self-consistency is not authenticity) and on uncovered slack
  (the mask byte and legacy offsets are outside the signed root — page 05 §6.5 records
  what the locator covers) shaped the current three-state integrity display and the
  signature-message binding `file_uuid + generation + identity_root_sha256` under
  `nxm-composite-signature-v1\x00`.
- Key storage, rotation and revocation: page 08 (private keys never in files, repos or
  logs; the component store records the highest generation, root and signer per file, so
  downgrade is caught outside the file; a "require signature" policy refuses unsigned
  files). The user's trust list is the runtime's `trusted_pubkeys_hex` set; the signer is
  shown through the integrity states "signed by <key name>" with the envelope's
  `signer_id`.

