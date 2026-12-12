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

## 2026-11-26 — UNX-SEC-06 backend review: `nexus-native-nxm` (the only bundled backend)

Recorded review per `UNX-SEC-06` ("one recorded review per backend before it is
bundled") and `UNX-D6` (only permissively licensed native engines are bundled;
everything else is a user-installed connection, reviewed before *it* is ever
offered).

| Area | Finding |
|---|---|
| Backend | `nexus-native-nxm` — the in-workspace native runtime (`crates/nexus-runtime`, engine in `crates/nexus-runtime/src/engine.rs`), `connection_mode: "bundled-permissive-native"` in `builtin_backend_catalog()` |
| Licence | Workspace licence `MIT OR Apache-2.0` (root `Cargo.toml`); permissive, satisfies `UNX-D6`; the bundled code is first-party, so no third-party runtime is bundled at all |
| Advisories | Live UNX-SEC-11 scans of 2026-11-26 (entries above): 795-796 unique packages across the nine lockfiles; exactly two advisories workspace-wide — `cargo/glib 0.18.5` (GHSA-wrw7-89jp-8q8g, RUSTSEC-2024-0429, the documented Tauri-pin accepted risk, desktop tier) and `npm/picomatch 4.0.7` (GHSA-fc5q-39xc-vjpf, withdrawn). Neither is in the runtime backend's dependency graph (glib sits in the desktop-tier Tauri pin, picomatch in a npm lockfile) |
| Build | Cargo workspace with committed lockfiles; the backend builds from the same pinned graph the scans cover; no `cargo add` of unpinned versions (workspace deps pinned in the root `Cargo.toml`) |
| Bill of materials | Root `Cargo.lock` (276 packages) is the BOM for the bundled backend; the UNX-SEC-11 scan hashes and runs against it every time |
| Pin | The backend is versioned with the workspace (`CARGO_PKG_VERSION` is what the backend manifest reports); there is no external binary pin to rotate |
| Attack surface notes | The backend never parses S2 formats in process (the `UNX-SEC-06`-adjacent S2 gate refuses pickle/pytorch-bin/torchscript/keras-h5 unless `user-installed-isolated`, `UNX-D5`); isolated backends (`llama-cpp-isolated`, `sd-cpp-isolated`, `whisper-piper-isolated`) are **declared, not bundled** — each needs this same review before it is ever offered for install |
| Verdict | **Approved to remain bundled.** Re-review is owed when the dependency graph changes materially or an advisory touches the runtime's graph |

## 2026-11-27T08:59:18Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (9 lockfiles): Cargo.lock (276 packages); claude-rust\Cargo.lock (565 packages); claude-rust\package-lock.json (2 packages); claude-rust\scripts\requirements-fido-signing.txt (0 packages); claude-ui\package-lock.json (32 packages); deprecated\desktop-rust\Cargo.lock (425 packages); deprecated\nexus-desktop\src-tauri\Cargo.lock (425 packages); package-lock.json (100 packages); research\weight-compiler\requirements.txt (0 packages)
- Packages scanned: 795 unique; queried live: 795; cache-only or failed: 0
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf WITHDRAWN)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: none
## 2026-12-12T12:41:48Z — UNX-SEC-11 scan (mode: live (gh api + cache))

- Targets (13 lockfiles): Cargo.lock (913 packages); claude-rust/Cargo.lock (567 packages); claude-rust/package-lock.json (2 packages); claude-rust/scripts/requirements-fido-signing.txt (0 packages); claude-ui/package-lock.json (32 packages); deprecated/desktop-rust/Cargo.lock (425 packages); deprecated/nexus-desktop/src-tauri/Cargo.lock (425 packages); package-lock.json (100 packages); research/weight-compiler/requirements.lock.txt (0 packages); research/weight-compiler/requirements.txt (0 packages); scripts/real/c2pa_verify/Cargo.lock (172 packages); site/tools/package-lock.json (83 packages); third_party/fast-anything/Cargo.lock (52 packages)
- Packages scanned: 1425 unique; queried live: 756; cache-only or failed: 669
- Advisory verdict: 2 package(s) with advisories; cargo|glib|0.18.5 (1: GHSA-wrw7-89jp-8q8g); npm|picomatch|4.0.7 (1: GHSA-fc5q-39xc-vjpf WITHDRAWN)
- KEV verdict: skipped (no KEV snapshot; run --refresh-kev online)
- Secret verdict: 0 finding(s)
- Query errors: cargo|abnf|0.13.0: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|abnf-core|0.5.0: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|addchain|0.3.1: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|addr2line|0.27.1: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|aead|0.5.2: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|aegis|0.9.22: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|aes|0.8.4: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|aes-gcm|0.10.3: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|ahash|0.8.15: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403); cargo|alloc-no-stdlib|2.0.4: gh: This GitHub API path is not available: sessions are bound to their configured repositories. Use repository-scoped endpoints (repos/{owner}/{repo}/...). (HTTP 403)
