# Post-quantum TLS and hybrid `.nxu` signatures (NTI-92, NTI-91)

Plan rows `NTI-92` and `NTI-91` of [`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md),
follow-ups of the study [`research/nti24-post-quantum-inventory.md`](../research/nti24-post-quantum-inventory.md).
Code: `crates/nexus-tls/` (provider), `crates/nexus-p2p-core/src/tls.rs` (ureq), `crates/nexus-runtime/src/pq_signing.rs`
and `crates/nexus-runtime/src/nxu.rs` (signatures). Format: [`files/nxu-format.md`](../files/nxu-format.md).

## 1. Overview

Two steps toward post-quantum (PQ) safety, both built 2026-12-12:

- **NTI-92, transport.** The root workspace used rustls with the `ring` crypto provider, which has no ML-KEM, so no
  NEXUS connection could use a post-quantum key exchange. Every TLS user in the workspace (reqwest HTTPS clients, the
  P2P stage gateway `p2pg_tls`, the swarm QUIC and relay sessions, the P2P core's ureq agents, the federation MySQL
  client) now uses the **aws-lc-rs** provider with `prefer-post-quantum`: the hybrid group **X25519MLKEM768**
  (FIPS 203 ML-KEM-768 + X25519) is offered first, and classical X25519 / P-256 / P-384 stay as fallback. This protects
  recorded traffic against "harvest now, decrypt later".
- **NTI-91, signatures.** `.nxu` model updates are trusted for years, so they now carry a **hybrid Ed25519 + ML-DSA-65**
  signature (format v2). Both signatures must verify. Old v1 files still verify unless the node turns on `require_pq`.

## 2. How it works

```mermaid
flowchart LR
  subgraph TLS [NTI-92 transport]
    M[binary main] -->|install_default_provider| P[(aws-lc-rs provider<br/>X25519MLKEM768 first)]
    H[nexus_tls::http_client*] --> P
    G[p2pg_tls / swarm transport] -->|nexus_tls::provider explicit| P
    U[p2p-core ureq agents] -->|tls::tls_builder explicit| P
  end
  subgraph SIG [NTI-91 .nxu v2]
    K1[(ed25519.pk8)] --> S[build_update]
    K2[(mldsa65.pk8)] --> S
    S -->|NEXUS-NXU-V2 + manifest| F[u.nxu: sig + pq_sig]
    F --> V{verify: Ed25519 AND ML-DSA-65}
  end
```

**Transport.** `crates/nexus-tls` is the one place the provider is chosen. reqwest 0.12 is now built with
`rustls-tls-webpki-roots-no-provider`, so it has **no ring fallback**: a client built without a process-default provider
panics ("No provider set") instead of quietly using a classical-only provider. Two things make sure that never
happens: every binary's `main` calls `nexus_tls::install_default_provider()` first, and every client in library and test
code is built through `nexus_tls::http_client()`, `http_client_builder()` or `http_get()`, which install the provider
first (idempotent). Code that builds its own rustls configs (stage gateway, swarm) passes `nexus_tls::provider()`
explicitly. ureq in `nexus-p2p-core` is built with `rustls-no-provider` and gets the provider through
`nexus_p2p_core::tls::tls_builder()`. The `ring` crate itself stays for Ed25519 signatures; it is no longer a TLS
provider anywhere in the runtime dependency graph (`cargo tree -e normal,features -i rustls` shows no `ring` feature;
only a build script of `libduckdb-sys` still has a ring-based ureq, which never runs in NEXUS).

**Signatures.** `nxu::load_update_key(path)` loads the Ed25519 key at `path` and the ML-DSA-65 key `mldsa65.pk8` in the
same folder (both created on first use, owner-only). A key with an ML-DSA companion writes format v2: manifest fields
`pq_alg`, `pq_peer`, `pq_sig`; both signatures cover `NEXUS-NXU-V2\n` + the canonical manifest without `sig`/`pq_sig`.
The verifier checks the Ed25519 signature, then the ML-DSA-65 signature, and refuses on either failure. Media
provenance keys never get an ML-DSA companion (marks are short-lived receipts, see the inventory).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Recorded TLS traffic decrypted later by a quantum computer | X25519MLKEM768 offered first on every NEXUS client and server | FIPS 203, NIST SC-8, SC-13, SP 800-52r2, CNSA 2.0 |
| Losing connections to classical-only peers | Classical groups kept after the hybrid one; tested against an X25519-only server | availability |
| Silent fallback to a non-PQ provider | reqwest/ureq built without ring; missing provider panics (fail closed) | CWE-636 |
| Forged `.nxu` once Ed25519 is broken | ML-DSA-65 signature required in v2 (AND-composition) | FIPS 204, CWE-347, NIST SI-7 |
| Downgrade by stripping the PQ signature | Per-version signed prefix (`NEXUS-NXU-V1/V2`) and exact key set per version | CWE-757 |
| Key substitution | Both signatures cover `peer` and `pq_peer` | CWE-347 |
| Ed25519 forged + attacker's own ML-DSA key | `trusted_pq_keys` (network training) and `--trusted-pq-key` (`update verify`) pin the SHA-256 of trusted ML-DSA keys; `require_pq` alone accepts any ML-DSA key | NIST IA-3 |
| Oversized PQ fields | Exact hex lengths checked before decoding; 512 KiB header cap | CWE-20, CWE-400 |
| Key theft or swap | Key files owner-only before the key is written (Unix 0600; Windows protected DACL, one ACE for the user, since 2026-12-13 after `NTI-PC-91`); a key others can read or change is refused on load; atomic create, never replaced or printed | CWE-732, CWE-345, CWE-532, NIST SC-12 |
| Home-made crypto | Only rustls + aws-lc-rs (AWS-LC, FIPS-validated code base) | CWE-327 |

Writing code this way does not make NEXUS FIPS 140-3 validated: that needs the aws-lc-rs `fips` build and a formal
assessment. The default (non-FIPS) aws-lc-rs build is used.

## 4. How to use it

Nothing to set up for TLS: it is on everywhere. In new code, build HTTP clients with `nexus_tls::http_client()` (not
`reqwest::Client::new()`), and call `nexus_tls::install_default_provider()` at the top of any new binary's `main`.

Signatures:

```bash
# Hybrid v2 (default): creates ed25519.pk8 and mldsa65.pk8 on first use
nexus-runtime update sign --adapter a.safetensors --base base.safetensors --out u.nxu --arch llama --alpha 16
# Require a post-quantum signature when verifying
nexus-runtime update verify u.nxu --base base.safetensors --require-pq
# Accept only a signer whose ML-DSA-65 key you know (its pq_key_sha256, from `update inspect` on the signer's side)
nexus-runtime update verify u.nxu --base base.safetensors --trusted-pq-key <64 hex>
# Old peers: write an Ed25519-only v1 file
nexus-runtime update sign ... --classical
```

For every command and for the server: `NEXUS_REQUIRE_PQ=1` refuses v1 files, whatever the options and settings say.

Network training: set `"require_pq": true` in `network-training.json` once every peer signs v2, and list the keys you
accept in `"trusted_pq_keys"`
([configuration/network-training.md](../configuration/network-training.md)).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| aws-lc-rs | =1.20.0 (workspace pin; latest stable; claude-rust uses 1.19.0) | TLS provider (ML-KEM-768 hybrid) and ML-DSA-65 | OSV.dev, 2026-12-12: see [`SECURITY-LOG.md`](../SECURITY-LOG.md) |
| aws-lc-sys | 0.48.0 (through aws-lc-rs) | AWS-LC C library | same |
| rustls | =0.23.46 (unchanged), features now `aws_lc_rs`, `prefer-post-quantum`, `std` | TLS | unchanged |
| reqwest | 0.12.28 (unchanged), feature `rustls-tls-webpki-roots-no-provider` | HTTPS clients | unchanged |
| quinn | =0.11.12 (unchanged), feature `rustls-aws-lc-rs` | swarm QUIC | unchanged |
| tokio-rustls | =0.26.6 (unchanged), feature `aws_lc_rs` | swarm relay TLS | unchanged |
| ureq | 3.5.2 (unchanged), features `rustls-no-provider`, `rustls-webpki-roots` | P2P core HTTPS | unchanged |
| mysql | =28.0.4 (unchanged), feature `rustls-tls` | federation | unchanged |

aws-lc-sys builds C code with `cc` (and NASM on Windows x86_64, supplied by the `prebuilt-nasm` feature). The
claude-rust apps already build it on Windows; the root workspace's Windows NSIS build is PC check `NTI-PC-92`.

## 6. Limitations and known risks

- The cloud cannot see which group a real internet server negotiates (the agent proxy re-terminates TLS): checked on
  the PC (`NTI-PC-24`, `NTI-PC-92`).
- Noise channels (`nexus-mesh`, push notify) are classical by default: row `NTI-93` built the opt-in `pq` hybrid for
  both (mesh `Noise_IK` handshake step 2026-12-27; push-notify hybrid sealed box 2026-12-27) — a deployment that does
  not build with the `pq` feature keeps the classical channel exactly as before.
- Since 2026-12-13 (`NTI-106`, [hybrid-signatures.md](hybrid-signatures.md)) lesson bundles, `.dbar` archives,
  catdb snapshot manifests, site bundles and embodied packs are hybrid too, and the ML-DSA-65 module lives in the
  shared crate `crates/nexus-pq-sign` (re-exported here as `nexus_runtime::pq_signing`). Media marks, swarm grants
  and identities are still Ed25519-only.
- Hybrid ClientHello is about 1.2 KB larger; a few old middleboxes drop large ClientHellos. rustls retries are not
  automatic for that case; report such a server.
- `require_pq` and `NEXUS_REQUIRE_PQ` are off by default so older peers keep working; a node that turns on neither
  still accepts v1 files.
- New code that calls `reqwest::Client::new()` directly panics at run time in a process that never installed the
  provider (tests included). Use the `nexus_tls` helpers.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| panic "No provider set" | A reqwest client was built with `reqwest::Client::new()` before any provider install | Use `nexus_tls::http_client()`, or call `nexus_tls::install_default_provider()` in `main` |
| panic "no process-level CryptoProvider available" from ureq | A ureq agent with TLS built without `tls::tls_builder()` | Pass `.tls_config(nexus_p2p_core::tls::tls_builder().build())` |
| `pq_required` refusal | Node requires PQ, file is v1 | Re-sign without `--classical`, or turn `require_pq` (or `NEXUS_REQUIRE_PQ`) off for old peers |
| `signing-key-file-not-private` / `pq-key-file-not-private` | The key file can be read or changed by another account (Windows ACL with e.g. `Authenticated Users`, or Unix group/other bits), or is owned by another account | Treat the key as possibly copied: make a new key in a private folder (move the old files away first). Only if you are sure nobody used the access, lock it: Windows `icacls KEY /inheritance:r /grant:r "%USERNAME%:F"`, Unix `chmod 600 KEY` |
| `pq-key-malformed` | `mldsa65.pk8` damaged | Restore it from backup; it is never replaced automatically (that would change your signer identity) |
| Windows build fails in `aws-lc-sys` | Missing C toolchain pieces | Same requirements as claude-rust: MSVC build tools; NASM comes from `prebuilt-nasm` |

## 8. Test evidence

- [`HistoryTest/runs/2026-12-12_233514Z_pq-tls_607ec5c`](../../HistoryTest/runs/2026-12-12_233514Z_pq-tls_607ec5c/RUN.md): 386 passed, 0 failed.
- [`HistoryTest/runs/2026-12-12_233627Z_pq-tls_607ec5c`](../../HistoryTest/runs/2026-12-12_233627Z_pq-tls_607ec5c/RUN.md): nexus-proxy library, 142 passed.
- [`HistoryTest/runs/2026-12-12_233522Z_pq-tls_607ec5c`](../../HistoryTest/runs/2026-12-12_233522Z_pq-tls_607ec5c/RUN.md): OSV.dev scan, new packages clean.

What they cover: in-memory handshake
(hybrid negotiated; classical-only peer falls back to X25519), `.nxu` v2 unit tests (round trip, tamper either
signature, strip-to-v1 downgrade, key swap, pinned keys), CLI test, and the swarm / P2P core / stage / proxy suites
on the new provider.

### 8a. Push-notify hybrid sealed box (NTI-93, `nexus-runtime`, opt-in `pq` feature)

2026-12-27, option D of the NTI-93 study (`../research/nti93-noise-post-quantum.md`): a device may register an
ML-KEM-768 encapsulation key (`POST /v1/nexus/notify/devices`, field `pq_key_hex`, 2 368 hex). Events to it are
sealed hybrid — a fresh per-event ML-KEM-768 encapsulation, secret mixed with HKDF-SHA256 (salt = the Noise prologue
`nexus-notify-v1|<device>|<seq>`, info `nexus-notify-pq-v1`) into a ChaCha20-Poly1305 layer wrapping the classical
Noise_N message; both layers must open. Devices without a PQ key (and builds without the `pq` feature) get the
classical Noise_N seal exactly as before. Evidence: `crates/nexus-runtime/src/notify_pq.rs` and `notify_push.rs`
unit tests, plus `cap439_encrypted_tray_and_companion_push` in
`tests/fourth_mode_cap_contracts.rs` (classical path unchanged; hybrid exercised under `--features pq`).
