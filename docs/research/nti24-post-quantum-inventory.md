# NTI-24: post-quantum readiness inventory (ML-KEM, ML-DSA)

Row `NTI-24` of [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (study). Gate: the
list of places where NEXUS uses public-key crypto, what a post-quantum (PQ) move costs at each, and a
recommendation. Inventory taken from nexus-engine main on 2026-12-12 (`Cargo.lock`, `claude-rust/Cargo.lock`, and a
search of `crates/` and `claude-rust/` for `ring::signature`, `rustls`, `quinn`, `snow`, `rcgen`).

Standards: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-131A (transitions), SP 800-57
(key life), CNSA 2.0 timelines. The threat that matters now is **harvest now, decrypt later** against recorded
traffic; forged signatures need a quantum computer at verification time, so signatures matter most for artifacts
that are trusted for years.

## 1. Transport (key exchange)

| Place | Library and provider | PQ today | Cost to move |
|---|---|---|---|
| Root workspace HTTPS clients (`reqwest` 0.12, rustls 0.23.46) | rustls with the **ring** provider only (features `ring, std, tls12, log`); **aws-lc-rs since `NTI-92`** | **yes since `NTI-92`** (2026-12-12, X25519MLKEM768 first; [feature page](../features/post-quantum-tls.md)); before: no, ring has no ML-KEM | switch the provider to `aws-lc-rs` (rustls offers `X25519MLKEM768`); costs a C/cmake build of `aws-lc-sys`, a larger binary, and a FIPS question (aws-lc-rs has a FIPS build) |
| P2P gateway TLS (`nexus-runtime` `p2pg_tls.rs`), swarm relay/transport TLS (`nexus-swarm` `relay.rs`, `transport.rs`, quinn 0.11.12 `rustls-ring`) | ring; **aws-lc-rs since `NTI-92`** | **yes since `NTI-92`** (classical fallback kept for older peers) | same provider switch; both peers must be updated before hybrid is used, classical stays as fallback |
| `claude-rust` (the `nexus` CLI and desktop backend, `reqwest` 0.13.5) | rustls with **aws-lc-rs** | **offered first since `NTI-90`** (2026-12-12): before, `X25519MLKEM768` was in the default groups but last because `prefer-post-quantum` was off | done: one feature flag, no new crate; a hybrid-capable server now negotiates X25519MLKEM768 (measured in memory, see `NTI-90` in the plan) |
| Noise channels (`snow` 0.10.3): `nexus-mesh` `transport.rs`, `nexus-runtime` `notify_push.rs` | X25519 | **no** | snow has no ML-KEM; a hybrid needs a PQ-Noise pattern (e.g. an ML-KEM step mixed into the handshake hash) or a move to TLS; design work, not a flag |
| Self-signed certificates (`rcgen`, runtime `p2p_gateway_admin`, `c2pa_manifest`) | ring keys | n/a (certificate signatures, see §2) | follows the signature decision |

Not measurable in the cloud: the agent proxy re-terminates outbound TLS, so which group a real server picks can only
be checked on the owner's PC (check `NTI-PC-24` below).

## 2. Signatures

Every NEXUS signature today is **Ed25519 via `ring::signature`**, in about 38 source files. ML-DSA appears only as a
mention in `nexus-proxy` `mcp_nx/receipts.rs`. `rsa` 0.9.10, `p256` 0.14, `ecdsa` 0.17 and `ed25519-dalek` 3.0.0 are
in the lock file through dependencies, with no direct use found in NEXUS source.

| Group | Where | Lifetime of trust | Recommendation |
|---|---|---|---|
| Model and update artifacts | `.nxu` updates (`nxu`), media signing (`media_signing`), catdb archives and lesson bundles, embodb packs, sitelearn bundles, `swarm_grants` | **years** | hybrid Ed25519 + ML-DSA-65 (both must verify) |
| Identities | mesh identity/profile, swarm identity, p2p-core master list, p2p-profile node core, p2pg keys | years | hybrid when the format next changes; keep Ed25519 ids as the short handle |
| Receipts and logs | replay receipts, MCP-NX receipts, fourth-mode/XIV receipts, embodb receipts | checked soon after writing | keep Ed25519; add ML-DSA only if a receipt must stand as long-term evidence |
| Release signing | code-signing plan (self-signed now, FIDO key next) | years | follow the OS vendors (Authenticode/Apple have no ML-DSA yet); sign the update manifest with the hybrid |

**Cost of ML-DSA-65** (FIPS 204 sizes): public key 1,952 bytes and signature 3,309 bytes, against 32 and 64 for
Ed25519. A hybrid `.nxu` header grows by about 5.2 KB, which is nothing next to a weight update; per-message receipts
would grow 50x, which is why they stay classical. Library: `aws-lc-rs` (already in `claude-rust`) ships ML-DSA; a
pure-Rust option is RustCrypto `ml-dsa` (pre-1.0, needs its own advisory check at adoption time).

## 3. Recommended order

1. `claude-rust`: enable `prefer-post-quantum` (smallest change, protects the CLI's model-provider traffic now). **Done 2026-12-12 (`NTI-90`).**
2. Hybrid Ed25519 + ML-DSA-65 for `.nxu` and model artifact signatures, with a version bump in each format.
   **`.nxu` done 2026-12-12 (`NTI-91`, format v2)**; other long-lived artifacts = row `NTI-104`.
3. Root workspace: move rustls to the `aws-lc-rs` provider (gateway, swarm, clients) once the build cost is accepted
   on Windows (NSIS build on the PC). **Built 2026-12-12 (`NTI-92`)**; Windows NSIS build = PC check `NTI-PC-92`.
4. Noise channels: design a hybrid handshake or move them to TLS 1.3.

Each step is a new plan row (`NTI-90` to `NTI-93`); none is built by this study.

## 4. PC check

- `NTI-PC-24`: on the owner's PC, run the `nexus` CLI against a server that offers `X25519MLKEM768` (for example a
  major CDN) with and without `prefer-post-quantum` and record the negotiated group (Wireshark or `SSLKEYLOGFILE`).
