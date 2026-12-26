# LAN peer key pinning (trust-on-first-use)

Roadmap shard **P02** ("LAN-TLS-Ed25519-TOFU"). Audit (2026-12-19) item **#8**. Module: `crates/nexus-swarm/src/tofu.rs`.

> **Status: a library with tests; no NEXUS program uses it yet.** Only `mdns_discovery.rs` calls it, which itself has no
> caller ([LAN discovery](lan-discovery-wiring.md)). The running swarm knows a peer by its key alone and remembers no
> names, so nothing warns when a known name appears with another key.

## 1. Overview

On a local network there is no certificate authority to vouch for a peer. NEXUS nodes discover each other by mDNS/DNS-SD ([`mdns.rs`](../../crates/nexus-swarm/src/mdns.rs)) or the proprietary NXSWLAN1 multicast ([`discovery.rs`](../../crates/nexus-swarm/src/discovery.rs)), and open QUIC sessions that pin the peer's raw Ed25519 public key for that connection (SWM-6). But nothing remembered, across sessions, that *this* LAN identity presented *that* key last time — so a peer silently swapping its key under the same name or address (a man-in-the-middle or an impersonator) went unnoticed.

This module is a **trust-on-first-use (TOFU) pin store**, in the SSH `known_hosts` style, for a program to call:

- the first time a peer is seen under a stable **reference** (its mDNS instance name, LAN address, or an operator alias), its Ed25519 key is **pinned**;
- every later contact under the same reference must present the **same** key — a match confirms continuity, a different key is a **conflict** and is refused **fail-closed**;
- a pinned key only changes through an explicit operator action (`repin`), never automatically in response to a conflict.

The node id is itself `hex(public_key)` (see `identity.rs`), so a pin keyed on the id would be vacuous; TOFU is only meaningful keyed on a **non-key** identity, which is what this stores.

## 2. How it works

```mermaid
flowchart TD
  O[observe reference + key] --> H{pin exists for reference?}
  H -- no --> P[Pinned: record key, first_seen, last_seen]
  H -- yes, same key --> M[Match: refresh last_seen]
  H -- yes, different key --> C[Conflict: refuse, store unchanged]
  R[repin: explicit operator decision] --> W[replace pinned key]
```

`observe(peer_ref, key, now)` returns `Pinned`, `Match`, or `Conflict { pinned, seen }` (both keys as hex, so a caller can alert). The store is a `reference -> Pin { key, first_seen, last_seen }` map, persisted as schema-tagged JSON.

## 3. How it is secure

Threat model: a host on the same L2 segment answers for a name/address it does not own, or an existing peer's key is swapped mid-life (MITM, impersonation, key compromise).

| Control | Where | Standard |
|---|---|---|
| Continuity of identity without PKI; changed key refused | `observe` → `Conflict` | CWE-295, CWE-322 |
| Peer device identification across sessions | the pin store as a whole | NIST SP 800-53 IA-3, SC-23 |
| Key replacement only via explicit `repin`, never on conflict | `repin` vs `observe` | CWE-295 |
| TOFU narrows, never widens, trust (initial trust is the signed advert) | module doc + callers | CWE-345 |
| Reference validated (non-empty, ≤256, no control bytes) | `check_ref` | CWE-20, CWE-117 |
| Store bounded (65 536 pins, 8 MiB file) | `observe`, `from_json`, `load` | CWE-400 |
| Symlink-refused, size-capped read; owner-only (0600) atomic write | `load`, `save`, `write_private` | CWE-59, CWE-276, CWE-367 |

TOFU is continuity, not authentication of the *first* contact: the first key seen is trusted. Pair it with the signed-advert verification for initial trust, and surface conflicts to the operator.

## 4. How to use it

```rust
use nexus_swarm::tofu::{TofuStore, TofuOutcome};
use std::path::Path;

let path = Path::new("/home/user/.nexus/lan-known-peers.json");
let mut store = TofuStore::load(path)?;      // empty if the file does not exist

match store.observe("node-ab12._nexus._udp.local", &peer_pubkey, now_unix)? {
    TofuOutcome::Pinned => { /* first contact — trusted via the signed advert */ }
    TofuOutcome::Match  => { /* same peer as before */ }
    TofuOutcome::Conflict { pinned, seen } => {
        // Refuse the session and alert: the LAN identity changed its key.
        log_security_event(&pinned, &seen);
    }
}
store.save(path)?;
// Deliberate key rotation, after operator confirmation only:
// store.repin("node-ab12._nexus._udp.local", &new_pubkey, now_unix)?;
```

## 5. Dependencies

`serde` / `serde_json` and `hex` (already crate dependencies) plus std. **No new dependency.**

## 6. Limitations and known risks

- **Codec/store only; no socket.** The caller decides the reference (mDNS instance name vs LAN address vs alias) and supplies the key and time; wiring TOFU into the QUIC handshake path is the integration follow-up.
- **First contact is trusted.** TOFU detects *change*, not a hostile *first* responder — initial trust must still come from the signed advert.
- **Reference choice matters.** Keying on a spoofable reference (a bare mDNS name any host can claim) detects key changes but not a first-time impostor; prefer the most stable identity available and treat a conflict as security-relevant.
- **Operator-driven rotation.** A legitimate key rotation needs an explicit `repin`; there is intentionally no automatic acceptance of a new key.

## 7. Troubleshooting

- `Conflict` on a peer you trust rotated its key: confirm out of band, then `repin`.
- `BadRef`: the reference was empty, over 256 bytes, or contained control characters.
- `Malformed` on load: the store file has the wrong schema or a bad key; a missing file loads as empty (not an error).
- `Io` on load: the path is a symlink or non-regular file (refused), or exceeds 8 MiB.

## 8. Test evidence

- `cargo test -p nexus-swarm --lib tofu` — 9 passed, 0 failed (first-use pin, match, fail-closed conflict with store unchanged, explicit repin, stable first_seen, bad-ref rejection, disk round-trip incl. a surviving conflict, missing-file-is-empty, wrong-schema/bad-key/uppercase-hex rejection, forget/refs ordering).
