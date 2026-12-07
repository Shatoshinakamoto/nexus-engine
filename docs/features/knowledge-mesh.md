# Private knowledge mesh (fourth mode, Domain VI)

Status: built 2026-12-07, **opt-in** (off unless `nexus-mesh.toml` says `enabled = true`).
Code: crate [`crates/nexus-mesh`](../../crates/nexus-mesh/src/lib.rs), HTTP routes
[`crates/nexus-runtime/src/mesh_routes.rs`](../../crates/nexus-runtime/src/mesh_routes.rs).
Config: [`configuration/nexus-mesh-toml.md`](../configuration/nexus-mesh-toml.md).
Command: [`commands/nexus-mesh.md`](../commands/nexus-mesh.md).
Roadmap: encyclopedia Domain VI (`CAP-201`..`CAP-240`, profile rows `CAP-1169`..`CAP-1245`) and API
`CAP-537` / `CAP-538` in [`track2/fourth-mode-500-plus-capabilities-encyclopedia.md`](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md).

## 1. Overview

A small set of NEXUS nodes that one owner or one team controls (home lab, team workstations,
air-gapped lab) share **verified knowledge** without a cloud service: generalized dataset rows
(problem, verified solution pattern, verifier receipt), knowledge-graph claims, and signed
`.nxskill` capsules (4 KiB micro-cells, 64-D centroids, claims, rows, held-out tests). Nothing
leaves a node before the mandatory airlock scrubber has removed secrets and personal data, and
nothing from a peer is used before it passes this node's own quarantine checks.

This is separate from the public peer swarm (`nexus-swarm`, [peer-swarm.md](peer-swarm.md)): the swarm shares
model slices with authenticated strangers; the mesh shares private knowledge with a closed group whose
members carry certificates from the group's own offline CA. The mesh key is a separate key
(`NEXUS-MESH-V1` signing domain), never the swarm key (`SWM-D2`).

## 2. How it works

```mermaid
flowchart LR
  subgraph NodeA[Node A]
    A1[append_row / add_claim] --> S[scrubber: secrets, PII, entropy, paths]
    S --> E[seal with namespace key<br/>AES-256-GCM, origin signature]
    E --> DB[(mesh.db: items, buckets,<br/>skills, audit chain)]
  end
  DB -- bucket digest / delta / .nxbundle --> I
  subgraph NodeB[Node B]
    I[import] --> C1{origin signed?<br/>peer in namespace?<br/>not revoked? trust ok?}
    C1 -- no --> R[refused, whole delta rolled back]
    C1 -- yes --> C2{subscribed tag?}
    C2 -- no --> SK[skipped]
    C2 -- yes --> C3[open AEAD, recompute id,<br/>scrubber re-check, local verifier]
    C3 -- pass --> ACT[active]
    C3 -- fail --> Q[quarantine + reputation drop]
  end
```

Components (one module each):

| Module | Does | CAP |
|---|---|---|
| `config` | strict `nexus-mesh.toml`, sync windows, token-bucket bandwidth | 201, 220, 224 |
| `identity` | Ed25519 node keys, CA-signed `NodeCert`, mutual handshake, guest `Delegation` | 202, 228 |
| `namespace` | HKDF per-namespace AES-256-GCM keys, single-namespace keyrings, blind-index HMAC keys | 203 |
| `scrubber` | 8-stage fail-closed pre-egress scrubber; raw-conversation refusal; `GeneralizedRecord` | 207, 208 |
| `frame` | `NXMF` binary frame (length + SHA-256), zero-copy decode | 1172, 1176 |
| `skill` | signed `.nxskill` capsules, 50 MiB cap, DP receipt for cross-tenant | 206 (538) |
| `store` | SQLite store: sealed items, 256 Merkle buckets, grow-only merge, conflict links, quarantine, tombstones, purges, reputation, honey tokens, task claims, audit chain | 205, 209, 210, 221, 222, 232, 233, 237, 239 |
| `bundle` | signed `.nxbundle` deltas (`--since <root>`), relay-checkable without keys | 211, 238 |
| `cas` | 4 KiB content-addressed pages, resumable pulls, static-folder registry | 220, 230, (216) |
| `brain` | passphrase-encrypted `.nxbrain` backup / restore | 240 |
| `mesh_routes.rs` | `/v1/nexus/mesh/{config,peers,sync,audit}`, `/v1/nexus/skills/{export,import,inspect}` | 537, 538 |

Sync model: every item id is the SHA-256 of (kind, namespace, plaintext), so the same fact from two
nodes is one item. A namespace's items fall into 256 buckets by the first id byte; peers compare
the 256 bucket hashes and send only items of differing buckets. Merging is set union with
`INSERT OR IGNORE`, so it is commutative and idempotent (CRDT G-set); revocation and purge are
handled by separate signed tombstones / purge records, so revoked items are never re-added.

Claims with the same subject + predicate and a different object get a `contradicts` link; both
stay, each with its origin. Subjects and predicates are found through HMAC blind indexes, so they
are not stored in plaintext.

## 3. How it is secure

Threat model (STRIDE): a compromised or malicious peer (spoofing, tampering, poisoning,
exfiltration probes), a relay or USB stick in the middle (tampering, disclosure), a stolen disk
copy of the database (disclosure), and the owner's own data leaking out (secrets, PII, chat logs).

| Control | Where | Standard |
|---|---|---|
| Off by default; every peer must be in `[[peers]]` and in the namespace allow-list | config, store | NIST CM-7, AC-3, AC-6 |
| CA-pinned certificates, mutual handshake with fresh nonces, reflection-proof proofs | identity | NIST IA-3, IA-5(2), SC-17; CWE-294, CWE-287 |
| Domain-separated Ed25519 signatures (cert, handshake, item, skill, bundle, tombstone, purge, delegation, task claim) | identity | SP 800-57 5.2, CWE-347 |
| Per-namespace AES-256-GCM at rest, AAD = namespace + item id | namespace, store | NIST SC-28, SC-13, FIPS 140-3 algorithms |
| Mandatory, fail-closed scrubber (cannot be turned off) + residue re-check | scrubber | NIST SC-7(10), AC-4; CWE-200, CWE-312, CWE-359, CWE-1007 |
| Raw conversations refused; only receipt-carrying generalized rows | scrubber | CWE-359 |
| Ingress re-scrub, local verifier, quarantine, reputation floor | store | NIST SI-3, SI-7 |
| Only this node or the CA may revoke / purge; member tombstones stay local | store | NIST AC-5 (separation of duties) |
| Hash-chained `mesh_audit_log`, UPDATE / DELETE blocked by triggers | store | NIST AU-9, AU-10 |
| Honey-token canaries quarantine probing peers | store | NIST SI-4 |
| Bounded sizes everywhere (frames, capsules 50 MiB, bundles 64 MiB, deltas, lineage walks, 1 MiB scrub items) | all | CWE-400, CWE-770, CWE-789 |
| Atomic writes, transactions with full rollback | lib, store | CWE-367; crash safety |
| Parameterised SQL only | store | CWE-89 |
| Page ids validated before use as paths | cas | CWE-22 |
| `.nxbrain`: PBKDF2-HMAC-SHA256 600 000 iterations, AES-256-GCM, iteration bounds on read | brain | SP 800-132, CWE-916 |
| Management token on every route, GET included | server.rs | CWE-306, ASVS V4 |
| Errors are fixed codes; reports carry counts, never matched text | all | CWE-209, CWE-532 |

These controls follow the cited standards; that alone is not a formal compliance assessment.

## 4. How to use it

```bash
# 1. Once per team: a cluster CA key, kept offline.
nexus-mesh keygen --out ca.pk8
# 2. Per node: its key, then a CA-signed certificate for it.
nexus-mesh keygen --out ~/.nexus-models/.nexus-mesh/identity.pk8
nexus-mesh cert --ca-key ca.pk8 --node-pubkey <hex> --namespaces team-security-core --allow-export --out cert.json
# 3. Write ~/.nexus-models/.nexus-mesh/nexus-mesh.toml (see configuration/nexus-mesh-toml.md), then:
nexus-mesh check --dir ~/.nexus-models/.nexus-mesh
# 4. Air-gapped transfer.
nexus-mesh export-bundle --dir <mesh dir> --namespace team-security-core --out update.nxbundle
nexus-mesh import-bundle --dir <other mesh dir> --in update.nxbundle
# 5. Revoke a peer everywhere (CA-signed tombstone travels in the next bundles).
nexus-mesh revoke --dir <mesh dir> --peer <hex> --ca-key ca.pk8 --reason left_team
# 6. Backup.
NEXUS_MESH_PASSPHRASE='a long passphrase' nexus-mesh brain-export --dir <mesh dir> --out me.nxbrain
```

HTTP (runtime started with a management token; body examples):

```bash
curl -H "Authorization: Bearer $TOKEN" $NEXUS_URL/v1/nexus/mesh/config
curl -H "Authorization: Bearer $TOKEN" -d '{"op":"digest","namespace":"team"}' $NEXUS_URL/v1/nexus/mesh/sync
curl -H "Authorization: Bearer $TOKEN" -d '{"op":"export_bundle","namespace":"team"}' $NEXUS_URL/v1/nexus/mesh/sync
curl -H "Authorization: Bearer $TOKEN" -d '{"action":"revoke","peer":"<hex>"}' $NEXUS_URL/v1/nexus/mesh/peers
curl -H "Authorization: Bearer $TOKEN" -d '{"namespace":"team","name":"rust-sec","version":"1"}' $NEXUS_URL/v1/nexus/skills/export
curl -H "Authorization: Bearer $TOKEN" -d '{"capsule_b64":"...","bench":{"heldout_delta":0.01,"perplexity_regression":0.0}}' $NEXUS_URL/v1/nexus/skills/import
```

`sync` ops: `digest`, `delta` (peer + its 256 bucket hashes), `import` (sender + items),
`export_bundle` (optional `since_root`), `import_bundle` (`bundle_b64`). `peers` actions:
`revoke`, `apply_tombstone`. `skills/import` without a `bench` keeps the capsule in quarantine
(`not_measured`). Bodies are capped at 4 MiB by the runtime; use the CLI for larger capsules.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| ring | =0.17.14 (workspace) | Ed25519, HKDF, AES-256-GCM, PBKDF2, CSPRNG | OSV 2026-12-07: none |
| rusqlite | 0.43.0 bundled (workspace) | store, audit | OSV 2026-12-07: none (RUSTSEC-2026-0459 fixed in this version) |
| toml | =1.2.3 (already in Cargo.lock) | config parser | OSV 2026-12-07: none |
| regex, serde, serde_json, sha2, hex, clap | workspace pins | scrubber, encoding, CLI | workspace audits |

No new crate was downloaded: every dependency was already in `Cargo.lock`.

## 6. Limitations and known risks

- **Transport:** no network listener yet. Sync runs over the HTTP API (owner-driven) and `.nxbundle`
  files. The encyclopedia's `Noise_IK_X25519_ChaCha20Poly1305` transport is not built; `noise_ik`
  in the config is refused (`transport_not_built`). A live QUIC/TLS 1.3 link through the swarm
  stack is follow-up work.
- **Master key at rest:** `master.key` sits next to `mesh.db` (0600). It protects against copying the
  database alone. Sealing it in a TPM / FIDO2 token is `CAP-236`, not built (PC check FM-PC-13).
- **Row verifier:** the CLI and HTTP `import` accept rows that pass the scrubber and carry a
  well-formed receipt; they do not re-run the solution. Library callers pass a real verifier.
- **Scrubber:** lexical, not a full AST; pure-hex secrets are not caught by the entropy stage (hex has
  at most 4.0 bits per char) unless they follow `key = ...`-style assignments. Phone and card
  patterns are US / Luhn oriented.
- **Audit chain:** detects edits in the middle; truncating the newest records is detected only by an
  external copy of the last hash (export it with `nexus-mesh audit`).
- **`.nxbrain`** uses PBKDF2 (FIPS, already in `ring`) instead of the encyclopedia's Argon2id.
- Not built: CAP-212 (federated 1.58-bit training), 213 (the DP gate checks a receipt; the accountant
  is `dp.rs`), 214, 215 (publish preview UI), 216 OCI/IPFS, 217, 218, 219, 223, 225, 226, 227, 229,
  231, 234, 235, 236, desktop panels (CAP-1209..1216).

## 7. Troubleshooting

| Error | Meaning / fix |
|---|---|
| `mesh_disabled` (409) | set `enabled = true` in `nexus-mesh.toml` |
| `config_parse` | TOML syntax or an unknown key; `nexus-mesh check` |
| `airlock_mandatory` | the scrubber switches cannot be false |
| `namespace_peer_unknown` | a namespace lists a key missing from `[[peers]]` |
| `peer_not_allowed` (403) | sender or origin not in that namespace's `peers` |
| `peer_low_trust` (403) | the peer's items kept failing quarantine (or tripped a honey token) |
| `revoked` (403) | the peer has a tombstone |
| `scrub_residue` | the scrubber could not clean an item; it is not exported |
| `raw_conversation` / `missing_receipt` | only generalized, verified rows may be shared |
| `not_measured` | run the capsule's held-out tests and send `bench` |
| `audit_chain_broken` | the database was edited outside NEXUS; restore from `.nxbrain` |

## 8. Test evidence

- `crates/nexus-mesh/tests/fourth_mode_cap_contracts.rs` (26 tests) and
  `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs::cap537_538_mesh_and_skills_api_over_http`.
- HistoryTest run: see the 2026-12-07 knowledge mesh entry in [CHANGELOG.md](../CHANGELOG.md).
