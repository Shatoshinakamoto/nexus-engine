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
| `transport` | Noise_IK_25519_ChaChaPoly_SHA256 channel (snow), Ed25519 certificate binding to the handshake hash, `NXMF` `Rpc` frames | 1169 |
| `gossip` | offline-first anti-entropy over the 256 buckets (Sync → Delta → Push), `tick` skips unreachable peers; RPCs for consult, sweeps, share release | 231 |
| `consult` | signed, scoped, TTL-bound (≤ 5 min) zero-retention query; answer with citation digests (item ids), verified by the asker | 217 |
| `sweep` | mesh sweep coordinator: capacity-weighted queues, work stealing, leases, signed slice results, SQLite `mesh_sweep_ledger` | 218 |
| `threshold` | AES-256-GCM sealed cells + Shamir t-of-n key shares (blahaj); holders release only to the authenticated, non-revoked owner | 219 |
| `diloco` | ternary (1.58-bit) outer deltas, block absmean scales + error feedback, < 4 KiB per 16 384-param cell, Nesterov outer optimiser, 30-min schedule | 212 |
| `dp` | per-trajectory clipping + Gaussian noise (CSPRNG), RDP accountant, per-namespace ε ledger vs `[privacy] max_epsilon` | 213 |
| `memaudit` | extraction-probe + word canary audit of a capsule against private workspace files | 214 |
| `preview` | publish preview (every claim/row/tag/cell + digest) and Ed25519 approval from allow-listed approvers; CLI `preview-skill` / `approve-skill`, runtime `POST /v1/nexus/skills/preview` + `/approve`, desktop Runtime > Shared skills ([page](skills-speed-and-combined-models.md)) | 215 |
| `oci` | OCI image layout v1.1 export/import, IPFS CIDv1 raw blocks | 216 |
| `schema` | canonical-JSON `.nxdataset` envelopes with schema fingerprints, unknown-field preservation, v1↔v2 | 223 |
| `reexec` | re-execution receipts for `artifact://` checks (regex / text cases) | 225 |
| `zkreceipt` (feature `zk`) | Groth16 (BLS12-381, via `nexus-zk-audit`) proof that an artifact's must-not checks passed on the row bytes with a given SHA-256; a peer holding only the digest verifies in ms against its own setup | 225 |
| `twin` | per-file content-addressed project twin + prefill anchor, signed, pulled by commit | 226 |
| `advisory` | OSV advisories through the Data Airlock (archived, controls stripped) + quarantine → claims; offline `affected` | 227 |
| `anchor` | ridge (Cholesky) maps to the 512-d universal anchor space for cross-width skill transfer | 229 |
| `branch` | git-branch overlays (`.git/HEAD`, worktrees) and merge recording | 234 |
| `leaderboard` | signed score entries against a pinned suite hash; team trajectories | 235 |
| `hwkey` | TPM 2.0 sealed master key (feature `tpm`, Windows): ECDH P-384/P-256 on the TPM + HKDF-SHA-384 + AES-256-GCM wrap (RSA-3072 dropped 2026-12-12: the owner's firmware TPM refuses it) | 236 (PC check) |
| `mesh_routes.rs` | `/v1/nexus/mesh/{config,peers,sync,audit}`, `/v1/nexus/skills/{export,import,inspect}` | 537, 538 |

Sync model: every item id is the SHA-256 of (kind, namespace, plaintext), so the same fact from two
nodes is one item. A namespace's items fall into 256 buckets by the first id byte; peers compare
the 256 bucket hashes and send only items of differing buckets. Merging is set union with
`INSERT OR IGNORE`, so it is commutative and idempotent (CRDT G-set); revocation and purge are
handled by separate signed tombstones / purge records, so revoked items are never re-added.

Claims with the same subject + predicate and a different object get a `contradicts` link; both
stay, each with its origin. Subjects and predicates are found through HMAC blind indexes, so they
are not stored in plaintext.

### Profile qualities (CAP-1169..1245) and live telemetry

`profile.rs` runs each of the eight mesh topics (Noise config, namespace ACL, Merkle bundle sync, `.nxskill`
capsule, scrubber, quarantine gate, ternary DiLoCo, tombstone + bundle) on a seeded fixture and returns a
deterministic record (input, real output). Fixture keys come from a public seed and are only reachable through
`profile::fixture` / `profile::run`; they are never a node's identity. The runtime test
`crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs` applies the shared qualities to those records: NXMF
binary frames, pre-execution invariant gate, Ed25519 provenance, bounded SLA, savepoints, tenant isolation with a
device-sealed root key (`hwkey::Sealer`; the TPM on Windows), canary rollout with fallback, power-budget scaling and
cross-replica divergence. Row = 1169 + 8 x quality + topic.

`telemetry.rs` is a sink hook: mesh operations emit counts under `mesh.*` topics, and the runtime forwards them to
its shared telemetry bus (see [telemetry-stream.md](telemetry-stream.md)). The desktop Runtime > Live telemetry
tab and `nexus-runtime telemetry tail` show them (rows CAP-1209..1216, 2026-12-08).

### Deep-grid engines (CAP-6861..7860)

`deep.rs` holds the five Domain VI deep engines, each in 8 copies with distinct seeds and parameters. Each runs a
real mesh operation on bytes and carries a serialisable state (magic + JSON body + SHA-256 trailer; a changed byte is
refused, floats travel as bit patterns so a state round-trips exactly):

| Topic | Engine | `run(bytes)` | Quality (how a peer judges the node) |
|---|---|---|---|
| 0 | Noise transport | Noise transport phase: ChaCha20-Poly1305 frames, nonce = 32 zero bits + 64-bit LE counter, 2-byte BE length prefix; key and counter in the state | a peer with the pinned session key opens the next frame |
| 1 | Merkle-CRDT sync | lines become claims in a real `Store` (`:memory:`); output = changed Merkle buckets + root | a fresh replica importing this node's signed `.nxbundle` reaches the same root |
| 2 | `.nxskill` packager | lines become a signed capsule (`skill::Builder`), parsed and verified before it counts as mounted | a capsule of the probe verifies and names the pinned publisher |
| 3 | OpenDiLoCo | linear worker trained byte by byte; every H bytes the pseudo-gradient is ternarised with error feedback, applied by the Nesterov `OuterOptimizer` and sealed (`diloco::seal`) | exp(-50 x MSE) against the teacher |
| 4 | `.nxbundle` tombstone | lines come from two peers through real signed bundles; `revoke <n>` makes the CA tombstone peer n; output = root, counts and `added_ids` | replica root matches and no revoked peer's item survives |

`crates/nexus-runtime/tests/fourth_mode_mesh_deep.rs` runs every built harness column on all 8 copies of each engine
(see [fourth-mode-deep-grid-harness.md](fourth-mode-deep-grid-harness.md)): 22 columns per engine (24 for DiLoCo), 896 ids, including column 24
telemetry, which the mesh thread added to the shared harness on 2026-12-08. The ternary LUT column (1) acts on the
DiLoCo worker weights and, since 2026-12-12, on the **byte novelty meter** of the other four engines: a small linear
next-byte predictor over an exponentially decayed feature context (a one-layer state-space model), pre-trained at
construction on a fixed public calibration corpus and then trained online on every successful run's input. It never
changes a run output. `DeepMesh::surprise(probe)` reports how unexpected a probe is to the node, and quality is the
peer verdict times `exp(-max(0, r - 1))`, r = surprise / surprise of a zero-weight meter, so a healthy meter costs
nothing and a corrupted one lowers quality (canary and quarantine columns). The meter is advisory: no mesh decision
reads it yet. The SSM coupling column (3): DiLoCo uses the plain check. The Noise transport is a true stream
with O(1) carried state (session key, frame counter, meter accumulator), but it seals each call's bytes into its own
frames, so it uses the stream form `check_ssm_coupling_stream` (added 2026-12-12): the two-chunk run re-frames
differently, yet decrypting each call's frames from the state it started with gives exactly the one-pass plaintext,
and the meter accumulator is bit-identical (8 ids). Sync, skill and bundle stay open (24 ids) because no fair reading
exists: what they carry between calls is their item set, which grows with the input (not O(1) state), and the skill
engine replaces its capsule on every call. Column 16 (GPU co-execution) is written (`deep_vi_gpu_*`, `#[ignore]`d,
shared module `fourth_mode_gpu_coexec`) and runs only on the owner's PC (FM-PC-VI-15; passed 2026-12-12, run `2026-12-12_131235Z_fourth-mode-caps_001c0d2`). CAP-236 (TPM) passed on the PC the same day (`2026-12-12_133525Z_fourth-mode-caps_b8e8264`). Domain VI: 1,093 / 1,117; only the 24 column-3 ids above remain. Columns 2 (io_uring prefetch), 12 (Airlock interception) and 13 (512-D anchor)
use the generic checks in `nexus_runtime::fourth_mode_world_swe_deep` (shared with Domains XII-XIII, added
2026-12-08). For column 12 the sync and bundle engines (JSON output) use the shared check: a small output passes
through and a >250-token output is intercepted and archived byte-exact. The Noise, skill and DiLoCo engines emit
binary, which the real Airlock always intercepts whatever its size, so their test (`check_airlock_binary`) checks that
both a small and a large output are intercepted as `binary`, get a concept map and come back byte-exact from the
SQLite archive. The bundle engine's output now lists `added_ids` (first 16 hex chars of SHA-256 of each new line), so
a large import gives a large output. Column 16 (GPU DMA-BUF) stays a PC check. Engine keys come from a public seed (test fixtures, never a node identity).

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
J='Content-Type: application/json'   # the runtime answers 415 to a JSON body sent without this header
curl -H "Authorization: Bearer $TOKEN" $NEXUS_URL/v1/nexus/mesh/config
curl -H "Authorization: Bearer $TOKEN" -H "$J" -d '{"op":"digest","namespace":"team"}' $NEXUS_URL/v1/nexus/mesh/sync
curl -H "Authorization: Bearer $TOKEN" -H "$J" -d '{"op":"export_bundle","namespace":"team"}' $NEXUS_URL/v1/nexus/mesh/sync
curl -H "Authorization: Bearer $TOKEN" -H "$J" -d '{"action":"revoke","peer":"<hex>"}' $NEXUS_URL/v1/nexus/mesh/peers
curl -H "Authorization: Bearer $TOKEN" -H "$J" -d '{"namespace":"team","name":"rust-sec","version":"1"}' $NEXUS_URL/v1/nexus/skills/export
curl -H "Authorization: Bearer $TOKEN" -H "$J" -d '{"capsule_b64":"...","bench":{"heldout_delta":0.01,"perplexity_regression":0.0}}' $NEXUS_URL/v1/nexus/skills/import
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
| snow | =0.10.3 | Noise_IK transport | OSV 2026-12-08: none open (RUSTSEC-2024-0011, RUSTSEC-2026-0626 fixed in 0.10.2/0.10.3) |
| blahaj | =0.7.0 | Shamir secret sharing (CAP-219) | OSV 2026-12-08: none (fork of `sharks` that fixes GHSA-jp37-5qhw-mffw) |
| windows-sys | =0.61.2, optional (`tpm`, Windows only) | NCrypt TPM calls | already in Cargo.lock; OSV 2026-12-08: none |
| nexus-airlock, nexus-store | workspace crates | advisory feed quarantine archive | in-tree |
| nexus-pq-sign | workspace crate | owner-only key files on Unix and Windows (`key_file`, `winacl`) | in-tree |
| nexus-zk-audit | workspace crate, optional (`zk`) | Groth16 proofs for CAP-225 ZK receipts (bellman =0.15.0, groth16 =0.2.2, bls12_381 =0.9.2, already in Cargo.lock) | OSV/RustSec 2026-12-08 (see zk-audit-disclosure.md); no new lock entries 2026-12-12 |
| regex, serde, serde_json, sha2, hex, clap | workspace pins | scrubber, encoding, CLI | workspace audits |

`snow` and `blahaj` are new to `Cargo.lock` (2026-12-08); everything else was already there.

## 6. Limitations and known risks

- **Transport:** `noise_ik` channels (library: `transport::connect/accept`, `gossip::tick/serve`) are
  built and tested over loopback TCP; there is no always-on daemon yet: the operator's process runs
  `serve`/`tick`. NAT traversal is the swarm stack's job. LAN check: FM-PC-12.
- **Master key at rest:** with `key_protection = "file"`, `master.key` sits next to `mesh.db` (0600).
  `key_protection = "tpm"` seals it in the TPM (CAP-236), but that code is compiled only on Windows
  with `--features tpm` and is verified only on the owner's PC (FM-PC-13). YubiKey/FIDO2 is not built.
- **Key files on Windows:** `identity.pk8`, `noise.key`, `master.key` (and `master.key.tpm`) are 0600 on Unix. On
  Windows new ones get an access list that names only the current account, before the first byte is written (since
  2026-12-26, `nexus_mesh::write_private`); when Windows refuses, no key is written (`key_permissions`). Key files from
  older versions keep the permissions of their folder and the node does not check them when it loads them:
  [commands/nexus-mesh.md](../commands/nexus-mesh.md) shows how to close them (CWE-732). The store `mesh.db` also gets
  such an access list, but a refusal is not reported there, and SQLite's `-wal` and `-shm` files beside it keep the
  permissions of the folder. The contents of rows and claims are encrypted per namespace; ids, names, peers and the
  audit log in these files are not. So keep the mesh folder inside your user profile.
- **Row verifier:** the CLI and HTTP `import` accept rows that pass the scrubber and carry a
  well-formed receipt; they do not re-run the solution. Library callers pass a real verifier.
- **Scrubber:** lexical, not a full AST; pure-hex secrets are not caught by the entropy stage (hex has
  at most 4.0 bits per char) unless they follow `key = ...`-style assignments. Phone and card
  patterns are US / Luhn oriented.
- **Audit chain:** detects edits in the middle; truncating the newest records is detected only by an
  external copy of the last hash (export it with `nexus-mesh audit`).
- **`.nxbrain`** uses PBKDF2 (FIPS, already in `ring`) instead of the encyclopedia's Argon2id.
- **DP (CAP-213):** the accountant composes the Gaussian mechanism without subsampling (q = 1), which
  over-states ε (safe side). Noise uses floating point (Box-Muller), which has known side-channel
  limits for DP; treat ε as a policy bound, not a formal proof.
- **Memorisation audit (CAP-214):** text-level extraction probe and canaries on capsule contents, not
  model-perplexity probing of trained weights.
- **CAP-225 (closed 2026-12-12):** two branches. Re-execution receipts (`reexec`, < 100 ms) and, with feature `zk`,
  zero-knowledge receipts (`zkreceipt`). The ZK circuit proves only literal must-not checks over the row NUL-padded
  to 256 bytes (rows that are longer or contain NUL are refused, never truncated); regex cases and must-contain checks
  stay on the re-execution branch (`zk_artifact_unsupported`). The verifier peer runs the Groth16 setup (~25 s in a
  release build) and keeps it; proofs are checked only against that setup, so a peer that did its own setup refuses
  proofs made with someone else's parameters. Proving takes ~2 s, verifying ~3 ms (cloud, release, 2026-12-12). The
  hardware-enclave alternative is still not built (`attestation_not_supported`).
- **CAP-215 (built 2026-12-08):** the desktop Shared skills tab (named Publish preview until 2026-12-26) and `approve-skill` sign with a key that is on
  this computer (the node's mesh key, or the `--key` file). The publish gate only accepts approvers on its
  allow-list, so add the approver key there deliberately. The desktop window check is PC check FM-PC-11b.
- **Threshold cells (CAP-219):** Shamir key shares, not FROST/MPC inference; the cell is opened on
  the owner's node once t shares arrive.
- Not built: desktop panels (CAP-1209..1216).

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
| `wrong_peer` / `binding_sig` | the Noise peer is not the node you dialled, or its certificate does not bind the handshake; check `noise_pubkey` |
| `query_expired` / `bad_ttl` | consultation queries live at most 5 minutes; check clocks |
| `threshold_not_met` | fewer than t share holders answered; bring more peers online |
| `dp_budget_exhausted` | the namespace's ε ledger reached `[privacy] max_epsilon` |
| `approval_required` / `approver_not_allowed` | publication needs an Ed25519 approval from a listed approver |
| `memorisation_detected` | the capsule copies private workspace text or a canary; regenerate it |
| `hardware_key_unavailable` | `key_protection = "tpm"` on a build without `--features tpm` or without a TPM |
| `tpm_ecdh_unsupported` | the TPM refused both ECDH P-384 and P-256 keys |
| `tpm_kdf_unsupported` | the TPM's provider could not derive the wrap secret (neither raw secret nor SP 800-56A concat); nothing is written |
| `tpm_unseal` | `master.key.tpm` was made by another TPM key (copied folder, other PC, changed `label`) or was altered |
| `audit_chain_broken` | the database was edited outside NEXUS; restore from `.nxbrain` |

## 8. Test evidence

- `crates/nexus-mesh/tests/fourth_mode_mesh_net_caps.rs` (5 tests: Noise, gossip, consultation,
  sweeps, threshold cells) and `fourth_mode_mesh_more_caps.rs` (12 tests), 2026-12-08.
- `crates/nexus-mesh/tests/fourth_mode_cap_contracts.rs` (26 tests) and
  `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs::cap537_538_mesh_and_skills_api_over_http`.
- `crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs` (profile rows) and `fourth_mode_mesh_deep.rs` (deep
  grid, 117 tests), unit tests in `crates/nexus-mesh/src/deep.rs`.
- `crates/nexus-mesh/tests/fourth_mode_mesh_zk.rs` (CAP-225, both branches; `--release --features zk`).
- HistoryTest runs: see the knowledge mesh entries in [CHANGELOG.md](../CHANGELOG.md) and the run list in
  [fourth-mode-verification.md](fourth-mode-verification.md).
