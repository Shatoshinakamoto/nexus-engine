# Hybrid post-quantum signatures for NEXUS artifacts (NTI-106)

Plan row `NTI-106` of [`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), follow-up of
`NTI-91` ([post-quantum-tls.md](post-quantum-tls.md), hybrid `.nxu` updates). Added 2026-12-13.

## 1. Overview

NEXUS signs files that other machines trust for a long time: lesson bundles (what fixed which tool error), sealed
catdb partition archives and public snapshot manifests, site bundles (one crawl shared by many nodes) and embodied
packs (an app's screen map and skills). Until now each was signed with Ed25519 only. A large quantum computer could
forge Ed25519 signatures, so a file signed today could be "re-signed" by an attacker later and still look genuine.

Each of these formats now has an **envelope version 2** with a second signature, **ML-DSA-65** (NIST FIPS 204,
security category 3). Both signatures must verify. New files are always version 2. Old version 1 files still
verify, unless the person turns on `NEXUS_REQUIRE_PQ=1`.

| Format | Where | Domain label (signed) | ML-DSA-65 key file |
|---|---|---|---|
| Lesson bundle (`LRN-9`) | `crates/nexus-catdb/src/lesson_bundle.rs` | `nexus-lesson-bundle` | `<catdb dir>/lessons-signing-mldsa65.pk8` |
| Sealed partition archive `.dbar` (`DBA-4`) | `crates/nexus-catdb/src/archive.rs` | `nexus-catdb-archive` | same as lesson bundles |
| Public snapshot manifest (`DBA-11`) | `crates/nexus-runtime/src/catdb_snapshot_routes.rs` | `nexus-catdb-snapshot` | same as lesson bundles |
| Site bundle (`SL-7`) | `crates/nexus-sitelearn/src/bundle.rs` | `nexus-site-bundle` | `<catdb dir>/sitelearn-signing-mldsa65.pk8` |
| Embodied pack v1 and v2 (`EMB-14`, `ENW-11`) | `crates/nexus-embodb/src/pack.rs`, `pack_v2.rs` | `nexus-embodb-pack` | `<key dir>/embodb-signing-mldsa65.pk8` |

Each ML-DSA-65 key sits next to the Ed25519 key it pairs with, and the Ed25519 key stays the publisher's name in
every trust list (`trusted_bundle_keys`, `trusted_lesson_keys`, pack `--trust`, archive `trusted_keys`).

Swarm grants have a version 2 as well, with their own field names (`pq_alg`, `pq_issuer_key`, `pq_sig`), and there the
person can pin the issuer's ML-DSA-65 key: see [swarm-grants.md](swarm-grants.md). No gateway that signs version 2
grants has been tested with NEXUS yet.

Not covered: node identities. The code for a second node key (`HybridNodeIdentity` in
`crates/nexus-swarm/src/identity.rs`) and for remembering a peer's ML-DSA-65 key (`observe_pq` in `tofu.rs`) exists
and has unit tests, but nothing in the running program uses it. Peers identify themselves with Ed25519 only.

## 2. How it works

The shared code is the crate `crates/nexus-pq-sign`:

- `mldsa`: ML-DSA-65 keys and verification. This is the `NTI-91` code, moved from `nexus-runtime` without changes;
  `nexus_runtime::pq_signing`, `key_file` and `winacl` re-export it, so every `.nxu` path keeps working.
- `key_file` (+ `winacl` on Windows): owner-only key files (`NTI-PC-91`).
- `hybrid`: the envelope rules every format uses.

A version 2 envelope is the old JSON object plus three fields: `pq_alg` (`ml-dsa-65`), `pq_public_key` (3,904 hex
characters) and `pq_signature` (6,618 hex characters). Both signatures cover the same bytes:

```text
NEXUS-HYBRID-SIG-V2\n
<domain label>\n
<Ed25519 public key, lowercase hex>\n
ml-dsa-65\n
<ML-DSA-65 public key, lowercase hex>\n
<payload bytes: the bundle body, archive body, manifest body or pack head, exactly as stored>
```

A version 1 envelope (no pq fields) means what it always meant: Ed25519 over the bare payload.

```mermaid
flowchart LR
  P[payload bytes] --> M["hybrid message: prefix + domain + both public keys + payload"]
  E[Ed25519 key] -->|sign| S1[signature]
  Q[ML-DSA-65 key] -->|sign| S2[pq_signature]
  M --> S1
  M --> S2
  S1 --> V{verifier}
  S2 --> V
  V -->|both good, publisher trusted| OK[parse and import]
  V -->|either bad, partial pq fields, or v1 while NEXUS_REQUIRE_PQ=1| NO[refuse with a fixed code]
```

Verification order in every format: size caps, then both signatures (before the payload is parsed), then the trust
list, then the format's own content checks (scope, caps, Merkle root, consent records and so on, unchanged).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A future quantum computer forges Ed25519 | ML-DSA-65 must also verify. This stops the forger **only where the publisher's ML-DSA-65 key is pinned** (swarm grants, `grants.pq_issuers`). The formats in the table above trust a publisher by the Ed25519 key alone, and the file brings its own ML-DSA-65 key, so there someone who can forge Ed25519 can sign with an ML-DSA-65 key of their own and is accepted (see section 6) | NIST FIPS 204, SP 800-131A, CWE-347, CWE-295 |
| A flaw in the newer ML-DSA code | The Ed25519 signature must still verify (hybrid AND) | CWE-327 |
| Pairing a victim's existing Ed25519 signature with an attacker's ML-DSA key | Both public keys are inside the signed message, so each signature vouches for the other key | CWE-347 |
| Downgrade by deleting the pq fields | The v2 Ed25519 signature is over the prefixed message, not the payload, so the stripped file is not a valid v1 file; a partial pq field set is malformed, never v1 | CWE-757 |
| A freshly forged v1 file | `NEXUS_REQUIRE_PQ=1` refuses every v1 signature (`pq_required`); unknown values of the switch count as on | CWE-636, NIST SC-13 |
| Replaying a signature in another format | The domain label is inside the signed message | CWE-347 |
| Oversized or odd input reaching the libraries | Exact lengths and lowercase hex checked before decoding; strict `deny_unknown_fields` everywhere | CWE-20, CWE-400 |
| Stolen or swapped private key | ML-DSA-65 key files are created owner-only (0600, or a protected owner-only DACL on Windows) before any key byte is written, never overwritten; a key that others can read or replace is refused and not re-locked: ML-DSA-65 keys with `bad_key`, the Ed25519 keys of catdb, sitelearn and embodb with `key_not_private` (since 2026-12-26 on Unix and on Windows) | CWE-732, CWE-367, NIST SC-12 |
| Error text leaking key material | Fixed codes only (`bad_bundle`, `bad_archive`, `bad_pack`, `pq_required`, `bad_key`, `key_not_private`) | CWE-209, CWE-532 |
| Unsigned archive passed off as signed | pq fields without an Ed25519 signature are refused; unsigned archives are refused whenever trusted keys are given (unchanged) | CWE-345 |

A signature proves who published a file, not that its content is right: every format keeps its own content checks.
Writing code to these standards does not by itself make NEXUS FIPS-certified; aws-lc-rs is built from the AWS-LC
code base, but this build does not use its FIPS-validated module mode.

## 4. How to use it

Nothing to do for new files: exports sign with both keys and create the ML-DSA-65 key on first use.

```bash
# Lesson bundles (catdb): export is hybrid; import checks both signatures.
nexus-catdb --db lessons.catdb lessons-export --limit 500 > fixes.bundle.json
nexus-catdb --db lessons.catdb lessons-import --file fixes.bundle.json --trust <ed25519 hex>

# Embodied packs: pack-key shows both halves of this machine's publisher identity.
nexus-embodb pack-key --key-dir ~/.nexus-embodb
#   {"public_key": "<ed25519 hex>", "pq_alg": "ml-dsa-65", "pq_key_id": "<16 hex>"}
nexus-embodb pack-export --key-dir ~/.nexus-embodb --app notepad --atlas atlas.db --skills skills.db --out notepad.nxemb
nexus-embodb pack-verify --in notepad.nxemb --trust <publisher ed25519 hex>

# Refuse every Ed25519-only (v1) file from now on, in every format and every NEXUS program:
export NEXUS_REQUIRE_PQ=1
```

`NEXUS_REQUIRE_PQ` is read on every verification. `1`, `true`, `yes`, `on` turn it on; unset, empty, `0`, `false`,
`no`, `off` leave it off; any other value counts as on. With it on, a peer that still sends v1 files is ignored
(`refused_by_local_policy` in the swarm logs), not struck: an old peer is not a hostile peer.

`.nxu` updates have two signatures in a format of their own ([nxu-format](../files/nxu-format.md)). Until 2026-12-26
they did not follow this switch. Now every check of such a file does: the `update` commands, the routes of the server,
updates of the network and adapters that are loaded at a start.

Program APIs: `lesson_bundle::verify_with`, `bundle::verify_with` (sitelearn), `pack::verify_head_with`,
`archive::verify_and_attach_archive_with` and `catdb_snapshot_routes::verify_manifest_signatures` take an explicit
`nexus_pq_sign::Policy`; the older names read the environment.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| aws-lc-rs | =1.20.0 (workspace pin, already the TLS provider since `NTI-92`) | ML-DSA-65 sign/verify | OSV.dev check of the root Cargo.lock 2026-12-13 (`HistoryTest/runs/2026-12-13_020549Z_pq-sign-osv_8050619`): no advisory for aws-lc-rs 1.20.0 or aws-lc-sys; the 7 advisories in the lock are older, logged, and outside this set |
| ring | =0.17.14 (workspace pin) | Ed25519 | same OSV run: no advisory for 0.17.14 |
| sha2, hex, serde | workspace pins | key ids, hex, envelope fields | same OSV run |
| libc (Unix), windows-sys (Windows) | =0.2.191, =0.61.2 | key file owner checks | same OSV run |

No new crate entered Cargo.lock: `nexus-pq-sign` is a workspace crate built from pins that were already there.

## 6. Limitations and known risks

- **Old NEXUS builds cannot read v2 files.** Their envelopes refuse unknown fields, so a node older than 2026-12-13
  rejects bundles and packs from an upgraded node (`bad_bundle` / `bad_pack`). Upgrade both sides.
- **Trust lists name the Ed25519 key only.** A list entry (`trusted_bundle_keys`, `trusted_lesson_keys`, pack
  `--trust`, archive `trusted_keys`) does not pin the publisher's ML-DSA-65 key. So these formats are not yet safe
  against someone who can forge Ed25519: `NEXUS_REQUIRE_PQ=1` refuses v1 files, but a forger can still make a v2 file
  with an ML-DSA-65 key of their own. Today the second signature protects against a flaw in one signature library and
  against changed files, and it lets a pin be added later without a new format. Pinning the ML-DSA-65 key per trusted
  publisher is not built for these formats.
- **Size.** Each signed file grows by about 10.5 KB (two hex fields). Bundles and packs are capped by their payload,
  so this never pushes a file over its cap.
- **Swarm grants** need a pinned ML-DSA-65 key as soon as post-quantum signatures are required. With
  `NEXUS_REQUIRE_PQ=1` or `grants.require_pq` on and no pinned key, every grant is refused
  (`grant-pq-required` for v1, `grant-pq-issuer-not-pinned` for v2).
- **Node identities** are Ed25519 only: the ML-DSA-65 code for them is not in use (see section 1).
- **Windows** key files use the same `winacl.rs` code that passed `NTI-PC-91b`, moved without changes; the cloud
  has no Windows target this time, so the build and the new key files are checked on the PC (`NTI-PC-106`).
- **ML-DSA signatures are randomized** (FIPS 204 hedged mode), so signing the same payload twice gives two different
  signatures. Content keys used to de-duplicate shared bundles and packs never include signatures, so this causes no
  re-publishing.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `pq_required` | `NEXUS_REQUIRE_PQ` is on and the file is v1 | Ask the publisher to export again with an upgraded NEXUS, or turn the switch off for this import |
| `bad_key` on export | `*-mldsa65.pk8` is damaged, owned by another account, or readable by others | Check its owner and mode (`chmod 600`); a damaged key is never replaced automatically: move it away only if you accept a new publisher identity |
| `key_not_private` | Another account can read or change the Ed25519 key (`lessons-signing.key`, `sitelearn-signing.key`, `embodb-signing.key`), or owns it | Treat it as copied: move it away, a new one is made at the next export, and tell the nodes that trust you the new key. Only if you are sure that nobody used the access, lock it: Unix `chmod 600 KEY`, Windows `icacls KEY /inheritance:r /grant:r "%USERNAME%:F"` |
| `pq_required` for an update file (`.nxu`) of your own | It was written before 2026-12-26 by a job of the runtime server or the desktop, or with `--classical` | Sign the adapter again with [`nexus-runtime update sign`](../commands/update.md#update-sign), or train or combine again. For an update of somebody else ask its publisher |
| `bad_bundle` / `bad_pack` from an old node | Old builds refuse the new envelope fields | Upgrade the receiving node |
| `bad_archive` after editing an archive header | Any change to the envelope breaks one of the signatures | Seal the archive again |

## 8. Test evidence

- Shared crate: `cargo test -p nexus-pq-sign` (hybrid round trip, both-required, key substitution, stripping,
  partial fields, v1 + `require_pq`, env switch fail-closed, key file modes).
- Formats: `nexus-catdb` test `nti106_hybrid_signatures` (lesson bundles + archives), `nexus-sitelearn` unit test
  `hybrid_bundles_need_both_signatures_and_v1_can_be_refused`, `nexus-embodb` tests
  `hybrid_packs_need_both_signatures_and_old_packs_still_verify` and `v2_content_packs_can_be_hybrid_signed`; the
  existing bundle, pack and archive tests now run on v2 exports.
- End to end through the runtime: `catdb_snapshot_http`, `lessons_share_lab`, `embodb_swarm_lab`,
  `sitelearn_swarm_lab`, `sitelearn_http`, plus the `.nxu` tests in the runtime library (re-exported module).
- Run folders: `HistoryTest/runs/2026-12-13_020126Z_pq-sign_8050619` (226 passed),
  `HistoryTest/runs/2026-12-13_020324Z_pq-sign-runtime_8050619` (37 passed) and the dependency scan
  `HistoryTest/runs/2026-12-13_020549Z_pq-sign-osv_8050619`. PC check `NTI-PC-106` (Windows key ACLs, cross-verify).
- `HistoryTest/runs/2026-12-13_102134Z_pq-crossverify_66b27bf` (pass): `NTI-PC-106` Linux half. The pack signed on the owner's Windows PC (`nti106-pc-signed.zip`,
  ML-DSA key id `ec291ef696f4bd91`) verifies on Linux with `NEXUS_REQUIRE_PQ=1`; a wrong publisher key
  (`untrusted_publisher`) and one flipped byte (`bad_pack`) are refused. Script
  `scripts/research/nti106_pc_crossverify.sh`. The PC half passed 13/13 on 2026-12-13.
