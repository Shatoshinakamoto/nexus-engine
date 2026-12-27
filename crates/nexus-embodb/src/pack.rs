//! File: crates/nexus-embodb/src/pack.rs
//!
//! Security references in this file: NIST SI-7, CWE-345, CWE-347, CWE-400, CWE-200, CWE-359, OWASP LLM06, CWE-522 (cited in the comments below).
//!
//! Purpose: signed **embodied packs** (roadmap EMB-14 and the file half of EMB-15). One machine has learned how an
//! app's screens connect (screen atlas) and which routes work (skills); it exports that as one signed file. Another
//! machine that trusts the publisher's key imports it and can plan routes and replay skills in that app without
//! exploring it first. Screen ids are hashes of the screen's structure, so the same app version yields the same ids
//! on both machines.
//!
//! Format (`nexus-embodb-pack-v1`), JSON:
//! `{"head": "<JSON text>", "public_key": hex, "signature": hex, "segments": {"atlas": "<JSON text>", ...}}`.
//! The Ed25519 signature covers the exact bytes of `head`. `head` lists each segment's name, byte length and
//! SHA-256, plus an RFC 6962-style Merkle root over the segments in name order. A reader can therefore verify one
//! segment on its own against the signed root (a swarm peer may fetch only `skills`), and any change to any
//! segment breaks the root.
//!
//! Envelope v2 (NTI-106, hybrid post-quantum, both content versions): the file also carries `pq_alg`
//! (`ml-dsa-65`), `pq_public_key` and `pq_signature`; the Ed25519 AND the ML-DSA-65 signature then cover
//! `nexus_pq_sign::hybrid::message("nexus-embodb-pack", ...)` (both public keys + the head bytes) and both must
//! verify. The CLI and swarm sharing write v2 (ML-DSA-65 key `<dir>/embodb-signing-mldsa65.pk8`); v1 files still
//! verify unless the person sets `NEXUS_REQUIRE_PQ=1`.
//!
//! Segments: `atlas` ([`AtlasSegment`]: state ids, picture hashes, node counts, edges with counts; labels only when
//! the publisher opts in) and `skills` (skill exports with their digests).
//!
//! Version 2 (`nexus-embodb-pack-v2`, see `pack_v2.rs`): the head may add `app_fps` (a signed app version
//! fingerprint per app: SHA-256 of the main binary or a package id, next to the version label, ENW-11) and three
//! optional segments: `recipes` (errand step lists, no values, EMB-45), `sounds` and `vocal` (sound event band masks
//! and vocal gesture programs; voice-derived items carry the speaker's signed consent with the `share` use, ENW-14 /
//! EMB-47). Readers accept v1 and v2; a v1 head may not carry `app_fps` or v2 segments.
//! Competence, trails, tasks, episodes and voices are never packed: they describe this person and this agent, not
//! the app.
//!
//! Inputs: a pack file from a peer (untrusted until verified, and its contents stay untrusted data after that); the
//! trusted publisher keys the person lists. Outputs: rows in the local atlas and skills databases.
//!
//! Security controls:
//! - Authenticity and integrity: Ed25519 (`ring`, RFC 8032) over the head bytes, then SHA-256 per segment and the
//!   Merkle root (NIST SI-7, CWE-345, CWE-347). Deny by default: only keys the person lists, or this node's own key.
//! - The signature proves who published, not that the routes are right: peer edge counts are capped
//!   ([`PEER_COUNT_CAP`]) so peer evidence alone never looks as reliable as local experience (an edge with 3 peer
//!   successes scores 0.8, which competence treats as "act with checks"); local edges keep their own counts;
//!   imported skills start with zero runs and every step is still checked against the live screen.
//! - CWE-400: file, segment, state, edge and skill caps checked before parsing further; strict JSON
//!   (`deny_unknown_fields`); a head time in the future is refused.
//! - Privacy (CWE-200, CWE-359): no screen text or typed text exists in the atlas to export; labels only on
//!   request.
//! - Not an agent tool: export and import are CLI actions for the person (OWASP LLM06), like catdb lesson bundles.
//! - Signing key: PKCS#8 in `<dir>/embodb-signing.key`, created 0600, never printed (CWE-522, NIST SC-12).
//!
//! Dependencies: ring (workspace pin, Ed25519), sha2, hex, serde_json, nexus-pq-sign (ML-DSA-65 via aws-lc-rs
//! =1.20.0 and the shared hybrid envelope, NTI-106).

use std::collections::BTreeMap;
use std::path::Path;

use nexus_pq_sign::hybrid::{self, Policy, Presented, Refusal};
use nexus_pq_sign::PqSigningKey;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atlas::{Atlas, AtlasImport, AtlasSegment};
use crate::irreversible::target_irreversible;
use crate::skills::{Skill, SkillLibrary};
use crate::store::{now_ms, sha256_hex, EmbError};

/// Format label.
pub const FORMAT: &str = "nexus-embodb-pack-v1";
/// Merkle scheme label written into the head.
pub const MERKLE_SCHEME: &str = "sha256-rfc6962-v1";
/// Largest pack file.
pub const MAX_PACK_BYTES: u64 = 64 * 1024 * 1024;
/// Most skills in one pack.
pub const MAX_PACK_SKILLS: usize = 5_000;
/// Peer success and failure counts are capped at this per edge.
pub const PEER_COUNT_CAP: i64 = 3;
/// Signing key file name.
pub const KEY_FILE: &str = "embodb-signing.key";
/// ML-DSA-65 key file name, beside [`KEY_FILE`] (NTI-106).
pub const PQ_KEY_FILE: &str = "embodb-signing-mldsa65.pk8";
/// Hybrid signature domain label of embodied packs (inside the signed message; NTI-106).
pub const SIG_DOMAIN: &str = "nexus-embodb-pack";
/// Segment names a v1 pack may carry, in Merkle order.
pub const SEGMENTS: &[&str] = &["atlas", "skills"];
/// Format label of version 2.
pub const FORMAT_V2: &str = "nexus-embodb-pack-v2";
/// Segment names a v2 pack may carry, in Merkle (name) order.
pub const SEGMENTS_V2: &[&str] = &["atlas", "recipes", "skills", "sounds", "vocal"];
/// Allowed clock skew for the "not in the future" check.
const SKEW_MS: i64 = 5 * 60 * 1000;

/// The file as written.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    /// The signed head as JSON text.
    pub head: String,
    /// Ed25519 public key, 64 hex characters.
    pub public_key: String,
    /// Ed25519 signature: over `head` (v1) or over the hybrid message (v2), 128 hex characters.
    pub signature: String,
    /// Segment name to JSON text. May hold a subset of the head's segments.
    pub segments: BTreeMap<String, String>,
    /// Envelope v2 only (NTI-106): `ml-dsa-65`. The three pq fields are present together or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// Envelope v2 only: ML-DSA-65 public key, 3,904 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// Envelope v2 only: ML-DSA-65 signature over the hybrid message, 6,618 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// The signed head.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub format: String,
    pub created_at: i64,
    /// Apps the pack covers; every state must belong to one of them.
    pub apps: Vec<String>,
    pub segments: Vec<SegmentRef>,
    pub merkle_scheme: String,
    pub merkle_root: String,
    /// v2 only: signed app version fingerprints (at most one per app in `apps`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_fps: Vec<crate::pack_v2::AppFp>,
}

/// One segment entry in the head.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SegmentRef {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The skills segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SkillsSegment {
    /// Values as [`SkillLibrary::export`] returns them.
    pub skills: Vec<serde_json::Value>,
}

/// What an import changed.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ImportReport {
    /// Publisher key (hex).
    pub publisher: String,
    pub atlas: Option<AtlasImport>,
    pub skills_added: Vec<String>,
    /// Skills not added, with the reason code (e.g. `skill_exists`).
    pub skills_skipped: Vec<(String, String)>,
    /// v2 segments that were present and passed their checks (counts only; they are served by the commons, not
    /// stored in the local atlas or skills).
    pub v2: crate::pack_v2::V2Counts,
}

/// Loads this machine's ML-DSA-65 key ([`PQ_KEY_FILE`] in `dir`), creating it on first use (NTI-106).
///
/// Errors: `bad_key` when malformed or readable/replaceable by another account (refused, never replaced), `io` when
/// it cannot be created.
///
/// # Security
/// Owner-only file created before any key byte is written, never overwritten (`nexus_pq_sign::key_file`; CWE-732,
/// CWE-367, NIST SC-12).
pub fn load_or_create_pq_key(dir: &Path) -> Result<PqSigningKey, EmbError> {
    PqSigningKey::load_or_create_at(&dir.join(PQ_KEY_FILE)).map_err(|e| {
        if e.contains("write") || e.contains("folder") || e.contains("permissions") {
            EmbError("io")
        } else {
            EmbError("bad_key")
        }
    })
}

/// Signs `head_text` and assembles the pack: v2 (hybrid) when `pq` is given, v1 (Ed25519 over the head) otherwise.
pub(crate) fn sign_pack(
    head_text: String,
    segments: BTreeMap<String, String>,
    key: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<Pack, EmbError> {
    let s =
        hybrid::sign(SIG_DOMAIN, key, pq, head_text.as_bytes()).map_err(|_| EmbError("bad_key"))?;
    Ok(Pack {
        head: head_text,
        public_key: s.public_key,
        signature: s.signature,
        segments,
        pq_alg: s.pq_alg,
        pq_public_key: s.pq_public_key,
        pq_signature: s.pq_signature,
    })
}

/// Loads this machine's signing key from `dir`, creating the folder and the key on first use (0600 on Unix,
/// an owner-only ACL on Windows).
///
/// Errors: `io`, `key_not_private` (another account can read or change the key file, or owns it), `bad_key`.
pub fn load_or_create_key(dir: &Path) -> Result<Ed25519KeyPair, EmbError> {
    let path = dir.join(KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        // SECURITY: a regular, small file only; never follow a link (CWE-59).
        if !m.file_type().is_file() || m.len() > 4096 {
            return Err(EmbError("io"));
        }
        // SECURITY: only a key that no other account can read or change is used, on Unix and on Windows. An open one may
        // have been copied or exchanged, so it is refused by name and not quietly closed (CWE-732, CWE-345, NIST SC-12).
        nexus_pq_sign::key_file::check_private(&path).map_err(|_| EmbError("key_not_private"))?;
        let bytes = std::fs::read(&path).map_err(|_| EmbError("io"))?;
        return Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| EmbError("bad_key"));
    }
    // A missing key folder is created (PC run 2026-12-09: `pack-key` into a new folder failed with `io`).
    let made_dir = !dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| EmbError("io"))?;
    // SECURITY: a key folder this call created gets an owner-only, inherited ACL on Windows, so nobody else can
    // swap the key or the folder later. Existing folders are the caller's choice and are left as they are.
    #[cfg(windows)]
    if made_dir {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| EmbError("io"))?;
    }
    #[cfg(not(windows))]
    let _ = made_dir;
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| EmbError("bad_key"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: private key readable by the owner only (CWE-732, NIST SC-12).
        o.mode(0o600);
    }
    use std::io::Write;
    let mut f = o.open(&path).map_err(|_| EmbError("io"))?;
    // SECURITY: Windows has no mode bits; replace the inherited ACL before any key byte is written, so the
    // key is never readable by other accounts, even briefly (CWE-732, NIST AC-6). On failure the empty file
    // is removed and nothing secret was written.
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&path).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(EmbError("io"));
    }
    f.write_all(pkcs8.as_ref()).map_err(|_| EmbError("io"))?;
    f.sync_all().map_err(|_| EmbError("io"))?;
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| EmbError("bad_key"))
}

/// Hex public key of a key pair.
pub fn public_key_hex(key: &Ed25519KeyPair) -> String {
    hex::encode(key.public_key().as_ref())
}

/// RFC 6962 Merkle tree hash over `(name, sha256)` leaves in the given order: leaf = SHA-256(0x00 || name || 0x00
/// || digest bytes), node = SHA-256(0x01 || left || right), split at the largest power of two below n. An empty
/// list hashes to SHA-256 of nothing.
pub fn merkle_root(leaves: &[(String, [u8; 32])]) -> [u8; 32] {
    fn leaf(name: &str, d: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(d);
        h.finalize().into()
    }
    fn tree(l: &[[u8; 32]]) -> [u8; 32] {
        match l.len() {
            0 => Sha256::digest([]).into(),
            1 => l[0],
            n => {
                let mut k = 1;
                while k * 2 < n {
                    k *= 2;
                }
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(tree(&l[..k]));
                h.update(tree(&l[k..]));
                h.finalize().into()
            }
        }
    }
    let hashed: Vec<[u8; 32]> = leaves.iter().map(|(n, d)| leaf(n, d)).collect();
    tree(&hashed)
}

pub(crate) fn digest_bytes(hex_s: &str) -> Option<[u8; 32]> {
    let v = hex::decode(hex_s).ok()?;
    v.try_into().ok()
}

/// Whether every screen of `s` belongs to one of `apps`, as far as `atlas` knows the screens. Only an `open` step leads from
/// one app to another ([`Atlas::record`] refuses any other), so a skill without one stays in its own app even when its
/// screens are not in the map.
///
/// Security: the pack then names no screen of an app that the person did not choose (CWE-200).
fn stays_in(atlas: Option<&Atlas>, s: &Skill, apps: &[String]) -> Result<bool, EmbError> {
    let ends = [&s.start_state, &s.goal_state].into_iter();
    let on_the_way = s.steps.iter().flat_map(|x| [&x.expect_from, &x.expect_to]);
    let mut all_known = true;
    for id in ends.chain(on_the_way) {
        match atlas.map_or(Ok(None), |a| a.app_of(id))? {
            Some(app) if !apps.contains(&app) => return Ok(false),
            Some(_) => {}
            None => all_known = false,
        }
    }
    Ok(all_known || s.steps.iter().all(|x| x.action.kind != "open"))
}

/// Whether [`export`] may share a skill of this machine: it stays in `apps`, and none of its steps sends, pays, publishes,
/// deletes or touches credentials. The map leaves such steps out in the same way ([`Atlas::export_peer`]).
///
/// Security: ENW-12, OWASP LLM06. An older reader has no check of its own.
fn may_leave(atlas: Option<&Atlas>, s: &Skill, apps: &[String]) -> Result<bool, EmbError> {
    let mut targets = s.steps.iter().map(|x| x.action.target.as_str());
    Ok(!targets.any(target_irreversible) && stays_in(atlas, s, apps)?)
}

/// The skills of this machine for `apps` that [`export`] leaves out, by name: they have a step that sends, pays or deletes,
/// touch a screen of an app that is not in `apps`, or open an app while the map that says which one is missing.
///
/// Errors: `store`.
pub fn skills_left_out(
    atlas: Option<&Atlas>,
    skills: &SkillLibrary,
    apps: &[String],
) -> Result<Vec<String>, EmbError> {
    let mut names = Vec::new();
    for s in skills.list(None)? {
        if apps.contains(&s.app) && !skills.is_peer(&s.name)? && !may_leave(atlas, &s, apps)? {
            names.push(s.name);
        }
    }
    Ok(names)
}

/// Builds and signs a pack for `apps` from what THIS machine learned (imported states, edges and skills are left
/// out, so nothing is re-published under this machine's key). A skill that touches a screen of another app, or that sends,
/// pays or deletes, stays here too ([`skills_left_out`]), as such steps of the map do.
///
/// * `atlas` - source of the atlas segment (`None` leaves it out).
/// * `skills` - source of the skills segment; only skills of `apps` are packed (`None` leaves it out).
/// * `include_labels` - share the person's state labels too.
/// * `pq` - this machine's ML-DSA-65 key: `Some` writes envelope v2 (hybrid, NTI-106), `None` writes v1.
///
/// Errors: `bad_app`, `nothing_to_pack`, `too_large`, `store`, `bad_key`.
pub fn export(
    atlas: Option<&Atlas>,
    skills: Option<&SkillLibrary>,
    apps: &[String],
    include_labels: bool,
    key: &Ed25519KeyPair,
    pq: Option<&PqSigningKey>,
) -> Result<Pack, EmbError> {
    if apps.is_empty()
        || apps.len() > 64
        || apps.iter().any(|a| crate::atlas::check_app(a).is_err())
    {
        return Err(EmbError("bad_app"));
    }
    let mut segs: BTreeMap<String, String> = BTreeMap::new();
    if let Some(a) = atlas {
        let seg = a.export_peer(apps, include_labels)?;
        segs.insert(
            "atlas".into(),
            serde_json::to_string(&seg).map_err(|_| EmbError("store"))?,
        );
    }
    if let Some(lib) = skills {
        let mut out = SkillsSegment::default();
        for app in apps {
            for s in lib.list(Some(app))? {
                // SECURITY: only skills compiled here; a peer's skill is never re-published under this key. And none
                // that names a screen of an app that was not chosen (CWE-200) or that sends, pays or deletes (ENW-12).
                if lib.is_peer(&s.name)? || !may_leave(atlas, &s, apps)? {
                    continue;
                }
                out.skills.push(lib.export(&s.name)?);
            }
        }
        if out.skills.len() > MAX_PACK_SKILLS {
            return Err(EmbError("too_large"));
        }
        segs.insert(
            "skills".into(),
            serde_json::to_string(&out).map_err(|_| EmbError("store"))?,
        );
    }
    if segs.is_empty() {
        return Err(EmbError("nothing_to_pack"));
    }
    let refs: Vec<SegmentRef> = segs
        .iter()
        .map(|(n, t)| SegmentRef {
            name: n.clone(),
            bytes: t.len() as u64,
            sha256: sha256_hex(t.as_bytes()),
        })
        .collect();
    let leaves: Vec<(String, [u8; 32])> = refs
        .iter()
        .map(|r| (r.name.clone(), digest_bytes(&r.sha256).unwrap_or([0; 32])))
        .collect();
    let head = Head {
        format: FORMAT.into(),
        created_at: now_ms(),
        apps: apps.to_vec(),
        segments: refs,
        merkle_scheme: MERKLE_SCHEME.into(),
        merkle_root: hex::encode(merkle_root(&leaves)),
        app_fps: Vec::new(),
    };
    let head_text = serde_json::to_string(&head).map_err(|_| EmbError("store"))?;
    let total: u64 = head_text.len() as u64 + segs.values().map(|t| t.len() as u64).sum::<u64>();
    if total > MAX_PACK_BYTES {
        return Err(EmbError("too_large"));
    }
    sign_pack(head_text, segs, key, pq)
}

/// Verifies the head: signature, publisher, format, time, segment list and Merkle root. The post-quantum policy
/// comes from `NEXUS_REQUIRE_PQ` (see [`verify_head_with`]).
///
/// * `trusted` - publisher keys the person listed (hex). `own_key` - this machine's key, always trusted.
///
/// Errors: `bad_pack`, `untrusted_publisher`, `pq_required`.
pub fn parse_canonical_head(text: &str) -> Result<Head, EmbError> {
    const BAD: EmbError = EmbError("bad_pack");
    // SECURITY: NXDB-101/NXDB-100: a struct written as a bare JSON list is refused, as nxdb and the Go reader
    // refuse it, so one signed text means the same to every reader (CWE-436). The canonical check below would catch
    // a list-form head as well; this makes the rule the same at every parse of a pack.
    let head: Head = nexus_nxdb::named_json::read(text.as_bytes()).map_err(|_| BAD)?;
    let canonical = serde_json::to_string(&head).map_err(|_| BAD)?;
    if canonical != text || head.created_at <= 0 {
        return Err(BAD);
    }
    Ok(head)
}

pub fn verify_head(p: &Pack, trusted: &[String], own_key: Option<&str>) -> Result<Head, EmbError> {
    verify_head_with(p, trusted, own_key, Policy::from_env())
}

/// [`verify_head`] with an explicit post-quantum policy (NTI-106): envelope v2 needs both signatures; v1 is refused
/// with `pq_required` when `policy.require_pq`.
pub fn verify_head_with(
    p: &Pack,
    trusted: &[String],
    own_key: Option<&str>,
    policy: Policy,
) -> Result<Head, EmbError> {
    const BAD: EmbError = EmbError("bad_pack");
    if p.head.len() > 1024 * 1024 {
        return Err(BAD);
    }
    // SECURITY: signatures first (both in v2), over the exact head bytes, before parsing them (CWE-347).
    let checked = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &p.public_key,
            signature: &p.signature,
            pq_alg: p.pq_alg.as_deref(),
            pq_public_key: p.pq_public_key.as_deref(),
            pq_signature: p.pq_signature.as_deref(),
        },
        p.head.as_bytes(),
        policy,
    )
    .map_err(|r| match r {
        Refusal::PqRequired => EmbError("pq_required"),
        Refusal::Malformed | Refusal::BadSignature => BAD,
    })?;
    let pk_hex = checked.public_key;
    // SECURITY: deny by default: only keys the person listed, or this machine's own (NIST SI-7, CWE-345).
    if !trusted.iter().any(|k| k.eq_ignore_ascii_case(&pk_hex)) && own_key != Some(pk_hex.as_str())
    {
        return Err(EmbError("untrusted_publisher"));
    }
    let h = parse_canonical_head(&p.head)?;
    let names: &[&str] = match h.format.as_str() {
        FORMAT if h.app_fps.is_empty() => SEGMENTS,
        FORMAT_V2 => SEGMENTS_V2,
        _ => return Err(BAD),
    };
    if h.merkle_scheme != MERKLE_SCHEME || h.created_at > now_ms() + SKEW_MS {
        return Err(BAD);
    }
    crate::pack_v2::check_app_fps(&h.apps, &h.app_fps)?;
    if h.apps.is_empty()
        || h.apps.len() > 64
        || h.apps.iter().any(|a| crate::atlas::check_app(a).is_err())
    {
        return Err(BAD);
    }
    // Segments: known names, strictly in Merkle order, no duplicates, sane sizes.
    let mut last: Option<usize> = None;
    let mut leaves = Vec::new();
    for r in &h.segments {
        let pos = names.iter().position(|n| *n == r.name).ok_or(BAD)?;
        if last.is_some_and(|l| pos <= l) || r.bytes > MAX_PACK_BYTES {
            return Err(BAD);
        }
        last = Some(pos);
        leaves.push((r.name.clone(), digest_bytes(&r.sha256).ok_or(BAD)?));
    }
    if leaves.is_empty() || hex::encode(merkle_root(&leaves)) != h.merkle_root {
        return Err(BAD);
    }
    Ok(h)
}

/// Checks one segment's text against the verified head.
///
/// Errors: `bad_pack` (unknown name, size or digest mismatch).
pub fn verify_segment(h: &Head, name: &str, text: &str) -> Result<(), EmbError> {
    let r = h
        .segments
        .iter()
        .find(|r| r.name == name)
        .ok_or(EmbError("bad_pack"))?;
    if r.bytes != text.len() as u64 || !r.sha256.eq_ignore_ascii_case(&sha256_hex(text.as_bytes()))
    {
        return Err(EmbError("bad_pack"));
    }
    Ok(())
}

/// Reads a pack file with a size cap (regular files only).
///
/// Errors: `io`, `too_large`, `bad_pack`.
pub fn read_file(path: &Path) -> Result<Pack, EmbError> {
    let m = std::fs::symlink_metadata(path).map_err(|_| EmbError("io"))?;
    // SECURITY: regular file, capped size, read before parsing (CWE-59, CWE-400).
    if !m.file_type().is_file() {
        return Err(EmbError("io"));
    }
    if m.len() > MAX_PACK_BYTES {
        return Err(EmbError("too_large"));
    }
    let text = std::fs::read_to_string(path).map_err(|_| EmbError("io"))?;
    if text.len() as u64 > MAX_PACK_BYTES {
        return Err(EmbError("too_large"));
    }
    // SECURITY: NXDB-101: named fields only, at every depth (CWE-436).
    nexus_nxdb::named_json::read(text.as_bytes()).map_err(|_| EmbError("bad_pack"))
}

/// Writes a pack to a new file (never overwrites; 0600 on Unix, owner-only ACL on Windows).
///
/// Errors: `io` (including "file exists").
pub fn write_file(path: &Path, p: &Pack) -> Result<(), EmbError> {
    let text = serde_json::to_string(p).map_err(|_| EmbError("store"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    let mut f = o.open(path).map_err(|_| EmbError("io"))?;
    // SECURITY: owner-only on Windows too, matching 0600 on Unix (CWE-732).
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(path).map_err(|_| EmbError("io"))?;
    f.write_all(text.as_bytes()).map_err(|_| EmbError("io"))?;
    f.sync_all().map_err(|_| EmbError("io"))
}

/// Verifies and imports a pack. Segments not present in `p.segments` are skipped; `only` narrows further.
/// The atlas goes first so imported skills find their screens.
///
/// Errors: as [`verify_head`] and [`verify_segment`], plus `bad_pack` for malformed segments, `too_large`,
/// `not_configured` when a present segment has no local database, and store errors.
pub fn import(
    p: &Pack,
    trusted: &[String],
    own_key: Option<&str>,
    atlas: Option<&Atlas>,
    skills: Option<&SkillLibrary>,
    only: Option<&[String]>,
) -> Result<ImportReport, EmbError> {
    let h = verify_head(p, trusted, own_key)?;
    // Every segment text present must match the head before any segment is used (no partial trust).
    for (name, text) in &p.segments {
        verify_segment(&h, name, text)?;
    }
    let wanted =
        |n: &str| p.segments.contains_key(n) && only.is_none_or(|o| o.iter().any(|x| x == n));
    // v2 segments are checked in full (values guard, consents) even when they are not stored locally.
    let v2 = crate::pack_v2::check_segments(p)?;
    let mut rep = ImportReport {
        publisher: p.public_key.to_ascii_lowercase(),
        v2,
        ..Default::default()
    };
    if wanted("atlas") {
        let a = atlas.ok_or(EmbError("not_configured"))?;
        // SECURITY: NXDB-101: named fields only, at every depth (CWE-436).
        let seg: AtlasSegment = nexus_nxdb::named_json::read(p.segments["atlas"].as_bytes())
            .map_err(|_| EmbError("bad_pack"))?;
        rep.atlas = Some(a.import_peer(&seg, &h.apps, PEER_COUNT_CAP)?);
    }
    if wanted("skills") {
        let lib = skills.ok_or(EmbError("not_configured"))?;
        let a = atlas.ok_or(EmbError("not_configured"))?;
        // SECURITY: NXDB-101: named fields only, at every depth (CWE-436). The skills themselves are read as
        // values below, so a skill written as a list was already skipped; this refuses the segment around them.
        let seg: SkillsSegment = nexus_nxdb::named_json::read(p.segments["skills"].as_bytes())
            .map_err(|_| EmbError("bad_pack"))?;
        if seg.skills.len() > MAX_PACK_SKILLS {
            return Err(EmbError("too_large"));
        }
        for v in &seg.skills {
            let name = v
                .get("skill")
                .and_then(|s| s.get("name"))
                .and_then(|n| n.as_str())
                .filter(|n| n.len() <= 64)
                .unwrap_or("?")
                .to_string();
            // The skill's app must be one the head declares.
            let app_ok = v
                .get("skill")
                .and_then(|s| s.get("app"))
                .and_then(|x| x.as_str())
                .is_some_and(|x| h.apps.iter().any(|a| a == x));
            if !app_ok {
                rep.skills_skipped.push((name, "bad_pack".into()));
                continue;
            }
            match lib.import_peer(a, v) {
                Ok(n) => rep.skills_added.push(n),
                Err(EmbError(code)) => rep.skills_skipped.push((name, code.into())),
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod cross_language_vectors {
    use super::*;
    use serde_json::Value;

    #[test]
    fn signed_head_text_matches_shared_cross_language_vectors() {
        let doc: Value = serde_json::from_str(include_str!(
            "../tests/data/embodied-pack-cross-language-vectors.json"
        ))
        .unwrap();
        for case in doc["head_cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let text = case["head"].as_str().unwrap();
            let expected = case["valid"].as_bool().unwrap();
            assert_eq!(parse_canonical_head(text).is_ok(), expected, "{name}");
        }
    }
}
