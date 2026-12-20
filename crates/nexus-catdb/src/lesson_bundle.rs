//! File: crates/nexus-catdb/src/lesson_bundle.rs
//!
//! Security references in this file: NIST SI-7, CWE-345, CWE-347, OWASP LLM06, CWE-312, CWE-400, CWE-522, NIST SC-12 (cited in the comments below).
//!
//! Purpose: signed **lesson bundles** (roadmap LRN-9). One node exports its *verified* lessons (tool, error shape,
//! the fix that worked, how often it was seen; never the local summary, which quotes a context) as a bundle signed with its Ed25519 key. Another node
//! that trusts that key imports them: every fix enters as a `peer` candidate at low confidence (0.2) and counts
//! fully only after it works on this node (`lesson_verify`). So a network shares *what fixed what* without
//! sharing raw errors, paths or contexts (those never leave the node: the bundle is built from shapes, which are
//! normalized and scrubbed at intake, and raw samples are deleted on verify anyway).
//!
//! Format (`nexus-lesson-bundle-v1`): JSON `{"body": "<JSON text>", "public_key": hex, "signature": hex}`, the
//! same envelope as site bundles (SL-7). The signature covers the exact bytes of `body`.
//!
//! Envelope v2 (NTI-106, hybrid post-quantum): the same object plus `pq_alg` (`ml-dsa-65`), `pq_public_key` and
//! `pq_signature`. Both signatures then cover `nexus_pq_sign::hybrid::message("nexus-lesson-bundle", ...)` (both
//! public keys + the body bytes) and both must verify. Exports are v2; v1 bundles still verify unless the person
//! sets `NEXUS_REQUIRE_PQ=1`. The ML-DSA-65 key is `<catdb dir>/lessons-signing-mldsa65.pk8` (owner-only).
//!
//! Inputs: a bundle from a peer (untrusted until verified; its text stays untrusted data afterwards); the trusted
//! key list chosen by the owner. Outputs: lesson rows + `lesson_fix` candidates + `lesson_peer` provenance rows.
//!
//! Security controls:
//! - Authenticity / integrity: Ed25519 (`ring`, RFC 8032) over the body bytes, checked BEFORE parsing; the key
//!   must be in the owner's trusted list or be this node's own (deny by default, NIST SI-7, CWE-345, CWE-347).
//!   v2 adds ML-DSA-65 (FIPS 204) over the same domain-separated bytes: both required (`nexus-pq-sign`, NTI-106).
//! - A signature proves who published, not that the fix is right: imported fixes are reference text, never run
//!   (OWASP LLM06), start at confidence 0.2, never become `verified` from a bundle, and are never taught to the
//!   routed categories until verified locally.
//! - Text is checked again on import: tool names by `check_tool`, shapes length-capped, fixes scrubbed for
//!   secrets again (CWE-312) and capped.
//! - CWE-400: body size, lesson count and text caps are checked before anything is stored; strict JSON
//!   (`deny_unknown_fields`); bundle times in the future are refused.
//! - The signing key is PKCS#8 in `<catdb dir>/lessons-signing.key`, created 0600, never exported or logged
//!   (CWE-522, NIST SC-12).
//!
//! Dependencies: ring (workspace pin =0.17.14, already in the tree via rustls and nexus-sitelearn), serde_json, hex,
//! nexus-pq-sign (workspace crate: ML-DSA-65 via aws-lc-rs =1.20.0 and the shared hybrid envelope).

use std::path::{Path, PathBuf};

use nexus_pq_sign::hybrid::{self, Policy, Presented, Refusal};
use nexus_pq_sign::PqSigningKey;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::db::CatDb;
use crate::lessons::{
    check_tool, cut, scrub, signature, LessonLimits, MAX_FIX_BYTES, MAX_SHAPE_CHARS,
};
use crate::CatDbError;

/// Format label.
pub const FORMAT: &str = "nexus-lesson-bundle-v1";
/// Largest bundle body (bytes).
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
/// Most lessons in one bundle.
pub const MAX_BUNDLE_LESSONS: usize = 2000;
/// Signing key file name in the catdb folder.
pub const KEY_FILE: &str = "lessons-signing.key";
/// ML-DSA-65 key file name in the catdb folder (NTI-106), beside [`KEY_FILE`]; also signs catdb archives.
pub const PQ_KEY_FILE: &str = "lessons-signing-mldsa65.pk8";
/// Hybrid signature domain label of lesson bundles (inside the signed message; NTI-106).
pub const SIG_DOMAIN: &str = "nexus-lesson-bundle";
/// Allowed clock skew for "not in the future" checks (seconds).
const SKEW_S: i64 = 300;
/// Confidence of a fix that only a peer has seen work.
pub const PEER_CONFIDENCE: f64 = 0.2;

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

/// The signed envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedLessonBundle {
    /// The body as JSON text (signed bytes).
    pub body: String,
    /// Ed25519 public key, 64 hex characters.
    pub public_key: String,
    /// Ed25519 signature: over `body` (v1) or over the hybrid message (v2), 128 hex characters.
    pub signature: String,
    /// v2 only: `ml-dsa-65`. All three pq fields are present together or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// v2 only: ML-DSA-65 public key, 3,904 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// v2 only: ML-DSA-65 signature over the hybrid message, 6,618 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// What a bundle carries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LessonBundleBody {
    pub format: String,
    /// When the bundle was made (Unix seconds).
    pub created_at: i64,
    pub lessons: Vec<BundleLesson>,
}

/// One shared lesson: no raw errors, no contexts, no summaries (a local summary quotes the last failure's
/// context, so it never leaves the node; the receiver writes its own when the fix works there).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundleLesson {
    pub tool: String,
    pub shape: String,
    pub fix: String,
    /// How often the publisher saw it, and how often the fix worked there (information only).
    pub occurrences: i64,
    pub successes: i64,
}

/// Import result.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct BundleImportReport {
    pub publisher: String,
    /// Lessons this node did not know (created as `learned`, confidence 0.2).
    pub new_lessons: usize,
    /// Known lessons that gained the peer's fix as a candidate.
    pub new_candidates: usize,
    /// Already imported from this publisher with the same fix.
    pub unchanged: usize,
}

/// Loads this node's lesson signing key, creating the folder and key on first use (0600 on Unix, an owner-only ACL on
/// Windows that is re-applied on every load; a key owned by another account is refused with `bad_key`).
///
/// Errors: `io` (not a regular file, too large, cannot write), `bad_key`.
pub fn load_or_create_key(dir: &Path) -> Result<Ed25519KeyPair, CatDbError> {
    let path: PathBuf = dir.join(KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        // SECURITY: no symlinks, no huge files (CWE-59, CWE-400).
        if !m.file_type().is_file() || m.len() > 4096 {
            return Err(CatDbError("io"));
        }
        // SECURITY (CWE-732, CWE-345): on Windows refuse a key another account owns, then re-apply the owner-only
        // ACL so keys created before this fix (which inherited the folder's ACL) are tightened on upgrade.
        #[cfg(windows)]
        {
            if !crate::winacl::owned_by_current_user(&path).map_err(|_| CatDbError("io"))? {
                return Err(CatDbError("bad_key"));
            }
            crate::winacl::restrict_to_owner(&path).map_err(|_| CatDbError("io"))?;
        }
        let bytes = std::fs::read(&path).map_err(|_| CatDbError("io"))?;
        return Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| CatDbError("bad_key"));
    }
    // A missing key folder is created; on Windows a folder made here is owner-only (inherited by the key).
    let made_dir = !dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| CatDbError("io"))?;
    #[cfg(windows)]
    if made_dir {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| CatDbError("io"))?;
    }
    #[cfg(not(windows))]
    let _ = made_dir;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| CatDbError("bad_key"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: private key readable by the owner only (CWE-732, NIST SC-12).
        o.mode(0o600);
    }
    use std::io::Write;
    let mut f = o.open(&path).map_err(|_| CatDbError("io"))?;
    // SECURITY: Windows has no mode bits; replace the inherited ACL before any key byte is written (CWE-732).
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&path).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(CatDbError("io"));
    }
    f.write_all(pkcs8.as_ref()).map_err(|_| CatDbError("io"))?;
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| CatDbError("bad_key"))
}

/// This node's lesson public key (hex), creating the key pair on first use.
pub fn public_key_hex(dir: &Path) -> Result<String, CatDbError> {
    Ok(hex::encode(load_or_create_key(dir)?.public_key().as_ref()))
}

/// Loads this node's ML-DSA-65 key ([`PQ_KEY_FILE`] in `dir`), creating it on first use (NTI-106).
///
/// Errors: `bad_key` when the file is malformed, or readable or replaceable by another account (it is refused,
/// never re-locked or replaced), `io` when it cannot be created.
///
/// # Security
/// Owner-only file (0600 / owner-only DACL) created before any key byte is written, never overwritten
/// (`nexus_pq_sign::key_file`; CWE-732, CWE-367, NIST SC-12).
pub fn load_or_create_pq_key(dir: &Path) -> Result<PqSigningKey, CatDbError> {
    PqSigningKey::load_or_create_at(&dir.join(PQ_KEY_FILE)).map_err(|e| {
        if e.contains("write") || e.contains("folder") || e.contains("permissions") {
            CatDbError("io")
        } else {
            CatDbError("bad_key")
        }
    })
}

/// Maps a hybrid refusal to this format's fixed codes.
fn refusal(r: Refusal) -> CatDbError {
    match r {
        Refusal::PqRequired => CatDbError("pq_required"),
        Refusal::Malformed | Refusal::BadSignature => CatDbError("bad_bundle"),
    }
}

/// Verifies a bundle's signature and publisher; returns the parsed body and the publisher key (lowercase hex).
/// The post-quantum policy comes from `NEXUS_REQUIRE_PQ` (see [`verify_with`]).
///
/// Errors: `bad_bundle` (malformed, wrong format, bad signature, caps), `untrusted_publisher`, `pq_required`.
pub fn verify(
    b: &SignedLessonBundle,
    trusted: &[String],
    own_key: Option<&str>,
) -> Result<(LessonBundleBody, String), CatDbError> {
    verify_with(b, trusted, own_key, Policy::from_env())
}

/// [`verify`] with an explicit post-quantum policy (NTI-106): v2 needs both signatures; v1 is refused with
/// `pq_required` when `policy.require_pq`.
pub fn verify_with(
    b: &SignedLessonBundle,
    trusted: &[String],
    own_key: Option<&str>,
    policy: Policy,
) -> Result<(LessonBundleBody, String), CatDbError> {
    let bad = CatDbError("bad_bundle");
    if b.body.len() > MAX_BUNDLE_BYTES {
        return Err(bad);
    }
    // SECURITY: signatures first (both in v2), over the exact body bytes, before any parsing (CWE-347).
    let checked = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &b.public_key,
            signature: &b.signature,
            pq_alg: b.pq_alg.as_deref(),
            pq_public_key: b.pq_public_key.as_deref(),
            pq_signature: b.pq_signature.as_deref(),
        },
        b.body.as_bytes(),
        policy,
    )
    .map_err(refusal)?;
    let pk_hex = checked.public_key;
    // SECURITY: deny by default: only keys the owner listed, or our own (NIST SI-7, CWE-345).
    if !trusted.iter().any(|k| k.eq_ignore_ascii_case(&pk_hex)) && own_key != Some(pk_hex.as_str())
    {
        return Err(CatDbError("untrusted_publisher"));
    }
    let body: LessonBundleBody = serde_json::from_str(&b.body).map_err(|_| bad)?;
    if body.format != FORMAT || body.lessons.len() > MAX_BUNDLE_LESSONS {
        return Err(bad);
    }
    Ok((body, pk_hex))
}

impl CatDb {
    /// Builds and signs a bundle of this node's verified lessons (newest first, at most `limit`, capped at
    /// [`MAX_BUNDLE_LESSONS`]), optionally for one tool.
    ///
    /// * `key_dir`: folder holding `lessons-signing.key` (the catdb folder).
    ///
    /// Security: carries only tool names, shapes and shown fixes (scrubbed at intake): never raw samples,
    /// contexts or summaries (CWE-200). Peer-only fixes are not re-shared (a node vouches only for what worked for it).
    pub fn lessons_export_bundle(
        &self,
        key_dir: &Path,
        tool: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<SignedLessonBundle, CatDbError> {
        self.lessons_schema()?;
        let tool = match tool {
            Some(t) => Some(check_tool(t)?.to_string()),
            None => None,
        };
        let limit = limit.clamp(1, MAX_BUNDLE_LESSONS) as i64;
        let mut st = self
            .conn()
            .prepare(
                "SELECT tool, shape, fix, occurrences, successes FROM lesson \
                 WHERE status = 'verified' AND fix IS NOT NULL AND (?1 IS NULL OR tool = ?1) \
                 ORDER BY last_seen DESC LIMIT ?2",
            )
            .map_err(sq)?;
        let lessons = st
            .query_map(params![tool, limit], |r| {
                Ok(BundleLesson {
                    tool: r.get(0)?,
                    shape: r.get(1)?,
                    fix: r.get(2)?,
                    occurrences: r.get(3)?,
                    successes: r.get(4)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        let body = serde_json::to_string(&LessonBundleBody {
            format: FORMAT.into(),
            created_at: now,
            lessons,
        })
        .map_err(|_| CatDbError("encode"))?;
        if body.len() > MAX_BUNDLE_BYTES {
            return Err(CatDbError("too_large"));
        }
        let key = load_or_create_key(key_dir)?;
        // NTI-106: always hybrid (v2): Ed25519 + ML-DSA-65 over the same domain-separated bytes.
        let pq = load_or_create_pq_key(key_dir)?;
        let s = hybrid::sign(SIG_DOMAIN, &key, Some(&pq), body.as_bytes())
            .map_err(|_| CatDbError("bad_key"))?;
        Ok(SignedLessonBundle {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
            body,
        })
    }

    /// Verifies and imports a peer's lesson bundle.
    ///
    /// * `trusted`: Ed25519 public keys (hex) the owner chose to trust; this node's own key is also accepted.
    ///
    /// Every shared fix becomes a `peer` candidate (LRN-5 ranking applies: it competes on its record here).
    /// New lessons start `learned` at confidence 0.2 with no occurrences; nothing is taught to the routed
    /// categories and nothing becomes `verified` until it works on this node. Re-importing the same bundle
    /// changes nothing.
    ///
    /// Errors: as [`verify`], plus `bad_bundle` for a future `created_at` or a lesson failing the text checks.
    pub fn lessons_import_bundle(
        &mut self,
        b: &SignedLessonBundle,
        trusted: &[String],
        key_dir: Option<&Path>,
        now: i64,
        lim: &LessonLimits,
    ) -> Result<BundleImportReport, CatDbError> {
        self.lessons_schema()?;
        let own = match key_dir {
            Some(d) if d.join(KEY_FILE).exists() => Some(public_key_hex(d)?),
            _ => None,
        };
        let (body, publisher) = verify(b, trusted, own.as_deref())?;
        if body.created_at > now + SKEW_S {
            return Err(CatDbError("bad_bundle"));
        }
        // Check every lesson before storing any (all or nothing for malformed bundles).
        let mut clean = Vec::with_capacity(body.lessons.len());
        for l in &body.lessons {
            let tool = check_tool(&l.tool)
                .map_err(|_| CatDbError("bad_bundle"))?
                .to_string();
            if l.shape.trim().is_empty()
                || l.shape.chars().count() > MAX_SHAPE_CHARS
                || l.shape.chars().any(|c| c.is_control())
                || l.fix.trim().is_empty()
            {
                return Err(CatDbError("bad_bundle"));
            }
            // SECURITY: scrub again on our side; a peer's scrubber may be older or absent (CWE-312).
            let fix = cut(&scrub(&l.fix), MAX_FIX_BYTES);
            clean.push((tool, l.shape.clone(), fix));
        }
        self.conn()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS lesson_peer(signature TEXT NOT NULL, publisher TEXT NOT NULL, \
                 fix TEXT NOT NULL, imported_at INTEGER NOT NULL, PRIMARY KEY(signature, publisher, fix));",
            )
            .map_err(sq)?;
        let mut rep = BundleImportReport {
            publisher: publisher.clone(),
            ..Default::default()
        };
        for (tool, shape, fix) in clean {
            let sig = signature(&tool, &shape);
            let seen = self
                .conn()
                .execute(
                    "INSERT OR IGNORE INTO lesson_peer(signature, publisher, fix, imported_at) VALUES (?1, ?2, ?3, ?4)",
                    params![sig, publisher, fix, now],
                )
                .map_err(sq)?;
            if seen == 0 {
                rep.unchanged += 1;
                continue;
            }
            match self.lesson_get(&sig)? {
                Some(_) => {
                    // Known here: the peer's fix joins the candidates; the record decides which is shown.
                    self.lesson_record_fix(&sig, &fix, "peer", now)?;
                    rep.new_candidates += 1;
                }
                None => {
                    // SECURITY: imports count toward the lesson cap like local lessons (CWE-400).
                    self.lessons_evict_for_room(lim)?;
                    self.conn()
                        .execute(
                            "INSERT INTO lesson(signature, tool, shape, status, occurrences, first_seen, last_seen, \
                             fix, fix_source, fixed_at, confidence) \
                             VALUES (?1, ?2, ?3, 'learned', 0, ?4, ?4, ?5, 'peer', ?4, ?6)",
                            params![sig, tool, shape, now, fix, PEER_CONFIDENCE],
                        )
                        .map_err(sq)?;
                    self.conn()
                        .execute(
                            "INSERT OR IGNORE INTO lesson_fix(signature, fix, source, added_at) VALUES (?1, ?2, 'peer', ?3)",
                            params![sig, fix, now],
                        )
                        .map_err(sq)?;
                    rep.new_lessons += 1;
                }
            }
        }
        Ok(rep)
    }
}
