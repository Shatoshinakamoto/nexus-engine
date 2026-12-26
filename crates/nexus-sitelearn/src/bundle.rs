//! File: crates/nexus-sitelearn/src/bundle.rs
//!
//! Security references in this file: NIST SI-7, CWE-345, CWE-347, CWE-312, OWASP LLM01, CWE-400, CWE-522, NIST SC-12 (cited in the comments below).
//!
//! Purpose: signed **site bundles** (roadmap SL-7). One node crawls a site; it exports what it
//! learned (pages, chunk texts, provenance, the crawl time) as a bundle signed with its Ed25519
//! key; other nodes that trust that key import it instead of crawling the site themselves. An
//! imported site counts as learned from the bundle's crawl time, so the per-site window applies
//! across peers: one crawl per site per window can serve a whole network, which is the politest
//! possible behaviour towards the site.
//!
//! Format (`nexus-site-bundle-v1`): JSON `{"body": "<JSON text>", "public_key": hex, "signature":
//! hex}`. The signature covers the exact bytes of `body`, so no re-serialisation can change what
//! was signed. `body` holds scope, seed link, category, crawl time, refresh window, and the pages
//! (link, final link, title, fetch time, content hash, chunk texts).
//!
//! Envelope v2 (NTI-106, hybrid post-quantum): the same object plus `pq_alg` (`ml-dsa-65`),
//! `pq_public_key` and `pq_signature`; both signatures then cover
//! `nexus_pq_sign::hybrid::message("nexus-site-bundle", ...)` (both public keys + the body bytes)
//! and both must verify. Exports are v2; v1 bundles still verify unless `NEXUS_REQUIRE_PQ=1`.
//!
//! Inputs: a bundle file from a peer (untrusted until verified, and its text stays untrusted data
//! after that); the local config (trusted keys). Outputs: ledger rows + catdb passages.
//!
//! Security controls:
//! - Authenticity / integrity: Ed25519 (`ring`, RFC 8032) over the body bytes; the public key must
//!   be in `trusted_bundle_keys` or be this node's own key (deny by default, NIST SI-7, CWE-345,
//!   CWE-347). v2 adds ML-DSA-65 (FIPS 204, `nexus-pq-sign`) over the same domain-separated
//!   bytes: both required; the ML-DSA-65 key is `<catdb dir>/sitelearn-signing-mldsa65.pk8`.
//! - The signature proves who published, not that the text is true: every page link must be in
//!   the declared scope and pass `check_url` (no internal hosts), text is scrubbed again for
//!   secrets (CWE-312), and it is stored as reference data like any crawled page (OWASP LLM01).
//! - CWE-400: file size, page, chunk and text caps checked before anything is stored; strict
//!   JSON (`deny_unknown_fields`).
//! - Times in the future are refused (a peer cannot extend its own window).
//! - The signing key is PKCS#8 in `<catdb dir>/sitelearn-signing.key`, created 0600, never
//!   exported or logged (CWE-522, NIST SC-12).
//!
//! Dependencies: ring (workspace pin, Ed25519), serde_json, hex, nexus-catdb, nexus-pq-sign (ML-DSA-65
//! via aws-lc-rs =1.20.0 and the shared hybrid envelope, NTI-106).

use std::path::{Path, PathBuf};

use nexus_catdb::research::normalize_url;
use nexus_catdb::CatDb;
use nexus_pq_sign::hybrid::{self, Policy, Presented, Refusal};
use nexus_pq_sign::PqSigningKey;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};

use crate::config::SiteLearnConfig;
use crate::ledger::{Ledger, PageRow};
use crate::scope::{check_url, link_is_secret, without_secret, SiteScope};
use crate::scrub::scrub;
use crate::{now_ms, SiteLearnError};

/// Format label.
pub const FORMAT: &str = "nexus-site-bundle-v1";
/// Largest bundle file.
pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
/// Signing key file name in the catdb folder.
pub const KEY_FILE: &str = "sitelearn-signing.key";
/// ML-DSA-65 key file name in the catdb folder, beside [`KEY_FILE`] (NTI-106).
pub const PQ_KEY_FILE: &str = "sitelearn-signing-mldsa65.pk8";
/// Hybrid signature domain label of site bundles (inside the signed message; NTI-106).
pub const SIG_DOMAIN: &str = "nexus-site-bundle";
/// Allowed clock skew for "not in the future" checks.
const SKEW_MS: i64 = 5 * 60 * 1000;

/// The signed envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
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
pub struct BundleBody {
    pub format: String,
    pub scope: String,
    pub seed_url: String,
    pub whole_host: bool,
    pub category: String,
    /// When the publisher's crawl finished, ms.
    pub learned_at: i64,
    pub refresh_days: u32,
    pub pages: Vec<BundlePage>,
}

/// One page in a bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundlePage {
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub fetched_at: i64,
    pub content_sha256: String,
    pub chunks: Vec<String>,
}

/// Import result.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ImportOutcome {
    /// Stored; the site counts as learned from `learned_at`.
    Imported {
        site_id: i64,
        pages: usize,
        passages: usize,
        publisher: String,
        next_refresh_at: i64,
    },
    /// The local copy is as new or newer: nothing changed.
    LocalIsNewer { site_id: i64 },
}

/// Loads this node's signing key, creating the folder and key on first use (0600 on Unix, an owner-only ACL on
/// Windows that is re-applied on every load; a key owned by another account is refused with `bad_key`).
pub fn load_or_create_key(dir: &Path) -> Result<Ed25519KeyPair, SiteLearnError> {
    let path: PathBuf = dir.join(KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if !m.file_type().is_file() || m.len() > 4096 {
            return Err(SiteLearnError("io"));
        }
        // SECURITY (CWE-732, CWE-345): on Windows refuse a key another account owns, then re-apply the owner-only
        // ACL so keys created before this fix (which inherited the folder's ACL) are tightened on upgrade.
        #[cfg(windows)]
        {
            if !crate::winacl::owned_by_current_user(&path).map_err(|_| SiteLearnError("io"))? {
                return Err(SiteLearnError("bad_key"));
            }
            crate::winacl::restrict_to_owner(&path).map_err(|_| SiteLearnError("io"))?;
        }
        let bytes = std::fs::read(&path).map_err(|_| SiteLearnError("io"))?;
        return Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| SiteLearnError("bad_key"));
    }
    // A missing key folder is created; on Windows a folder made here is owner-only (inherited by the key).
    let made_dir = !dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| SiteLearnError("io"))?;
    #[cfg(windows)]
    if made_dir {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| SiteLearnError("io"))?;
    }
    #[cfg(not(windows))]
    let _ = made_dir;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| SiteLearnError("bad_key"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: private key readable by the owner only (CWE-732, NIST SC-12).
        o.mode(0o600);
    }
    use std::io::Write;
    let mut f = o.open(&path).map_err(|_| SiteLearnError("io"))?;
    // SECURITY: Windows has no mode bits; replace the inherited ACL before any key byte is written (CWE-732).
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&path).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(SiteLearnError("io"));
    }
    f.write_all(pkcs8.as_ref())
        .map_err(|_| SiteLearnError("io"))?;
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| SiteLearnError("bad_key"))
}

/// This node's public key (hex).
pub fn public_key_hex(dir: &Path) -> Result<String, SiteLearnError> {
    Ok(hex::encode(load_or_create_key(dir)?.public_key().as_ref()))
}

/// Loads this node's ML-DSA-65 key ([`PQ_KEY_FILE`] in `dir`), creating it on first use (NTI-106).
///
/// Errors: `bad_key` when malformed or readable/replaceable by another account (refused, never
/// replaced), `io` when it cannot be created.
///
/// # Security
/// Owner-only file created before any key byte is written, never overwritten
/// (`nexus_pq_sign::key_file`; CWE-732, CWE-367, NIST SC-12).
pub fn load_or_create_pq_key(dir: &Path) -> Result<PqSigningKey, SiteLearnError> {
    PqSigningKey::load_or_create_at(&dir.join(PQ_KEY_FILE)).map_err(|e| {
        if e.contains("write") || e.contains("folder") || e.contains("permissions") {
            SiteLearnError("io")
        } else {
            SiteLearnError("bad_key")
        }
    })
}

/// Builds and signs a bundle for one learned site.
///
/// Left out: a page whose link lets its holder in (an older version could learn one), and a passage that did not come
/// from the page, whatever number the ledger noted for it.
///
/// Errors: `not_found`, `not_learned` (site never finished a crawl), `link_secret` (the site itself was learned under
/// such a link), `catdb`, `io`, `bad_key`.
///
/// Security: a bundle is made for other people, and a signature vouches for it. So it holds no access link of the person
/// (CWE-522, CWE-598), and none of their own notes (CWE-200, CWE-639).
pub fn export(
    ledger: &Ledger,
    catdb_dir: &Path,
    site_id: i64,
) -> Result<SignedBundle, SiteLearnError> {
    let site = ledger.site(site_id)?;
    let learned_at = site
        .last_completed_at
        .ok_or(SiteLearnError("not_learned"))?;
    if link_is_secret(&site.seed_url) {
        return Err(SiteLearnError("link_secret"));
    }
    let (_, _, _, _, whole_host) = ledger.site_scope(site_id)?;
    let db = CatDb::open(catdb_dir.join(format!("{}.catdb", site.catdb)))?;
    let mut pages = Vec::new();
    for p in ledger.pages(site_id, 20_000)? {
        if link_is_secret(&p.url) {
            continue;
        }
        let mut ids = p.passage_ids.clone();
        if ids.is_empty() {
            ids.extend(p.passage_id);
        }
        let mut chunks = Vec::new();
        for id in ids {
            match db.passage_text(id) {
                Ok((_, source, text)) if nexus_catdb::db::is_from(&source, &p.url) => {
                    chunks.push(text)
                }
                Ok(_) => {}
                Err(e) if e.0 == "not_found" => {}
                Err(e) => return Err(e.into()),
            }
        }
        if chunks.is_empty() {
            continue;
        }
        pages.push(BundlePage {
            final_url: without_secret(&p.final_url),
            url: p.url,
            title: p.title,
            fetched_at: p.fetched_at,
            content_sha256: p.content_sha256,
            chunks,
        });
    }
    let body = BundleBody {
        format: FORMAT.into(),
        scope: site.scope.clone(),
        seed_url: site.seed_url.clone(),
        whole_host,
        category: site.category.clone(),
        learned_at,
        refresh_days: site.refresh_days as u32,
        pages,
    };
    let body = serde_json::to_string(&body).map_err(|_| SiteLearnError("store"))?;
    let key = load_or_create_key(catdb_dir)?;
    // NTI-106: always hybrid (v2): Ed25519 + ML-DSA-65 over the same domain-separated bytes.
    let pq = load_or_create_pq_key(catdb_dir)?;
    let s = hybrid::sign(SIG_DOMAIN, &key, Some(&pq), body.as_bytes())
        .map_err(|_| SiteLearnError("bad_key"))?;
    Ok(SignedBundle {
        body,
        public_key: s.public_key,
        signature: s.signature,
        pq_alg: s.pq_alg,
        pq_public_key: s.pq_public_key,
        pq_signature: s.pq_signature,
    })
}

/// Verifies a bundle's signature and publisher; returns the parsed body and the publisher key.
/// The post-quantum policy comes from `NEXUS_REQUIRE_PQ` (see [`verify_with`]).
///
/// Errors: `bad_bundle` (malformed, wrong format, bad signature), `untrusted_publisher`,
/// `pq_required`.
pub fn verify(
    b: &SignedBundle,
    trusted: &[String],
    own_key: Option<&str>,
) -> Result<BundleBody, SiteLearnError> {
    verify_with(b, trusted, own_key, Policy::from_env())
}

/// [`verify`] with an explicit post-quantum policy (NTI-106): v2 needs both signatures; v1 is
/// refused with `pq_required` when `policy.require_pq`.
pub fn verify_with(
    b: &SignedBundle,
    trusted: &[String],
    own_key: Option<&str>,
    policy: Policy,
) -> Result<BundleBody, SiteLearnError> {
    let bad = SiteLearnError("bad_bundle");
    if b.body.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(bad);
    }
    // SECURITY: signatures first (both in v2), over the exact body bytes (CWE-347).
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
    .map_err(|r| match r {
        Refusal::PqRequired => SiteLearnError("pq_required"),
        Refusal::Malformed | Refusal::BadSignature => bad,
    })?;
    let pk_hex = checked.public_key;
    // SECURITY: deny by default: only keys the owner listed, or our own (NIST SI-7, CWE-345).
    if !trusted.iter().any(|k| k.eq_ignore_ascii_case(&pk_hex)) && own_key != Some(pk_hex.as_str())
    {
        return Err(SiteLearnError("untrusted_publisher"));
    }
    let body: BundleBody = serde_json::from_str(&b.body).map_err(|_| bad)?;
    if body.format != FORMAT {
        return Err(bad);
    }
    Ok(body)
}

/// Imports a verified bundle into `catdb` (category: `category` or the bundle's).
///
/// A page whose link lets its holder in is skipped and the others are stored; the final address of a page is stored
/// without such a part (CWE-522, CWE-598).
///
/// Errors: as [`verify`], plus `bad_bundle` for any page outside the scope, future times, or caps
/// exceeded; `link_secret` when the site's own start link is such a link; `bad_category`; `too_many_sites`;
/// `catdb`/`store`.
pub fn import(
    ledger: &mut Ledger,
    cfg: &SiteLearnConfig,
    catdb_dir: &Path,
    b: &SignedBundle,
    catdb: &str,
    category: Option<&str>,
) -> Result<ImportOutcome, SiteLearnError> {
    nexus_catdb::validate_db_name(catdb).map_err(|_| SiteLearnError("bad_name"))?;
    let own = public_key_hex(catdb_dir).ok();
    let body = verify(b, &cfg.trusted_bundle_keys, own.as_deref())?;
    let bad = SiteLearnError("bad_bundle");
    let now = now_ms();
    // --- validate everything before storing anything ---
    let seed = check_url(&body.seed_url, cfg)?;
    if link_is_secret(seed.as_str()) {
        return Err(SiteLearnError("link_secret"));
    }
    let scope = SiteScope::from_seed(&seed, body.whole_host)?;
    if scope.key() != body.scope
        || body.learned_at > now + SKEW_MS
        || !(1..=crate::config::ceiling::MAX_REFRESH_DAYS).contains(&body.refresh_days)
        || body.pages.len() > crate::config::ceiling::MAX_PAGES_PER_SITE as usize
    {
        return Err(bad);
    }
    for p in &body.pages {
        let u = check_url(&p.url, cfg).map_err(|_| bad)?;
        // NTI-71: a peer may have learned documents (PDF/DOCX links); in a bundle they are text already, so
        // document links are in scope here even without a converter (nothing is parsed on import).
        if !scope.contains_with(&u, true)
            || p.fetched_at > now + SKEW_MS
            || p.chunks.is_empty()
            || p.chunks.len() > crate::chunk::MAX_CHUNKS
            || p.chunks
                .iter()
                .any(|c| c.len() > nexus_catdb::db::MAX_TEXT_BYTES)
            || p.title.len() > 4096
            || p.content_sha256.len() != 64
        {
            return Err(bad);
        }
    }
    let category = match category {
        Some(c) => nexus_catdb::parse_category(c)
            .map_err(|_| SiteLearnError("bad_category"))?
            .join("/"),
        None => nexus_catdb::parse_category(&body.category)
            .map_err(|_| SiteLearnError("bad_category"))?
            .join("/"),
    };
    let publisher = format!("peer:{}", &b.public_key.to_ascii_lowercase()[..16]);

    // --- site row: the window counts from the publisher's crawl ---
    let site_id = match ledger.site_id(&scope.key())? {
        Some(id) => {
            let s = ledger.site(id)?;
            if s.last_completed_at.is_some_and(|t| t >= body.learned_at) || s.status == "crawling" {
                return Ok(ImportOutcome::LocalIsNewer { site_id: id });
            }
            id
        }
        None => {
            if ledger.site_count()? >= cfg.max_sites as i64 {
                return Err(SiteLearnError("too_many_sites"));
            }
            let seed_norm = normalize_url(seed.as_str())?;
            let key = scope.key();
            let new = crate::ledger::NewSite {
                site_key: &key,
                seed_url: &seed_norm,
                scheme: &scope.scheme,
                host: &scope.host,
                port: scope.port,
                prefix: &scope.prefix,
                whole_host: body.whole_host,
                catdb,
                category: &category,
                requested_by: &publisher,
                refresh_days: body.refresh_days,
                auto_refresh: cfg.auto_refresh,
                max_pages: cfg.max_pages_per_site,
                max_depth: cfg.max_depth,
                // An imported bundle is learned text already; nothing is rendered for it.
                render_js: false,
            };
            ledger.insert_site(&new, &nexus_catdb::research::url_key(&seed_norm), now)?
        }
    };
    let generation = ledger.start_generation(site_id, now)?;
    let mut db = CatDb::open(catdb_dir.join(format!("{catdb}.catdb")))?;
    let mut passages = 0usize;
    let mut stored_pages = 0usize;
    for p in &body.pages {
        let norm = normalize_url(&p.url)?;
        // SECURITY: somebody's personal access is not stored here, and one such page does not cost the others.
        if link_is_secret(&norm) {
            continue;
        }
        let key = nexus_catdb::research::url_key(&norm);
        let prev = ledger.page(site_id, &key)?;
        let (title, red_t) = scrub(&p.title);
        let mut ids = Vec::new();
        let mut redactions = red_t;
        for (i, c) in p.chunks.iter().enumerate() {
            // SECURITY: never trust a peer's scrubbing (CWE-312).
            let (clean, red) = scrub(c);
            redactions += red;
            let r = if i == 0 {
                db.research_remember(&norm, &title, &clean, &category, None)
            } else {
                db.teach(&category, &clean, &format!("{norm}#part-{}", i + 1))
            };
            match r {
                Ok(o) => ids.push(o.passage_id),
                Err(e) if e.0 == "no_tokens" || e.0 == "empty_text" => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(pr) = &prev {
            let mut old = pr.passage_ids.clone();
            old.extend(pr.passage_id);
            for id in old {
                if !ids.contains(&id) {
                    // SECURITY: only this page's own passages (CWE-639).
                    let _ = db.forget_from(id, &pr.url);
                }
            }
        }
        if ids.is_empty() {
            continue;
        }
        passages += ids.len();
        stored_pages += 1;
        ledger.enqueue(site_id, &key, &norm, 1, now, generation)?;
        ledger.mark(site_id, &key, "done", None, false)?;
        let kind = if prev.is_some() { "changed" } else { "new" };
        ledger.upsert_page(
            site_id,
            &key,
            &PageRow {
                url: norm.clone(),
                final_url: without_secret(&p.final_url.chars().take(2048).collect::<String>()),
                title: title.clone(),
                fetched_at: p.fetched_at,
                // 0 = imported from a bundle (not fetched by this node).
                http_status: 0,
                etag: None,
                last_modified: None,
                content_sha256: p.content_sha256.to_ascii_lowercase(),
                passage_id: ids.first().copied(),
                redactions: redactions as i64,
                bytes: p.chunks.iter().map(|c| c.len() as i64).sum(),
                requested_by: publisher.clone(),
                generation,
                passage_ids: ids,
            },
        )?;
        ledger.record_change(site_id, generation, now, &norm, kind, &title)?;
    }
    // Every queued link of this generation is covered by the bundle: finish at the publisher's time.
    // Full publisher key as provenance (the short `peer:` label goes on passages).
    ledger.finish_imported(site_id, body.learned_at, &b.public_key.to_ascii_lowercase())?;
    let s = ledger.site(site_id)?;
    Ok(ImportOutcome::Imported {
        site_id,
        pages: stored_pages,
        passages,
        publisher,
        next_refresh_at: s.next_refresh_at.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tampered_or_untrusted_bundles_are_refused() {
        let dir =
            std::env::temp_dir().join(format!("sl-bundle-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = load_or_create_key(&dir).unwrap();
        let body = r#"{"format":"nexus-site-bundle-v1"}"#.to_string();
        let sig = hex::encode(key.sign(body.as_bytes()).as_ref());
        let pk = hex::encode(key.public_key().as_ref());
        let b = SignedBundle {
            body: body.clone(),
            public_key: pk.clone(),
            signature: sig.clone(),
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        };
        assert_eq!(verify(&b, &[], None).unwrap_err().0, "untrusted_publisher");
        // Signature checks pass with a trusted key; the body itself is then incomplete.
        assert_eq!(
            verify(&b, std::slice::from_ref(&pk), None).unwrap_err().0,
            "bad_bundle"
        );
        let tampered = SignedBundle {
            body: body.replace("v1", "v2"),
            ..b.clone()
        };
        assert_eq!(
            verify(&tampered, std::slice::from_ref(&pk), None)
                .unwrap_err()
                .0,
            "bad_bundle"
        );
        // Same key file is reused (stable identity).
        assert_eq!(public_key_hex(&dir).unwrap(), pk);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn hybrid_bundles_need_both_signatures_and_v1_can_be_refused() {
        // NTI-106: v2 = Ed25519 + ML-DSA-65 over the domain-separated message.
        let dir = std::env::temp_dir().join(format!("sl-pq-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = load_or_create_key(&dir).unwrap();
        let pq = load_or_create_pq_key(&dir).unwrap();
        let body = r#"{"format":"nexus-site-bundle-v1"}"#.to_string();
        let s = hybrid::sign(SIG_DOMAIN, &key, Some(&pq), body.as_bytes()).unwrap();
        let pk = s.public_key.clone();
        let v2 = SignedBundle {
            body: body.clone(),
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        };
        let trusted = std::slice::from_ref(&pk);
        let on = Policy { require_pq: true };
        // Both signatures good: the signature step passes (the test body itself is incomplete).
        assert_eq!(
            verify_with(&v2, trusted, None, on).unwrap_err().0,
            "bad_bundle"
        );
        let json = serde_json::to_string(&v2).unwrap();
        assert!(json.contains("\"pq_alg\":\"ml-dsa-65\""));
        let back: SignedBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back, v2);
        // The refusal above comes from the incomplete body: the signature step itself passes.
        fn p(b: &SignedBundle) -> Presented<'_> {
            Presented {
                public_key: &b.public_key,
                signature: &b.signature,
                pq_alg: b.pq_alg.as_deref(),
                pq_public_key: b.pq_public_key.as_deref(),
                pq_signature: b.pq_signature.as_deref(),
            }
        }
        assert!(hybrid::verify(SIG_DOMAIN, p(&v2), v2.body.as_bytes(), on).is_ok());
        // A lesson-bundle domain signature is not a site-bundle signature (cross-format replay).
        assert!(hybrid::verify("nexus-lesson-bundle", p(&v2), v2.body.as_bytes(), on).is_err());
        // Stripping the pq fields does not leave a valid v1 bundle.
        let stripped = SignedBundle {
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
            ..v2.clone()
        };
        assert!(hybrid::verify(
            SIG_DOMAIN,
            p(&stripped),
            v2.body.as_bytes(),
            Policy::default()
        )
        .is_err());
        // A v1 bundle is refused only when the person requires post-quantum signatures.
        let v1 = SignedBundle {
            signature: hex::encode(key.sign(body.as_bytes()).as_ref()),
            ..stripped
        };
        assert_eq!(
            verify_with(&v1, trusted, None, on).unwrap_err().0,
            "pq_required"
        );
        assert_eq!(
            verify_with(&v1, trusted, None, Policy::default())
                .unwrap_err()
                .0,
            "bad_bundle"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(PQ_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // The same ML-DSA-65 key is reused (stable identity).
        assert_eq!(
            load_or_create_pq_key(&dir).unwrap().public_key_hex(),
            v2.pq_public_key.unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
