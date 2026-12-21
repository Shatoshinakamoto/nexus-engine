// =============================================================================
// File: crates/nexus-share/src/manifest.rs
// Purpose: the `nexus-share-v1` package manifest (plan row CSH-1): what a shared item is, who published it, the
//          content it points to (by SHA-256 and CID), its preview text, categories and licence, and the hybrid
//          signature that binds all of it to the publisher's key. Listings, search and fetch all start here.
// Inputs / trust boundaries: manifest JSON from peers, gateways, hubs or IPFS (UNTRUSTED); the publisher's own
//          key pair when signing (trusted, loaded by the caller).
// Outputs: a checked [`Manifest`] plus the publisher key that signed it, or a fixed refusal code.
// Security controls:
//   - CWE-347 / NIST SI-7, SC-13: Ed25519 (RFC 8032), optionally with ML-DSA-65 (FIPS 204) through
//     nexus-pq-sign's hybrid envelope, over the canonical manifest without its `sig` object; domain label
//     `nexus-share-v1` stops a signature for another NEXUS format from being replayed here. Trust in a key stays
//     with the reader.
//   - CWE-20 / CWE-400: strict structs (`deny_unknown_fields`), allow-list patterns and lengths for every text
//     field, caps on lists, 256 KiB manifest cap, all checked before signature work.
//   - CWE-22: file paths are relative, segment by segment through `unixfs::name_ok`.
//   - CWE-79: titles and summaries are plain text without control characters; README rendering is a separate,
//     sanitising step in the desktop (CSH-9).
//   - CWE-918: source URLs (pointer-only items) must be `https://` with a host name, no user info, no port.
// Dependencies: serde/serde_json, ring (Ed25519 key pairs), nexus-pq-sign (hybrid envelope), crate::canonical,
//          crate::cid, crate::unixfs.
// =============================================================================

//! `nexus-share-v1` manifests: parse, check, sign and verify.

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use nexus_pq_sign::mldsa::PqSigningKey;

use crate::canonical::canonical;
use crate::cid::Cid;
use crate::kinds::Kind;
use crate::unixfs::name_ok;

/// Format id of the manifest.
pub const FORMAT: &str = "nexus-share-v1";
/// Signature domain label (inside the signed message, prevents cross-format replay).
pub const SIG_DOMAIN: &str = "nexus-share-v1";
/// Largest manifest accepted.
pub const MAX_MANIFEST: usize = 256 * 1024;
/// Most files one package may list.
pub const MAX_FILES: usize = 1_000;

/// Top-level categories (plan section 6). Sub-categories are free (`top/sub`).
pub const TOP_CATEGORIES: &[&str] = &[
    "models",
    "adapters",
    "quorums",
    "routing",
    "skills",
    "tools",
    "prompts",
    "runtime",
    "embodied",
    "databases",
    "workflows",
    "setups",
    "datasets",
];

/// One content file of a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relative path inside the content folder, `/`-separated.
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    /// UnixFS CID of this file (same as `ipfs add --cid-version=1`).
    pub cid: String,
}

/// Optional display details of the publisher (the key in `sig` is what counts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// A P2P contributor account id, shown as "verified" only when a hub confirms the key binding (CSH-17).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// What the publish step removed (CSH-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RedactionInfo {
    pub rules: Vec<String>,
    pub removed: u64,
    pub report_sha256: String,
}

/// Labels shown on the card and used by filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    /// The package holds scripts or commands (skills, MCP toolkits). They are never run on install.
    #[serde(default)]
    pub contains_scripts: bool,
    /// Adult content; follows the person's mature-content switch.
    #[serde(default)]
    pub mature: bool,
}

/// The hybrid signature fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigFields {
    pub public_key: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// A `nexus-share-v1` manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub kind: Kind,
    /// Machine name, `[a-z0-9][a-z0-9-]{0,63}`.
    pub name: String,
    /// `MAJOR.MINOR.PATCH`, numbers only.
    pub version: String,
    pub title: String,
    pub summary: String,
    /// Path of the README inside the content folder, shown as the Markdown preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readme: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// SPDX licence expression, or `NOASSERTION`.
    pub licence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<Publisher>,
    pub files: Vec<FileEntry>,
    /// UnixFS CID of the content folder.
    pub root_cid: String,
    /// Kind-specific details (LoRA compatibility, model identity, ...), checked by `kinds`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction: Option<RedactionInfo>,
    #[serde(default)]
    pub labels: Labels,
    /// The manifest CID this version updates or forks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Listed only: content is fetched from these original https sources, never seeded (CSH-D6).
    #[serde(default)]
    pub pointer_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_urls: Vec<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A manifest whose checks and signature passed.
#[derive(Debug, Clone)]
pub struct Verified {
    pub manifest: Manifest,
    /// Ed25519 publisher key, lowercase hex.
    pub publisher_key: String,
    /// ML-DSA-65 key id when the signature is hybrid.
    pub pq_key_id: Option<String>,
    /// CID (raw codec) of the exact manifest bytes that were checked.
    pub manifest_cid: Cid,
}

fn plain_text(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    // SECURITY: no control characters (log injection CWE-117, terminal escapes), lengths bounded (CWE-400).
    n >= min && n <= max && !s.chars().any(|c| c.is_control()) && s.trim() == s
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True for `a-z0-9` words joined by single `-`, 1..=`max` bytes, starting with a letter or digit.
pub fn slug_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// True for a relative `/`-separated path of allowed segments, at most 8 deep and 512 bytes.
pub fn rel_path_ok(p: &str) -> bool {
    p.len() <= 512 && {
        let segs: Vec<&str> = p.split('/').collect();
        segs.len() <= 8 && segs.iter().all(|s| name_ok(s))
    }
}

fn version_ok(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 6
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

fn licence_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 128
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .+-()".contains(&b))
}

fn time_ok(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

/// True for an `https://host/...` URL without user info or port (pointer-only sources).
pub fn https_url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    u.len() <= 2048
        && !u.chars().any(|c| c.is_control() || c == ' ')
        && !host.is_empty()
        && host.contains('.')
        // SECURITY: no credentials and no explicit port in the authority (CWE-918, CWE-522).
        && !host.contains('@')
        && !host.contains(':')
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl Manifest {
    /// Checks every field except the signature.
    ///
    /// # Errors
    /// A fixed code naming the first bad field, e.g. `bad_name`, `bad_files`.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != FORMAT {
            return e("bad_format");
        }
        if !slug_ok(&self.name, 64) {
            return e("bad_name");
        }
        if !version_ok(&self.version) {
            return e("bad_version");
        }
        if !plain_text(&self.title, 1, 120) {
            return e("bad_title");
        }
        if !plain_text(&self.summary, 1, 500) {
            return e("bad_summary");
        }
        if self.categories.len() > 4
            || self.categories.iter().any(|c| {
                let mut it = c.splitn(2, '/');
                let top = it.next().unwrap_or("");
                !TOP_CATEGORIES.contains(&top) || it.next().is_some_and(|s| !slug_ok(s, 32))
            })
        {
            return e("bad_categories");
        }
        if self.tags.len() > 16 || self.tags.iter().any(|t| !slug_ok(t, 32)) {
            return e("bad_tags");
        }
        if !licence_ok(&self.licence) {
            return e("bad_licence");
        }
        if let Some(p) = &self.publisher {
            if p.display_name
                .as_deref()
                .is_some_and(|d| !plain_text(d, 1, 64))
                || p.account.as_deref().is_some_and(|a| !slug_ok(a, 64))
            {
                return e("bad_publisher");
            }
        }
        if Cid::parse(&self.root_cid).is_err() {
            return e("bad_root_cid");
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return e("bad_files");
        }
        let mut prev: Option<&str> = None;
        for f in &self.files {
            // SECURITY: sorted, unique, safe relative paths (CWE-22, CWE-436).
            if !rel_path_ok(&f.path)
                || prev.is_some_and(|p| p >= f.path.as_str())
                || !lower_hex(&f.sha256, 64)
                || Cid::parse(&f.cid).is_err()
            {
                return e("bad_files");
            }
            prev = Some(&f.path);
        }
        if let Some(r) = &self.readme {
            if !self.files.iter().any(|f| &f.path == r) || !r.ends_with(".md") {
                return e("bad_readme");
            }
        }
        if let Some(r) = &self.redaction {
            if r.rules.len() > 32
                || r.rules
                    .iter()
                    .any(|x| !x.bytes().all(|b| b.is_ascii_alphanumeric()) || x.len() > 8)
                || !lower_hex(&r.report_sha256, 64)
            {
                return e("bad_redaction");
            }
        }
        if let Some(p) = &self.parent {
            if Cid::parse(p).is_err() {
                return e("bad_parent");
            }
        }
        if self.source_urls.len() > 8 || self.source_urls.iter().any(|u| !https_url_ok(u)) {
            return e("bad_source_urls");
        }
        if self.pointer_only && self.source_urls.is_empty() {
            return e("pointer_needs_source");
        }
        if !time_ok(&self.created_at) {
            return e("bad_created_at");
        }
        crate::kinds::check_compat(self.kind, self.compat.as_ref())?;
        Ok(())
    }

    /// The bytes the signature covers: the canonical manifest without `sig`.
    ///
    /// # Errors
    /// Canonical-form errors (`float_refused`, `too_deep`, ...).
    pub fn signed_payload(&self) -> Result<Vec<u8>, String> {
        let mut v = serde_json::to_value(self).map_err(|_| "encode_failed")?;
        if let Value::Object(m) = &mut v {
            m.remove("sig");
        }
        canonical(&v).map_err(String::from)
    }

    /// Signs the manifest in place (hybrid when `pq` is given) and returns the final manifest bytes
    /// (canonical, with `sig`).
    ///
    /// # Errors
    /// Check failures, `bad_domain`, `pq-sign-failed`.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        let payload = self.signed_payload()?;
        let s = hybrid::sign(SIG_DOMAIN, ed, pq, &payload)?;
        self.sig = Some(SigFields {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        });
        let v = serde_json::to_value(&*self).map_err(|_| "encode_failed")?;
        canonical(&v).map_err(String::from)
    }
}

/// Parses and verifies manifest bytes.
///
/// The bytes must be the canonical form (what [`Manifest::sign`] returns), so the manifest CID names exactly one
/// text. Trust in the returned key is the caller's decision.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, field codes from [`Manifest::check`], and the hybrid
/// refusal codes `malformed_signature`, `bad_signature`, `pq_required`.
pub fn verify_bytes(bytes: &[u8], policy: Policy) -> Result<Verified, String> {
    // SECURITY: size cap before parsing (CWE-400).
    if bytes.len() > MAX_MANIFEST {
        return Err("too_big".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let m: Manifest = serde_json::from_value(v).map_err(|_| "bad_json")?;
    let sig = m.sig.clone().ok_or("unsigned")?;
    m.check()?;
    let payload = m.signed_payload()?;
    let checked = hybrid::verify(
        SIG_DOMAIN,
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        policy,
    )
    .map_err(|r| r.code().to_string())?;
    Ok(Verified {
        manifest: m,
        publisher_key: checked.public_key,
        pq_key_id: checked.pq_key_id,
        manifest_cid: Cid::of(crate::cid::CODEC_RAW, bytes),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    pub(crate) fn key() -> Ed25519KeyPair {
        let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
    }

    pub(crate) fn sample() -> Manifest {
        Manifest {
            format: FORMAT.into(),
            kind: Kind::Prompt,
            name: "sql-helper".into(),
            version: "1.0.0".into(),
            title: "SQL helper persona".into(),
            summary: "A persona that writes careful SQL.".into(),
            readme: Some("README.md".into()),
            categories: vec!["prompts/coding".into()],
            tags: vec!["sql".into()],
            licence: "Apache-2.0".into(),
            publisher: None,
            files: vec![FileEntry {
                path: "README.md".into(),
                bytes: 5,
                sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
                cid: "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq".into(),
            }],
            root_cid: "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq".into(),
            compat: None,
            redaction: None,
            labels: Labels::default(),
            parent: None,
            pointer_only: false,
            source_urls: vec![],
            created_at: "2026-12-21T06:00:00Z".into(),
            sig: None,
        }
    }

    #[test]
    fn sign_verify_and_tamper() {
        let k = key();
        let mut m = sample();
        let bytes = m.sign(&k, None).unwrap();
        let v = verify_bytes(&bytes, Policy::default()).unwrap();
        assert_eq!(v.manifest.name, "sql-helper");
        // Any change to the signed text is refused.
        let t = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("careful", "careless");
        assert_eq!(
            verify_bytes(t.as_bytes(), Policy::default()).unwrap_err(),
            "bad_signature"
        );
        // Non-canonical spelling of the same value is refused (one text per manifest CID).
        let mut pretty =
            serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&bytes).unwrap()).unwrap();
        pretty.push(b'\n');
        assert_eq!(
            verify_bytes(&pretty, Policy::default()).unwrap_err(),
            "not_canonical"
        );
        // A v1 (Ed25519-only) signature is refused when PQ is required.
        assert_eq!(
            verify_bytes(&bytes, Policy { require_pq: true }).unwrap_err(),
            "pq_required"
        );
    }

    #[test]
    fn hybrid_signature_verifies() {
        let k = key();
        let pq = PqSigningKey::generate().unwrap();
        let mut m = sample();
        let bytes = m.sign(&k, Some(&pq)).unwrap();
        let v = verify_bytes(&bytes, Policy { require_pq: true }).unwrap();
        assert!(v.pq_key_id.is_some());
    }

    #[test]
    fn field_checks() {
        let bad: Vec<Box<dyn Fn(&mut Manifest)>> = vec![
            Box::new(|m| m.name = "Bad Name".into()),
            Box::new(|m| m.version = "1.0".into()),
            Box::new(|m| m.title = "x\u{1b}[31m".into()),
            Box::new(|m| m.categories = vec!["nonsense".into()]),
            Box::new(|m| m.files[0].path = "../etc/passwd".into()),
            Box::new(|m| m.readme = Some("missing.md".into())),
            Box::new(|m| m.root_cid = "QmX".into()),
            Box::new(|m| {
                m.pointer_only = true;
            }),
            Box::new(|m| m.source_urls = vec!["https://user:pw@example.com/x".into()]),
            Box::new(|m| m.source_urls = vec!["http://example.com/x".into()]),
            Box::new(|m| m.created_at = "yesterday".into()),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut m = sample();
            f(&mut m);
            assert!(m.check().is_err(), "case {i}");
        }
        assert!(sample().check().is_ok());
    }

    #[test]
    fn unknown_fields_refused() {
        let k = key();
        let mut m = sample();
        let bytes = m.sign(&k, None).unwrap();
        let mut v: Value = serde_json::from_slice(&bytes).unwrap();
        v["extra"] = Value::from(1);
        let b = canonical(&v).unwrap();
        assert_eq!(verify_bytes(&b, Policy::default()).unwrap_err(), "bad_json");
    }
}
