// =============================================================================
// File: crates/nexus-share/src/publish.rs
// Purpose: the publish and install pipelines (plan rows CSH-4 and the verify half of CSH-1/2). Publish copies the
//          person's folder into a fresh staging folder (never touching the original), removes secrets and
//          personal details from text files (or stops and lists them), runs the kind's content check, hashes
//          every file (SHA-256 and UnixFS CID) and fills an unsigned manifest; the caller reviews it and signs.
//          Install verifies a manifest + CAR from any provider and unpacks it into a new folder only when every
//          signature, block, file hash and kind check passes.
// Inputs / trust boundaries: the publisher's folder (their own data, but may hold secrets they did not mean to
//          share); manifests and CARs from peers, gateways and IPFS (UNTRUSTED).
// Outputs: staging folder + manifest + redaction report; or a verified, unpacked package.
// Security controls:
//   - CWE-532 / CWE-200 / CWE-798 / NIST AU-9: every text file goes through nexus-redact (`redact_counted`, the same
//     rules as logs and `nexus pack`); by default any finding STOPS the publish with the list of files, and the
//     publisher must choose `apply_redaction` to publish the cleaned copy. The report (rule and line per finding,
//     never the text) is hashed into the manifest. Files with unknown extensions are cleaned too when they hold text;
//     titles, summaries, tags and file names are never changed silently: a finding there refuses the package.
//   - CWE-88: file names starting with `-` are refused, so nobody's `tool *` reads one as an option.
//   - CWE-22 / CWE-59: relative path allow-list, links refused, output folders must not exist.
//   - CWE-345 / CWE-347: install checks signature, CAR blocks, root CID, each file's SHA-256 + CID + size, that no
//     extra file is present, the kind check again, and that the derived `compat` equals the signed one.
//   - CWE-409: install output capped by caller limits.
// Dependencies: nexus-redact, sha2, crate::{kinds, manifest, unixfs, car, cid}.
// =============================================================================

//! Publish (stage + redact + describe) and install (verify + unpack).

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::car::{read_car, CarWriter, ReadLimits};
use crate::cid::Cid;
use crate::kinds::{check_content, list_files, Kind, KindReport};
use crate::manifest::{
    rel_path_ok, verify_bytes, FileEntry, Labels, Manifest, Publisher, RedactionInfo, Verified,
    FORMAT,
};
use crate::unixfs::{add_dir, add_file, unpack, NullSink, UnpackLimits};

/// Redaction rule-set id written into manifests. Version 2 (2026-12-22) adds GitLab, Google, npm, Stripe and JWT token
/// shapes and cleans text files of any extension. Version 3 (2026-12-26) adds PyPI and Docker Hub tokens, encrypted
/// JWTs, private keys without an END line and passwords in links. Packages that say `nxred1` or `nxred2` stay valid.
pub const REDACTION_RULES: &str = "nxred3";

/// Extensions scanned as text.
const TEXT_EXT: &[&str] = &[
    "md", "txt", "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg", "conf", "csv", "tsv", "py",
    "sh", "bash", "ps1", "bat", "cmd", "js", "mjs", "cjs", "ts", "rb", "pl", "lua", "html", "xml",
];

/// What the publisher typed in the publish form.
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub kind: Kind,
    pub name: String,
    pub version: String,
    pub title: String,
    pub summary: String,
    pub licence: String,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub readme: Option<String>,
    pub publisher: Option<Publisher>,
    pub parent: Option<String>,
    pub pointer_only: bool,
    pub source_urls: Vec<String>,
    pub mature: bool,
    /// Publish the cleaned copy when secrets were found (otherwise stop and list them).
    pub apply_redaction: bool,
    /// `YYYY-MM-DDTHH:MM:SSZ`; [`now_utc`] when empty.
    pub created_at: String,
}

/// Largest file with an unknown extension that is looked at as text (bigger ones are data, not prose).
const MAX_SNIFF: u64 = 16 << 20;

/// One finding in a file: line (from 1) and rule name, never the text (CWE-532).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LineFinding {
    pub line: usize,
    pub rule: &'static str,
}

/// One file's redaction count and where the findings are.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FileRedaction {
    pub path: String,
    pub removed: u64,
    /// At most `nexus_redact::MAX_FINDINGS`.
    pub findings: Vec<LineFinding>,
}

/// What the publish step removed (saved beside the manifest, hashed into it).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RedactionReport {
    pub format: &'static str,
    pub rules: Vec<String>,
    pub files: Vec<FileRedaction>,
    pub removed: u64,
    /// Files copied as they are because they are not text (weights, images); nothing was searched in them.
    pub not_scanned: Vec<String>,
}

/// Result of [`stage`].
#[derive(Debug, Clone)]
pub struct Staged {
    pub manifest: Manifest,
    pub report: RedactionReport,
    pub report_json: Vec<u8>,
    pub root: Cid,
}

/// The current UTC time as `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days, no time library).
pub fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn sha256_hex(p: &Path) -> Result<(String, u64), String> {
    let mut f = std::fs::File::open(p).map_err(|_| "read_failed")?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h).map_err(|_| "read_failed")?;
    Ok((hex::encode(h.finalize()), n))
}

fn is_text(rel: &str) -> bool {
    rel.rsplit_once('.')
        .is_some_and(|(_, e)| TEXT_EXT.contains(&e.to_ascii_lowercase().as_str()))
        || rel == "LICENSE"
        || rel == "NOTICE"
}

/// The text of `p` when it is one: known text extensions must be UTF-8; any other file up to [`MAX_SNIFF`] counts as
/// text when it is UTF-8 without NUL bytes (`.rst`, `.sql`, `Dockerfile`), so an unusual name does not skip cleaning.
///
/// # Errors
/// `read_failed`, `not_utf8:<p>`.
fn text_of(rel: &str, p: &Path) -> Result<Option<String>, String> {
    let known = is_text(rel);
    if !known && std::fs::metadata(p).map_err(|_| "read_failed")?.len() > MAX_SNIFF {
        return Ok(None);
    }
    let bytes = std::fs::read(p).map_err(|_| "read_failed")?;
    match String::from_utf8(bytes) {
        Ok(t) if known || !t.contains('\0') => Ok(Some(t)),
        Err(_) if known => Err(format!("not_utf8:{}", crate::unixfs::sanitize(rel))),
        _ => Ok(None),
    }
}

/// The tags of a package with the ones that its files give, so that a search finds them before anything is downloaded:
/// how a model's weights are stored (CSH-34) and what the skills of a pack do (CSH-36).
///
/// # Errors
/// `wrong_quant_tag` or `wrong_can_tag` when a tag of the publisher states something else than the files. There is room
/// for 16 tags; the ones of the files go in as far as they fit after the publisher's own.
fn with_file_tags(kind: Kind, tags: &[String], found: &KindReport) -> Result<Vec<String>, String> {
    // SECURITY: a word that the files do not carry is a false label (CWE-345). Other kinds use the words as they like.
    type IsTag = fn(&str) -> bool;
    let (own, is_tag, code): (Vec<&String>, IsTag, &str) = match kind {
        Kind::Model => (
            found.quant_tag.iter().collect(),
            crate::tensors::is_quant_tag,
            "wrong_quant_tag",
        ),
        Kind::EmbodiedPack | Kind::NxdbPack => (
            found.can_tags.iter().collect(),
            crate::packs::is_can_tag,
            "wrong_can_tag",
        ),
        _ => return Ok(tags.to_vec()),
    };
    if tags.iter().any(|t| is_tag(t) && !own.contains(&t)) {
        return Err(code.into());
    }
    let mut out = tags.to_vec();
    for t in own {
        if out.len() < 16 && !out.contains(t) {
            out.push(t.clone());
        }
    }
    Ok(out)
}

/// Refuses secrets and personal details in the text a listing shows: title, summary, tags.
///
/// # Errors
/// `secrets_in:<field>`. Never repaired silently: the person wrote this text and should see it change.
fn check_listing_text(o: &PackOptions) -> Result<(), String> {
    let tags = o.tags.join("\n");
    for (field, text) in [
        ("title", &o.title),
        ("summary", &o.summary),
        ("tags", &tags),
    ] {
        // SECURITY: this text is signed and shown in every index, outside the file redaction (CWE-200).
        if nexus_redact::redact_counted(text).1 > 0 {
            return Err(format!("secrets_in:{field}"));
        }
    }
    Ok(())
}

/// Copies `src` into the new folder `staging`, redacts, checks and describes it. `staging` is removed when anything
/// fails.
///
/// # Errors
/// `secrets_in:<field>` (title, summary, tags), `secrets_in:file_name`,
/// `staging_exists`, `bad_path:<p>`, `secrets_found:<n>:<files>` (when `apply_redaction` is off), `not_utf8:<p>`,
/// `proof_has_private_text:<p>`, `proof_of_another_file:<p>`, kind errors, manifest check errors.
pub fn stage(src: &Path, staging: &Path, o: &PackOptions) -> Result<Staged, String> {
    if staging.exists() {
        return Err("staging_exists".into());
    }
    let r = stage_new(src, staging, o);
    if r.is_err() {
        // SECURITY: one place for every way to fail, so a refused copy of the person's files never stays (CWE-459).
        let _ = std::fs::remove_dir_all(staging);
    }
    r
}

/// The work of [`stage`]; the caller made sure that `staging` is new and removes it after an error.
fn stage_new(src: &Path, staging: &Path, o: &PackOptions) -> Result<Staged, String> {
    check_listing_text(o)?;
    let files = list_files(src)?;
    for (rel, _) in &files {
        // SECURITY: `-rf.md` would be read as an option by commands run over `*` (CWE-88); checked before any write.
        if rel.split('/').any(|s| s.starts_with('-')) {
            return Err(format!("bad_path:{}", crate::unixfs::sanitize(rel)));
        }
        if nexus_redact::redact_counted(rel).1 > 0 {
            return Err("secrets_in:file_name".into());
        }
    }
    let mut not_scanned = Vec::new();
    std::fs::create_dir_all(staging).map_err(|_| "write_failed")?;
    let mut red = Vec::new();
    let mut removed = 0u64;
    for (rel, p) in &files {
        // SECURITY: every path segment allow-listed before anything is written (CWE-22).
        if !rel_path_ok(rel) {
            return Err(format!("bad_path:{}", crate::unixfs::sanitize(rel)));
        }
        let dst = staging.join(rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|_| "write_failed")?;
        }
        if let Some(text) = text_of(rel, p)? {
            // SECURITY: the shared NEXUS redaction rules (keys, tokens, emails, home paths, private IPs) (CWE-532).
            let (clean, n) = nexus_redact::redact_counted(&text);
            if n > 0 && crate::proof::allowed(o.kind) && crate::proof::in_folder(rel) {
                // SECURITY: a proof record can't be cleaned, a changed word breaks its signature. It is not shared at
                // all then; the person can leave it out (CWE-200).
                return Err(format!(
                    "proof_has_private_text:{}",
                    crate::unixfs::sanitize(rel)
                ));
            }
            if n > 0 {
                red.push(FileRedaction {
                    path: rel.clone(),
                    removed: n as u64,
                    findings: nexus_redact::scan(&text)
                        .into_iter()
                        .map(|f| LineFinding {
                            line: f.line,
                            rule: f.rule,
                        })
                        .collect(),
                });
                removed += n as u64;
            }
            std::fs::write(&dst, clean.as_bytes()).map_err(|_| "write_failed")?;
        } else {
            not_scanned.push(rel.clone());
            std::fs::copy(p, &dst).map_err(|_| "write_failed")?;
        }
    }
    let report = RedactionReport {
        format: "nexus-share-redaction-v1",
        rules: vec![REDACTION_RULES.into()],
        files: red,
        removed,
        not_scanned,
    };
    if removed > 0 && !o.apply_redaction {
        // SECURITY: fail closed, also when the staging copy is already clean: the person decides (CWE-200).
        let names: Vec<String> = report
            .files
            .iter()
            .take(8)
            .map(|f| crate::unixfs::sanitize(&f.path))
            .collect();
        return Err(format!("secrets_found:{removed}:{}", names.join(",")));
    }
    let kr = check_content(o.kind, staging)?;
    let tags = with_file_tags(o.kind, &o.tags, &kr)?;
    if !o.pointer_only {
        // SECURITY / licence (CSH-22): full model copies only when the licence allows redistribution (fail closed).
        let rels: Vec<String> = list_files(staging)?.into_iter().map(|(r, _)| r).collect();
        crate::licence::check_full_copy(o.kind, &o.licence, rels.iter().map(String::as_str))?;
    }
    let mut entries = Vec::new();
    for (rel, p) in list_files(staging)? {
        let (sha, bytes) = sha256_hex(&p)?;
        let cid = add_file(
            std::fs::File::open(&p).map_err(|_| "read_failed")?,
            &mut NullSink,
        )?
        .cid;
        entries.push(FileEntry {
            path: rel,
            bytes,
            sha256: sha,
            cid: cid.to_string(),
        });
    }
    // Manifest paths are sorted by byte order, which is how list_files sorts them.
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    // SECURITY: a record about another file is refused here, before anything is signed (CWE-345).
    crate::proof::check_links(o.kind, &entries, &kr.proofs)?;
    let root = add_dir(staging, &mut NullSink)?.cid;
    let report_json = serde_json::to_vec(&report).map_err(|_| "encode_failed")?;
    let mut categories = o.categories.clone();
    if categories.is_empty() {
        categories.push(o.kind.default_category().to_string());
    }
    let readme = o.readme.clone().or_else(|| {
        entries
            .iter()
            .find(|e| e.path == "README.md")
            .map(|e| e.path.clone())
    });
    let manifest = Manifest {
        format: FORMAT.into(),
        kind: o.kind,
        name: o.name.clone(),
        version: o.version.clone(),
        title: o.title.clone(),
        summary: o.summary.clone(),
        readme,
        categories,
        tags,
        licence: o.licence.clone(),
        publisher: o.publisher.clone(),
        files: entries,
        root_cid: root.to_string(),
        compat: kr.compat,
        redaction: Some(RedactionInfo {
            rules: report.rules.clone(),
            removed,
            report_sha256: hex::encode(Sha256::digest(&report_json)),
        }),
        labels: Labels {
            contains_scripts: kr.contains_scripts,
            mature: o.mature,
        },
        parent: o.parent.clone(),
        pointer_only: o.pointer_only,
        source_urls: o.source_urls.clone(),
        created_at: if o.created_at.is_empty() {
            now_utc()
        } else {
            o.created_at.clone()
        },
        sig: None,
    };
    manifest.check()?;
    Ok(Staged {
        manifest,
        report,
        report_json,
        root,
    })
}

/// Makes a new folder with a random name in the temp folder that only this account can open.
///
/// # Errors
/// `temp_failed`.
///
/// # Security
/// 128 random bits, created (never reused) with mode 0700, so another account cannot prepare or read it (CWE-377,
/// CWE-379). On Windows the temp folder already belongs to the account.
pub fn private_temp_dir() -> Result<PathBuf, String> {
    use ring::rand::SecureRandom;
    let mut r = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut r)
        .map_err(|_| "temp_failed")?;
    let p = std::env::temp_dir().join(format!("nexus-share-{}", hex::encode(r)));
    #[allow(unused_mut)]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&p).map_err(|_| "temp_failed")?;
    Ok(p)
}

/// What publishing `src` would do, for the person to look at first: files and sizes, what would be removed (rule and
/// line, never the text), what was not searched, labels, the number of signed proof records (CSH-28). Nothing is
/// signed; the working copy is removed.
///
/// # Errors
/// The [`stage`] codes and `temp_failed`.
pub fn review(src: &Path, o: &PackOptions) -> Result<serde_json::Value, String> {
    let tmp = private_temp_dir()?;
    let r = stage(
        src,
        &tmp.join("content"),
        &PackOptions {
            apply_redaction: true,
            ..o.clone()
        },
    );
    let _ = std::fs::remove_dir_all(&tmp);
    let s = r?;
    let m = &s.manifest;
    Ok(serde_json::json!({
        "dry_run": true,
        "files": m.files.iter().map(|f| serde_json::json!({"path": f.path, "bytes": f.bytes})).collect::<Vec<_>>(),
        "bytes": m.files.iter().map(|f| f.bytes).sum::<u64>(),
        "redaction": s.report,
        "contains_scripts": m.labels.contains_scripts,
        "proofs": crate::proof::count(m.kind, &m.files),
        "root_cid": m.root_cid,
    }))
}

/// Loads the publisher's Ed25519 key from `<dir>/share-ed25519.pk8`, creating it owner-only on first use.
///
/// # Errors
/// `key-folder`, `key-unreadable`, `key-malformed`, `key-generation`, `key-write-failed`, nexus-pq-sign key file codes.
///
/// # Security
/// Owner-only file and folder, checked on every load; links and oversized files refused (CWE-59, CWE-732, NIST
/// SC-12). Errors are fixed codes without key bytes or paths (CWE-209, CWE-532).
pub fn load_publisher_key(dir: &Path) -> Result<ring::signature::Ed25519KeyPair, String> {
    use nexus_pq_sign::key_file;
    use ring::signature::Ed25519KeyPair;
    let existed = dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| "key-folder")?;
    key_file::lock_new_dir(dir, existed)?;
    let path = dir.join("share-ed25519.pk8");
    match std::fs::symlink_metadata(&path) {
        Ok(m) => {
            if !m.is_file() || m.len() > 4096 {
                return Err("key-unreadable".into());
            }
            key_file::check_private(&path)?;
            let b = std::fs::read(&path).map_err(|_| "key-unreadable")?;
            Ed25519KeyPair::from_pkcs8(&b).map_err(|_| "key-malformed".into())
        }
        Err(_) => {
            let pk = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .map_err(|_| "key-generation")?;
            let mut f = key_file::create_private(&path)?;
            f.write_all(pk.as_ref()).map_err(|_| "key-write-failed")?;
            f.sync_all().map_err(|_| "key-write-failed")?;
            Ed25519KeyPair::from_pkcs8(pk.as_ref()).map_err(|_| "key-malformed".into())
        }
    }
}

/// What [`pack`] made.
#[derive(Debug, Clone, Serialize)]
pub struct Packed {
    pub manifest_cid: String,
    pub root_cid: String,
    pub publisher_key: String,
    pub hybrid: bool,
    pub files: usize,
    pub redacted: u64,
    pub contains_scripts: bool,
}

/// Stages, redacts, signs and exports `src` as a package in the new folder `out` (`manifest.json`, `content.car`,
/// `redaction-report.json`; also `content/` with `keep_staged`). `out` is removed when anything fails.
///
/// `hybrid` adds an ML-DSA-65 signature (FIPS 204) beside Ed25519.
///
/// # Errors
/// `out_exists`, the [`stage`], [`load_publisher_key`] and [`export_car`] codes, `write_failed`.
pub fn pack(
    src: &Path,
    out: &Path,
    o: &PackOptions,
    key_dir: &Path,
    hybrid: bool,
    keep_staged: bool,
) -> Result<Packed, String> {
    use nexus_pq_sign::mldsa::{key_path_beside, PqSigningKey};
    if out.exists() {
        return Err("out_exists".into());
    }
    let key = load_publisher_key(key_dir)?;
    let pq = hybrid
        .then(|| {
            PqSigningKey::load_or_create_at(&key_path_beside(&key_dir.join("share-ed25519.pk8")))
        })
        .transpose()?;
    std::fs::create_dir_all(out).map_err(|_| "write_failed")?;
    let r = (|| {
        let staging = out.join("content");
        let mut s = stage(src, &staging, o)?;
        let bytes = s.manifest.sign(&key, pq.as_ref())?;
        std::fs::write(out.join("manifest.json"), &bytes).map_err(|_| "write_failed")?;
        std::fs::write(out.join("redaction-report.json"), &s.report_json)
            .map_err(|_| "write_failed")?;
        export_car(&staging, &s.root, &out.join("content.car"))?;
        // SECURITY: read back through the verifier every receiver uses (CWE-345).
        let v = verify_bytes(&bytes, nexus_pq_sign::hybrid::Policy::default())?;
        if !keep_staged {
            std::fs::remove_dir_all(&staging).map_err(|_| "write_failed")?;
        }
        Ok(Packed {
            manifest_cid: v.manifest_cid.to_string(),
            root_cid: s.root.to_string(),
            publisher_key: v.publisher_key,
            hybrid: v.pq_key_id.is_some(),
            files: s.manifest.files.len(),
            redacted: s.report.removed,
            contains_scripts: s.manifest.labels.contains_scripts,
        })
    })();
    if r.is_err() {
        // SECURITY: a failed pack leaves no half-made package behind.
        let _ = std::fs::remove_dir_all(out);
    }
    r
}

/// Writes the staged folder as a CAR file (streamed; blocks in build order).
///
/// # Errors
/// `root_changed` when the folder changed since staging; write errors.
pub fn export_car(staging: &Path, root: &Cid, out: &Path) -> Result<(), String> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|_| "write_failed")?;
    let mut w = CarWriter::new(std::io::BufWriter::new(f), root)?;
    let got = add_dir(staging, &mut w)?.cid;
    w.into_inner().flush().map_err(|_| "write_failed")?;
    if &got != root {
        let _ = std::fs::remove_file(out);
        return Err("root_changed".into());
    }
    Ok(())
}

/// Install limits.
#[derive(Debug, Clone, Copy)]
pub struct InstallLimits {
    pub max_total_bytes: u64,
    pub max_blocks: usize,
    pub max_files: usize,
}

impl Default for InstallLimits {
    fn default() -> Self {
        // Sized for small item kinds; model installs pass larger limits explicitly.
        Self {
            max_total_bytes: 1 << 30,
            max_blocks: 1 << 16,
            max_files: crate::manifest::MAX_FILES,
        }
    }
}

/// Verifies a manifest and its CAR and unpacks the content into the new folder `out`.
///
/// On any failure `out` is removed, so a half-checked package never stays on disk.
///
/// # Errors
/// Manifest codes, CAR codes, `root_mismatch`, `file_mismatch:<p>`, `extra_file:<p>`, `missing_file:<p>`,
/// `compat_mismatch`, `proof_of_another_file:<p>`, kind codes.
pub fn install<R: std::io::Read>(
    manifest_bytes: &[u8],
    car: R,
    out: &Path,
    policy: nexus_pq_sign::hybrid::Policy,
    lim: InstallLimits,
) -> Result<Verified, String> {
    let v = verify_bytes(manifest_bytes, policy)?;
    let r = install_checked(&v, car, out, lim);
    if r.is_err() && out.exists() {
        let _ = std::fs::remove_dir_all(out);
    }
    r.map(|_| v)
}

/// Verifies a manifest and installs its content from a block store (after a peer fetch, CSH-12) into the new
/// folder `out`. Same checks as [`install`]; `out` is removed on any failure.
///
/// # Errors
/// Manifest codes, `missing_block`, `too_big`, `too_many_blocks`, and the [`install`] codes.
pub fn install_from_blocks(
    manifest_bytes: &[u8],
    blocks: &dyn crate::blocks::Blocks,
    out: &Path,
    policy: nexus_pq_sign::hybrid::Policy,
    lim: InstallLimits,
) -> Result<Verified, String> {
    let v = verify_bytes(manifest_bytes, policy)?;
    let r = (|| {
        let root = crate::cid::Cid::parse(&v.manifest.root_cid).map_err(|_| "bad_cid")?;
        let store = crate::blocks::load_dag(blocks, &root, lim.max_total_bytes, lim.max_blocks)?;
        install_store(&v, root, &store, out, lim)
    })();
    if r.is_err() && out.exists() {
        let _ = std::fs::remove_dir_all(out);
    }
    r.map(|_| v)
}

fn install_checked<R: std::io::Read>(
    v: &Verified,
    car: R,
    out: &Path,
    lim: InstallLimits,
) -> Result<(), String> {
    let (root, store) = read_car(
        car,
        ReadLimits {
            max_total_bytes: lim.max_total_bytes,
            max_blocks: lim.max_blocks,
        },
    )?;
    install_store(v, root, &store, out, lim)
}

fn install_store(
    v: &Verified,
    root: crate::cid::Cid,
    store: &crate::car::MemStore,
    out: &Path,
    lim: InstallLimits,
) -> Result<(), String> {
    let m = &v.manifest;
    if root.to_string() != m.root_cid {
        return Err("root_mismatch".into());
    }
    unpack(
        store,
        &root,
        out,
        UnpackLimits {
            max_total_bytes: lim.max_total_bytes,
            max_files: lim.max_files,
        },
    )?;
    let got: Vec<(String, PathBuf)> = list_files(out)?;
    let mut want = m.files.iter().peekable();
    for (rel, p) in &got {
        let Some(f) = want.next() else {
            return Err(format!("extra_file:{}", crate::unixfs::sanitize(rel)));
        };
        if &f.path != rel {
            return Err(format!("missing_file:{}", crate::unixfs::sanitize(&f.path)));
        }
        let (sha, bytes) = sha256_hex(p)?;
        let cid = add_file(
            std::fs::File::open(p).map_err(|_| "read_failed")?,
            &mut NullSink,
        )?
        .cid;
        if sha != f.sha256 || bytes != f.bytes || cid.to_string() != f.cid {
            return Err(format!("file_mismatch:{}", crate::unixfs::sanitize(rel)));
        }
    }
    if let Some(f) = want.next() {
        return Err(format!("missing_file:{}", crate::unixfs::sanitize(&f.path)));
    }
    // SECURITY: re-run the kind check on what arrived; the publisher's word is not enough (CWE-345).
    let kr = check_content(m.kind, out)?;
    if kr.contains_scripts && !m.labels.contains_scripts {
        return Err("scripts_not_labelled".into());
    }
    let mut signed = m.compat.clone();
    if let Some(serde_json::Value::Object(o)) = &mut signed {
        // Publisher test rows are signed claims, not derived from the files.
        o.remove("tested_on");
    }
    if signed != kr.compat {
        return Err("compat_mismatch".into());
    }
    // SECURITY: a tag that states another way of storing the weights, or a skill the pack does not have, is a false label
    // (CWE-345). A package from before CSH-34 or CSH-36 has no such tag, which is fine.
    with_file_tags(m.kind, &m.tags, &kr)?;
    // SECURITY: the publisher's signature covers the folder, not the truth of it: every proof record has to be about a
    // file of this package (CWE-345).
    crate::proof::check_links(m.kind, &m.files, &kr.proofs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lora::tests::tmp;
    use nexus_pq_sign::hybrid::Policy;

    fn opts(kind: Kind) -> PackOptions {
        PackOptions {
            kind,
            name: "demo".into(),
            version: "1.0.0".into(),
            title: "Demo".into(),
            summary: "A demo package.".into(),
            licence: "MIT".into(),
            categories: vec![],
            tags: vec!["demo".into()],
            readme: None,
            publisher: None,
            parent: None,
            pointer_only: false,
            source_urls: vec![],
            mature: false,
            apply_redaction: false,
            created_at: "2026-12-21T07:00:00Z".into(),
        }
    }

    #[test]
    fn model_licence_gate_csh22() {
        let gguf = crate::tensors::testgguf::gguf(
            &[("general.architecture", "qwen2")],
            &[],
            &[("blk.0.attn_q.weight", vec![64, 64])],
        );
        let mk = |tag: &str, licence_file: bool| {
            let src = tmp(tag);
            std::fs::write(src.join("model.gguf"), &gguf).unwrap();
            if licence_file {
                std::fs::write(src.join("LICENSE"), "MIT licence text").unwrap();
            }
            src
        };
        let run = |src: &std::path::Path, licence: &str, pointer: bool| {
            let mut o = opts(Kind::Model);
            o.licence = licence.into();
            if pointer {
                o.pointer_only = true;
                o.source_urls = vec!["https://huggingface.co/x/y".into()];
            }
            let st = tmp("lic-st").join("s");
            let r = stage(src, &st, &o).map(|_| ());
            // A refused stage leaves nothing behind.
            if r.is_err() {
                assert!(!st.exists());
            }
            r
        };
        // Attribution licence without a licence file: refused; with one: fine.
        assert_eq!(
            run(&mk("lic-a", false), "MIT", false).unwrap_err(),
            "licence_file_missing"
        );
        run(&mk("lic-b", true), "MIT", false).unwrap();
        // Unknown and no-host licences: full copy refused, pointer-only fine.
        assert_eq!(
            run(&mk("lic-c", true), "NOASSERTION", false).unwrap_err(),
            "licence_pointer_only:licence_unknown"
        );
        assert_eq!(
            run(&mk("lic-d", true), "LicenseRef-MNPL-0.1", false).unwrap_err(),
            "licence_pointer_only:licence_no_host"
        );
        run(&mk("lic-e", true), "NOASSERTION", true).unwrap();
    }

    /// CSH-34: a model package gets the tag of its quant; a tag that says something else is refused when packing and
    /// when installing.
    #[test]
    fn a_model_is_tagged_with_how_it_is_stored() {
        let src = tmp("quant");
        let gguf = crate::tensors::testgguf::gguf(
            &[("general.architecture", "qwen2")],
            &[],
            &[("blk.0.attn_q.weight", vec![64, 64])],
        );
        std::fs::write(src.join("model.gguf"), &gguf).unwrap();
        std::fs::write(src.join("LICENSE"), "MIT licence text").unwrap();
        let work = tmp("quantw");
        let pack = |n: &str, tags: &[&str]| {
            let mut o = opts(Kind::Model);
            o.tags = tags.iter().map(|t| t.to_string()).collect();
            stage(&src, &work.join(n), &o)
        };
        let s = pack("a", &["demo", "quant-aware"]).unwrap();
        assert_eq!(s.manifest.tags, ["demo", "quant-aware", "quant-f16"]);
        let own = pack("b", &["quant-f16"]).unwrap();
        assert_eq!(own.manifest.tags, ["quant-f16"]);
        assert_eq!(pack("c", &["quant-q4-k-m"]).unwrap_err(), "wrong_quant_tag");
        // Another kind keeps its tags: the words mean nothing there.
        let t = ["quant-q4-k-m".to_string()];
        let none = KindReport::default();
        assert_eq!(with_file_tags(Kind::Prompt, &t, &none).unwrap(), t);
        // A signed false label does not install.
        let car = work.join("a.car");
        export_car(&work.join("a"), &s.root, &car).unwrap();
        let mut m = s.manifest;
        let mut install_as = |tag: &str, out: &str| {
            m.tags = vec![tag.into()];
            let b = m.sign(&crate::manifest::tests::key(), None).unwrap();
            let f = std::fs::File::open(&car).unwrap();
            let (p, l) = (Policy::from_env(), InstallLimits::default());
            install(&b, f, &work.join(out), p, l).map(|_| ())
        };
        let bad = install_as("quant-q4-k-m", "x");
        assert_eq!(bad, Err("wrong_quant_tag".into()));
        assert_eq!(install_as("old-package", "y"), Ok(()));
    }

    /// CSH-36: a pack package gets a tag for every word of its signed skills; a tag for another skill is refused.
    #[test]
    fn a_pack_is_tagged_with_what_its_skills_do() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../nexus-database/crates/nxdb/tests/data/enw29-intent-pack-vectors.json"
        ))
        .unwrap();
        let src = tmp("can");
        std::fs::write(src.join("ed.nxemb"), v["pack"].to_string()).unwrap();
        let work = tmp("canw");
        for kind in [Kind::EmbodiedPack, Kind::NxdbPack] {
            let pack = |n: &str, tags: &[&str]| {
                let mut o = opts(kind);
                o.tags = tags.iter().map(|t| t.to_string()).collect();
                stage(&src, &work.join(format!("{}-{n}", kind.as_str())), &o)
            };
            let s = pack("a", &["demo", "can-opener"]).unwrap();
            assert_eq!(s.manifest.tags, ["demo", "can-opener", "can-create-file"]);
            assert_eq!(pack("b", &["can-print"]).unwrap_err(), "wrong_can_tag");
        }
        // Full: the publisher's own tags stay.
        let found = KindReport {
            can_tags: vec!["can-print".into(), "can-read".into()],
            ..Default::default()
        };
        let many: Vec<String> = (0..15).map(|i| format!("t{i}")).collect();
        let out = with_file_tags(Kind::NxdbPack, &many, &found).unwrap();
        assert_eq!((out.len(), out[15].as_str()), (16, "can-print"));
    }

    #[test]
    fn now_utc_shape() {
        let t = now_utc();
        assert_eq!(t.len(), 20);
        assert!(t.starts_with("20"));
    }

    #[test]
    fn secrets_stop_publish_unless_applied() {
        let src = tmp("pubsrc");
        std::fs::write(
            src.join("persona.md"),
            "Use key sk-ant-abcdefghijklmnopqrstuvwx and mail me at a.b@example.com\n",
        )
        .unwrap();
        let st = tmp("pubst").join("s");
        let e = stage(&src, &st, &opts(Kind::Prompt)).unwrap_err();
        assert!(e.starts_with("secrets_found:2:persona.md"), "{e}");
        assert!(!st.exists());
        let mut o = opts(Kind::Prompt);
        o.apply_redaction = true;
        let s = stage(&src, &st, &o).unwrap();
        let text = std::fs::read_to_string(st.join("persona.md")).unwrap();
        assert!(!text.contains("sk-ant-") && !text.contains("example.com"));
        assert_eq!(s.manifest.redaction.as_ref().unwrap().removed, 2);
        // The original is untouched.
        assert!(std::fs::read_to_string(src.join("persona.md"))
            .unwrap()
            .contains("sk-ant-"));
    }

    #[test]
    fn listing_text_file_names_and_unusual_files_are_checked() {
        let src = tmp("hard");
        std::fs::write(
            src.join("SKILL.md"),
            "---\nname: demo\ndescription: A demo skill.\n---\nBe kind.\n",
        )
        .unwrap();
        let token = format!("glpat-{}", "aB3dE5gH7j".repeat(2));
        std::fs::write(src.join("notes.rst"), format!("a\nb {token}\n")).unwrap();
        std::fs::write(src.join("pic.png"), [0u8, 159, 146, 150]).unwrap();
        let work = tmp("hardw");
        // The review names file, line and rule, never the token, and signs or keeps nothing.
        let r = review(&src, &opts(Kind::Skill)).unwrap();
        assert_eq!(r["redaction"]["files"][0]["path"], "notes.rst");
        assert_eq!(r["redaction"]["files"][0]["findings"][0]["line"], 2);
        assert_eq!(r["redaction"]["files"][0]["findings"][0]["rule"], "token");
        assert_eq!(r["redaction"]["not_scanned"][0], "pic.png");
        assert!(!r.to_string().contains(&token));
        let pack_it = |o: &PackOptions, n: &str| {
            pack(&src, &work.join(n), o, &work.join("keys"), false, false)
        };
        // Without consent to clean: refused, and nothing is left.
        let e = pack_it(&opts(Kind::Skill), "p0").unwrap_err();
        assert_eq!(e, "secrets_found:1:notes.rst");
        assert!(!work.join("p0").exists());
        let mut o = opts(Kind::Skill);
        o.apply_redaction = true;
        let p = pack_it(&o, "p1").unwrap();
        assert_eq!((p.redacted, p.files, p.hybrid), (1, 3, false));
        assert!(!work.join("p1/content").exists());
        assert!(
            !String::from_utf8_lossy(&std::fs::read(work.join("p1/content.car")).unwrap())
                .contains(&token)
        );
        assert_eq!(pack_it(&o, "p1").unwrap_err(), "out_exists");
        // The listing text is refused, never changed silently.
        for (f, set) in [
            (
                "title",
                (|o, t| o.title = t) as fn(&mut PackOptions, String),
            ),
            ("summary", |o, t| o.summary = t),
            ("tags", |o, t| o.tags = vec![t]),
        ] {
            let mut b = o.clone();
            set(&mut b, "mail a.b@example.org".into());
            assert_eq!(pack_it(&b, "p2").unwrap_err(), format!("secrets_in:{f}"));
        }
        std::fs::write(src.join("--key.md"), "x").unwrap();
        assert!(pack_it(&o, "p3").unwrap_err().starts_with("bad_path:"));
        std::fs::remove_file(src.join("--key.md")).unwrap();
        std::fs::write(src.join("a.b@example.org.md"), "x").unwrap();
        assert_eq!(pack_it(&o, "p4").unwrap_err(), "secrets_in:file_name");
    }

    /// PC finding 2026-12-22: a skill checked out by git on Windows (CRLF, here with a byte order mark too) can be
    /// published, and its line endings are part of what is signed: the staged copy, the signed entry and the
    /// installed copy all hold the bytes of the source file. Nothing is normalised on the way (CWE-354).
    #[test]
    fn skill_with_windows_line_endings_is_signed_and_installed_byte_for_byte() {
        let text = "\u{feff}---\r\nname: pdf\r\ndescription: Fill PDF forms\r\n---\r\n# PDF\r\n";
        let src = tmp("crlf");
        std::fs::write(src.join("SKILL.md"), text).unwrap();
        let work = tmp("crlfw");
        let st = work.join("stage");
        let mut s = stage(&src, &st, &opts(Kind::Skill)).unwrap();
        assert_eq!(s.report.removed, 0);
        assert_eq!(std::fs::read(st.join("SKILL.md")).unwrap(), text.as_bytes());
        let f = &s.manifest.files[0];
        assert_eq!(
            (f.path.as_str(), f.bytes, f.sha256.as_str()),
            (
                "SKILL.md",
                text.len() as u64,
                hex::encode(Sha256::digest(text.as_bytes())).as_str()
            )
        );
        let key = crate::manifest::tests::key();
        let mbytes = s.manifest.sign(&key, None).unwrap();
        let car = work.join("content.car");
        export_car(&st, &s.root, &car).unwrap();
        install(
            &mbytes,
            std::fs::File::open(&car).unwrap(),
            &work.join("in"),
            Policy::default(),
            InstallLimits::default(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(work.join("in/SKILL.md")).unwrap(),
            text.as_bytes()
        );
        // The same skill with Unix line endings is other content with another address.
        let unix = tmp("lf");
        std::fs::write(unix.join("SKILL.md"), text.replace("\r\n", "\n")).unwrap();
        let s2 = stage(&unix, &work.join("stage2"), &opts(Kind::Skill)).unwrap();
        assert_ne!(s2.root, s.root);
        // Redaction keeps the line endings of every line it does not change.
        let mail = tmp("crlfm");
        std::fs::write(
            mail.join("SKILL.md"),
            format!("{text}Ask a.b@example.org\r\nfor help.\r\n"),
        )
        .unwrap();
        let mut o = opts(Kind::Skill);
        o.apply_redaction = true;
        let s3 = stage(&mail, &work.join("stage3"), &o).unwrap();
        assert_eq!(s3.report.removed, 1);
        assert_eq!(
            std::fs::read_to_string(work.join("stage3/SKILL.md")).unwrap(),
            format!("{text}Ask [REDACTED_EMAIL]\r\nfor help.\r\n")
        );
    }

    #[test]
    fn publish_then_install_round_trip_and_tamper() {
        let src = tmp("rt");
        std::fs::write(src.join("README.md"), "# Council\n\nFour seats.\n").unwrap();
        std::fs::write(
            src.join("c.nxquorum.json"),
            r#"{"id":"c","name":"Council","voting_rule":"majority","members":[{"id":"a","role_name":"Critic"}]}"#,
        )
        .unwrap();
        let work = tmp("rtw");
        let st = work.join("stage");
        let mut s = stage(&src, &st, &opts(Kind::Quorum)).unwrap();
        assert_eq!(s.manifest.categories, vec!["quorums".to_string()]);
        let key = crate::manifest::tests::key();
        let mbytes = s.manifest.sign(&key, None).unwrap();
        let car = work.join("content.car");
        export_car(&st, &s.root, &car).unwrap();
        let v = install(
            &mbytes,
            std::fs::File::open(&car).unwrap(),
            &work.join("in1"),
            Policy::default(),
            InstallLimits::default(),
        )
        .unwrap();
        assert_eq!(v.manifest.name, "demo");
        assert!(work.join("in1/c.nxquorum.json").exists());
        // A CAR for different content is refused and leaves nothing behind.
        let other = tmp("rto");
        std::fs::write(other.join("c.nxquorum.json"), r#"{"id":"x","name":"X","voting_rule":"majority","members":[{"id":"a","role_name":"Critic"}]}"#).unwrap();
        let oroot = add_dir(&other, &mut NullSink).unwrap().cid;
        let ocar = work.join("other.car");
        export_car(&other, &oroot, &ocar).unwrap();
        let e = install(
            &mbytes,
            std::fs::File::open(&ocar).unwrap(),
            &work.join("in2"),
            Policy::default(),
            InstallLimits::default(),
        )
        .unwrap_err();
        assert_eq!(e, "root_mismatch");
        assert!(!work.join("in2").exists());
    }

    /// Bytes of an adapter file with real shapes that is longer than one block, so its two content ids differ.
    fn adapter_file(dir: &Path) -> Vec<u8> {
        let file = dir.join("adapter_model.safetensors");
        let name = |half: &str| format!("model.layers.0.self_attn.q_proj.lora_{half}.weight");
        crate::lora::tests::write_st(
            &file,
            &[(&name("A"), vec![8, 64]), (&name("B"), vec![64, 8])],
            None,
        );
        let mut bytes = std::fs::read(&file).unwrap();
        bytes.resize(crate::unixfs::CHUNK + 1000, 7);
        std::fs::write(&file, &bytes).unwrap();
        std::fs::write(
            dir.join("adapter_config.json"),
            r#"{"peft_type":"LORA","lora_alpha":16,"r":8}"#,
        )
        .unwrap();
        bytes
    }

    fn raw_id(b: &[u8]) -> String {
        Cid::of(crate::cid::CODEC_RAW, b).to_string()
    }

    fn unixfs_id(b: &[u8]) -> String {
        add_file(b, &mut NullSink).unwrap().cid.to_string()
    }

    /// CSH-28: signed records of a benchmark and of a training run are packed beside the adapter they are about, and
    /// every install checks them again. A publisher who builds a package by hand gets no further than a stranger's
    /// record, an unsigned text or a note that looks like a measurement (CWE-345).
    #[test]
    fn proof_records_travel_with_the_adapter_they_are_about() {
        use crate::proof::tests as rec;
        let key = crate::manifest::tests::key();
        let src = tmp("proof");
        let adapter = adapter_file(&src);
        let (raw, unixfs) = (raw_id(&adapter), unixfs_id(&adapter));
        assert_ne!(raw, unixfs);
        std::fs::create_dir(src.join("evidence")).unwrap();
        let put =
            |name: &str, b: &[u8]| std::fs::write(src.join("evidence").join(name), b).unwrap();
        let plan = rec::signed(rec::plan(0), &key);
        let run = rec::signed(rec::training(&raw_id(&plan), &raw), &key);
        put("plan.json", &plan);
        put("run.json", &run);
        put("check.json", &rec::signed(rec::check(&raw_id(&run)), &key));
        put("score.json", &rec::signed(rec::benchmark(&unixfs), &key));

        let work = tmp("proofw");
        let st = work.join("stage");
        let mut s = stage(&src, &st, &opts(Kind::Lora)).unwrap();
        let listed: Vec<&str> = s.manifest.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            listed,
            [
                "adapter_config.json",
                "adapter_model.safetensors",
                "evidence/check.json",
                "evidence/plan.json",
                "evidence/run.json",
                "evidence/score.json"
            ]
        );
        let car = work.join("content.car");
        // Signs the staged folder as it is now, with the file list that fits it, and installs the result.
        let mut give = |n: &str| {
            s.manifest.files = list_files(&st)
                .unwrap()
                .into_iter()
                .map(|(path, p)| {
                    let b = std::fs::read(p).unwrap();
                    FileEntry {
                        path,
                        bytes: b.len() as u64,
                        sha256: hex::encode(Sha256::digest(&b)),
                        cid: unixfs_id(&b),
                    }
                })
                .collect();
            let root = add_dir(&st, &mut NullSink).unwrap().cid;
            s.manifest.root_cid = root.to_string();
            let signed = s.manifest.sign(&key, None).unwrap();
            std::fs::remove_file(&car).ok();
            export_car(&st, &root, &car).unwrap();
            let r = install(
                &signed,
                std::fs::File::open(&car).unwrap(),
                &work.join(n),
                Policy::default(),
                InstallLimits::default(),
            )
            .map(|_| ());
            // SECURITY: nothing of a refused package stays (CWE-459).
            assert_eq!(work.join(n).exists(), r.is_ok());
            r
        };
        give("good").unwrap();
        assert_eq!(
            std::fs::read(work.join("good/evidence/run.json")).unwrap(),
            run
        );
        // Hostile packages, each signed correctly by its publisher.
        let score = st.join("evidence/score.json");
        let good = std::fs::read(&score).unwrap();
        let other = rec::signed(rec::benchmark(&raw_id(b"a better model")), &key);
        std::fs::write(&score, other).unwrap();
        assert_eq!(
            give("another-model").unwrap_err(),
            "proof_of_another_file:evidence/score.json"
        );
        let better = String::from_utf8(good.clone()).unwrap();
        std::fs::write(&score, better.replace("480000", "990000")).unwrap();
        assert_eq!(
            give("changed").unwrap_err(),
            "bad_proof:evidence/score.json:bad_signature"
        );
        std::fs::write(&score, &good).unwrap();
        std::fs::write(st.join("evidence/README.md"), "Beats every model.").unwrap();
        assert_eq!(
            give("a-note").unwrap_err(),
            "file_not_allowed:evidence/README.md"
        );
        std::fs::remove_file(st.join("evidence/README.md")).unwrap();
        std::fs::remove_file(st.join("evidence/run.json")).unwrap();
        assert_eq!(
            give("a-check-of-nothing").unwrap_err(),
            "proof_of_another_file:evidence/check.json"
        );
    }

    /// A record with personal data is refused, also when the person allowed cleaning: a cleaned record has no valid
    /// signature any more, so it could only be shared as it is (CWE-200).
    #[test]
    fn a_proof_record_with_private_text_is_not_shared() {
        use crate::proof::tests as rec;
        let key = crate::manifest::tests::key();
        let src = tmp("proof-private");
        let adapter = adapter_file(&src);
        std::fs::create_dir(src.join("evidence")).unwrap();
        let mut v = rec::benchmark(&unixfs_id(&adapter));
        v["hardware"] = serde_json::json!("lab machine of a.b@example.org");
        std::fs::write(src.join("evidence/score.json"), rec::signed(v, &key)).unwrap();
        let st = tmp("proof-privatew").join("s");
        for clean in [false, true] {
            let mut o = opts(Kind::Lora);
            o.apply_redaction = clean;
            assert_eq!(
                stage(&src, &st, &o).unwrap_err(),
                "proof_has_private_text:evidence/score.json"
            );
            assert!(!st.exists());
        }
        // Without the record the adapter can be shared.
        std::fs::remove_dir_all(src.join("evidence")).unwrap();
        stage(&src, &st, &opts(Kind::Lora)).unwrap();
    }

    /// A model package holds benchmark results of its own weights file; a kind without records knows no such folder.
    #[test]
    fn proof_records_of_other_kinds() {
        use crate::proof::tests as rec;
        let key = crate::manifest::tests::key();
        let src = tmp("proof-model");
        let gguf = crate::tensors::testgguf::gguf(
            &[("general.architecture", "qwen2")],
            &[],
            &[("blk.0.attn_q.weight", vec![64, 64])],
        );
        std::fs::write(src.join("model.gguf"), &gguf).unwrap();
        std::fs::write(src.join("LICENSE"), "MIT licence text").unwrap();
        std::fs::create_dir(src.join("evidence")).unwrap();
        let score = rec::signed(rec::benchmark(&unixfs_id(&gguf)), &key);
        std::fs::write(src.join("evidence/score.json"), &score).unwrap();
        let work = tmp("proof-modelw");
        let s = stage(&src, &work.join("m"), &opts(Kind::Model)).unwrap();
        assert_eq!(s.manifest.files.len(), 3);
        // A score of another file, and a training record, which only an adapter can have.
        for v in [
            rec::benchmark(&raw_id(b"other")),
            rec::training(&raw_id(b"plan"), &raw_id(&gguf)),
        ] {
            std::fs::write(src.join("evidence/score.json"), rec::signed(v, &key)).unwrap();
            assert_eq!(
                stage(&src, &work.join("n"), &opts(Kind::Model)).unwrap_err(),
                "proof_of_another_file:evidence/score.json"
            );
        }
        let skill = tmp("proof-skill");
        std::fs::write(
            skill.join("SKILL.md"),
            "---\nname: demo\ndescription: A demo skill.\n---\nBe kind.\n",
        )
        .unwrap();
        std::fs::create_dir(skill.join("evidence")).unwrap();
        std::fs::write(skill.join("evidence/notes.md"), "Field notes.").unwrap();
        stage(&skill, &work.join("k"), &opts(Kind::Skill)).unwrap();
    }
}
