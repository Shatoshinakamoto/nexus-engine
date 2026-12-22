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
//     publisher must choose `apply_redaction` to publish the cleaned copy. The report is hashed into the manifest.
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
use crate::kinds::{check_content, list_files, Kind};
use crate::manifest::{
    rel_path_ok, verify_bytes, FileEntry, Labels, Manifest, Publisher, RedactionInfo, Verified,
    FORMAT,
};
use crate::unixfs::{add_dir, add_file, unpack, NullSink, UnpackLimits};

/// Redaction rule-set id written into manifests (nexus-redact rules, version 1).
pub const REDACTION_RULES: &str = "nxred1";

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

/// One file's redaction count.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FileRedaction {
    pub path: String,
    pub removed: u64,
}

/// What the publish step removed (saved beside the manifest, hashed into it).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RedactionReport {
    pub format: &'static str,
    pub rules: Vec<String>,
    pub files: Vec<FileRedaction>,
    pub removed: u64,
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

/// Copies `src` into the new folder `staging`, redacts, checks and describes it.
///
/// # Errors
/// `staging_exists`, `bad_path:<p>`, `secrets_found:<n>:<files>` (when `apply_redaction` is off), `not_utf8:<p>`,
/// kind errors, manifest check errors.
pub fn stage(src: &Path, staging: &Path, o: &PackOptions) -> Result<Staged, String> {
    if staging.exists() {
        return Err("staging_exists".into());
    }
    let files = list_files(src)?;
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
        if is_text(rel) {
            let bytes = std::fs::read(p).map_err(|_| "read_failed")?;
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("not_utf8:{}", crate::unixfs::sanitize(rel)))?;
            // SECURITY: the shared NEXUS redaction rules (keys, tokens, emails, home paths, private IPs) (CWE-532).
            let (clean, n) = nexus_redact::redact_counted(&text);
            if n > 0 {
                red.push(FileRedaction {
                    path: rel.clone(),
                    removed: n as u64,
                });
                removed += n as u64;
            }
            std::fs::write(&dst, clean.as_bytes()).map_err(|_| "write_failed")?;
        } else {
            std::fs::copy(p, &dst).map_err(|_| "write_failed")?;
        }
    }
    let report = RedactionReport {
        format: "nexus-share-redaction-v1",
        rules: vec![REDACTION_RULES.into()],
        files: red,
        removed,
    };
    if removed > 0 && !o.apply_redaction {
        // SECURITY: fail closed; the staging copy (already cleaned) is removed so nothing half-done is left.
        let _ = std::fs::remove_dir_all(staging);
        let names: Vec<String> = report
            .files
            .iter()
            .take(8)
            .map(|f| crate::unixfs::sanitize(&f.path))
            .collect();
        return Err(format!("secrets_found:{removed}:{}", names.join(",")));
    }
    let kr = check_content(o.kind, staging)?;
    if !o.pointer_only {
        // SECURITY / licence (CSH-22): full model copies only when the licence allows redistribution (fail closed).
        let rels: Vec<String> = list_files(staging)?.into_iter().map(|(r, _)| r).collect();
        if let Err(e) =
            crate::licence::check_full_copy(o.kind, &o.licence, rels.iter().map(String::as_str))
        {
            let _ = std::fs::remove_dir_all(staging);
            return Err(e);
        }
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
        tags: o.tags.clone(),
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
/// `compat_mismatch`, kind codes.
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
    Ok(())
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
}
