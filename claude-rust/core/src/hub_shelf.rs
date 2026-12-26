//! File: claude-rust/core/src/hub_shelf.rs
//!
//! Purpose: the curated model shelf on Models › Discover (plan NTI-33, LM Studio's "New & Noteworthy" idea plus the
//! Strata/Odysseus memory-sized packs from NTI item 06): a reviewed list of models shipped inside the app
//! (`model-shelf/model-shelf.json`), shown with no network, "Recommended for this PC" from the same fit formula as
//! `nexus-fit`, and packs grouped by memory size (8 / 16 / 32 / 64 GB: the best chat, code and embedding model
//! that fits each size).
//! Inputs: the embedded shelf file (built by scripts/research/nti33_shelf_build.py from the public Hub API);
//! this computer's memory.
//! Outputs: shelf entries, packs and recommendations for the window; download jobs with fixed files and hashes.
//! Security:
//!  - The shelf is compiled into the app and its SHA-256 is pinned below; a shelf whose digest differs is refused
//!    and the page shows no entries (NIST SI-7, CWE-494). The app's code signature covers the binary that carries
//!    both; there is no separate signing key, so nothing new needs protecting (deviation from "signed list" noted
//!    in the plan row).
//!  - Every entry pins a commit, exact files, sizes and the Hub's SHA-256 per file, so a download from the shelf
//!    cannot be swapped on the Hub after review (CWE-494). Entries are re-checked with the same patterns as Hub
//!    answers (crate::hub), so a bad shelf cannot name a path outside the models folder (CWE-22).
//!  - Only apache-2.0 / MIT, non-gated repositories are accepted by the build script (licence routing, LIC rows).
//!
//! Dependencies: sha2, serde_json, crate::hub, crate::hub_downloads.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::hub::{check_repo_path, check_revision, fit_badge, fit_verdict, RepoId};
use crate::hub_downloads::JobFile;

/// The shelf file shipped with the app.
pub const MODEL_SHELF: &str = include_str!("../model-shelf/model-shelf.json");
/// SHA-256 of [`MODEL_SHELF`], printed by the build script. Change both together, after review.
pub const MODEL_SHELF_SHA256: &str = "3bbeb5d2ea479977b9b67e11ce6b0e28a9291ebe858e537e1194b15cc4fc9615";
/// Memory sizes of the packs, GiB.
pub const PACK_SIZES_GIB: [u64; 4] = [8, 16, 32, 64];
/// Context used for shelf fit badges (the runtime's default).
pub const SHELF_CTX: u64 = 4096;

/// One checked shelf entry.
#[derive(Clone, Debug)]
pub struct ShelfEntry {
    pub id: String,
    pub repo: RepoId,
    pub revision: String,
    pub label: String,
    pub task: String,
    pub family: String,
    pub params_b: f64,
    pub license: String,
    pub why: String,
    pub size: u64,
    pub files: Vec<JobFile>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn text(v: &Value, k: &str, max: usize) -> Option<String> {
    let s = v.get(k)?.as_str()?;
    (!s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)).then(|| s.to_string())
}

/// Parses and checks a shelf document. `digest` must equal the SHA-256 of `raw` with LF line ends (a Windows checkout
/// may hold CRLF, crate::fsutil::lf_text).
/// @returns the entries, or Err when the digest or any entry is wrong (the whole shelf is refused, fail closed).
pub fn parse_shelf(raw: &str, digest: &str) -> Result<Vec<ShelfEntry>, String> {
    let raw = crate::fsutil::lf_text(raw);
    // SECURITY: pinned digest first; nothing is parsed from a shelf that is not the reviewed one (NIST SI-7).
    if hex(&Sha256::digest(raw.as_bytes())) != digest {
        return Err("The model shelf does not match its pinned SHA-256.".into());
    }
    let v: Value = serde_json::from_str(&raw).map_err(|_| "The model shelf is not valid JSON.".to_string())?;
    let list = v
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("The model shelf has no entries.")?;
    list.iter()
        .take(200)
        .map(|e| {
            let bad = || {
                format!(
                    "Shelf entry {} is malformed.",
                    e.get("id").and_then(Value::as_str).unwrap_or("?")
                )
            };
            let repo = RepoId::parse(e.get("repo").and_then(Value::as_str).ok_or_else(bad)?).ok_or_else(bad)?;
            let revision =
                check_revision(e.get("revision").and_then(Value::as_str).ok_or_else(bad)?).ok_or_else(bad)?;
            let files = e
                .get("files")
                .and_then(Value::as_array)
                .ok_or_else(bad)?
                .iter()
                .map(|f| {
                    let sha = f.get("sha256")?.as_str()?;
                    (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(())?;
                    Some(JobFile {
                        path: check_repo_path(f.get("path")?.as_str()?)?,
                        size: f.get("size")?.as_u64()?,
                        sha256: Some(sha.to_string()),
                        done_sha256: None,
                        remote: None,
                    })
                })
                .collect::<Option<Vec<_>>>()
                .filter(|f| !f.is_empty() && f.len() <= 64)
                .ok_or_else(bad)?;
            Ok(ShelfEntry {
                id: text(e, "id", 200).ok_or_else(bad)?,
                repo,
                revision,
                label: text(e, "label", 32).ok_or_else(bad)?,
                task: text(e, "task", 32).ok_or_else(bad)?,
                family: text(e, "family", 64).ok_or_else(bad)?,
                params_b: e
                    .get("paramsB")
                    .and_then(Value::as_f64)
                    .filter(|p| p.is_finite() && *p > 0.0)
                    .ok_or_else(bad)?,
                license: text(e, "license", 32).ok_or_else(bad)?,
                why: text(e, "why", 300).ok_or_else(bad)?,
                size: files.iter().map(|f| f.size).sum(),
                files,
            })
        })
        .collect()
}

/// The app's own shelf.
pub fn shelf() -> Result<Vec<ShelfEntry>, String> {
    parse_shelf(MODEL_SHELF, MODEL_SHELF_SHA256)
}

impl ShelfEntry {
    /// Value for the window, with a fit badge for `available` bytes of memory.
    pub fn to_value(&self, available: Option<u64>) -> Value {
        let fit = available.map(|a| fit_verdict(self.size, 0, SHELF_CTX, a));
        json!({
            "id": self.id,
            "repo": self.repo.id(),
            "revision": self.revision,
            "label": self.label,
            "task": self.task,
            "family": self.family,
            "paramsB": self.params_b,
            "license": self.license,
            "why": self.why,
            "sizeBytes": self.size,
            "fileCount": self.files.len(),
            "fit": fit.map(|v| json!({"verdict": v, "badge": fit_badge(v), "basis": "file-size", "ctx": SHELF_CTX})),
        })
    }
}

/// The best entry of `task` that "fits" in `mem` bytes: the most parameters, then the smaller file.
fn best(entries: &[ShelfEntry], task: &str, mem: u64) -> Option<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.task == task && fit_verdict(e.size, 0, SHELF_CTX, mem) == "fits")
        .max_by(|(_, a), (_, b)| a.params_b.total_cmp(&b.params_b).then(b.size.cmp(&a.size)))
        .map(|(i, _)| i)
}

/// Memory-sized packs: for each size, the best chat, code and embedding model that fits.
pub fn packs(entries: &[ShelfEntry]) -> Vec<Value> {
    PACK_SIZES_GIB
        .iter()
        .map(|gib| {
            let mem = gib << 30;
            let picks: Vec<&str> = ["chat", "code", "embedding"]
                .iter()
                .filter_map(|t| best(entries, t, mem).map(|i| entries[i].id.as_str()))
                .collect();
            json!({ "memoryGiB": gib, "title": format!("{gib} GB pack"), "entries": picks })
        })
        .collect()
}

/// "Recommended for this PC": the best chat, code and embedding entry that fits the memory available now.
pub fn recommended(entries: &[ShelfEntry], available: u64) -> Vec<String> {
    ["chat", "code", "embedding"]
        .iter()
        .filter_map(|t| best(entries, t, available).map(|i| entries[i].id.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_shelf_verifies_and_renders_offline() {
        let s = shelf().expect("the shipped shelf matches its pinned digest");
        assert!(s.len() >= 10);
        for e in &s {
            assert!(e.revision.len() == 40, "pinned commit: {}", e.id);
            assert!(["apache-2.0", "mit"].contains(&e.license.as_str()));
            assert!(e.files.iter().all(|f| f.sha256.is_some()));
            assert!(e.to_value(Some(16 << 30))["fit"]["verdict"].is_string());
        }
        let p = packs(&s);
        assert_eq!(p.len(), 4);
        // Bigger packs never pick a smaller chat model than smaller packs.
        let chat_params = |pack: &Value| {
            pack["entries"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|id| s.iter().find(|e| e.id == id.as_str().unwrap()))
                .find(|e| e.task == "chat")
                .map(|e| e.params_b)
                .unwrap_or(0.0)
        };
        for w in p.windows(2) {
            assert!(chat_params(&w[1]) >= chat_params(&w[0]));
        }
        assert!(chat_params(&p[0]) > 0.0, "the 8 GB pack has a chat model");
        assert_eq!(recommended(&s, 1 << 20), Vec::<String>::new(), "1 MiB fits nothing");
    }

    /// A Windows checkout can turn LF into CRLF: the same shelf must come out.
    #[test]
    fn a_shelf_with_crlf_line_ends_is_the_same_shelf() {
        let crlf = MODEL_SHELF.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_ne!(hex(&Sha256::digest(crlf.as_bytes())), MODEL_SHELF_SHA256);
        let entries = parse_shelf(&crlf, MODEL_SHELF_SHA256).unwrap();
        assert_eq!(entries.len(), shelf().unwrap().len());
    }

    #[test]
    fn edited_shelf_is_refused() {
        let edited = MODEL_SHELF.replacen("Qwen", "Qwem", 1);
        assert!(parse_shelf(&edited, MODEL_SHELF_SHA256).is_err());
        assert!(
            parse_shelf(&edited.replace('\n', "\r\n"), MODEL_SHELF_SHA256).is_err(),
            "an edited shelf stays refused with CRLF line ends"
        );
        // A shelf with the right digest but a traversal path is refused too.
        let evil = r#"{"entries":[{"id":"x","repo":"a/b","revision":"main","label":"Q4","task":"chat","family":"f","paramsB":1,"license":"mit","why":"w","files":[{"path":"../x.gguf","size":1,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}]}"#;
        let d = hex(&Sha256::digest(evil.as_bytes()));
        assert!(parse_shelf(evil, &d).is_err());
    }
}
