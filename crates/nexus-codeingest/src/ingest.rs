// =============================================================================
// File: crates/nexus-codeingest/src/ingest.rs
// Purpose: walk a folder, classify every file, detect licences, cut supported languages into symbol snippets and
//          store everything. This is the "pick the repository apart" step; fetching and pruning is `fetch.rs`.
// Inputs:  a folder (UNTRUSTED content), limits. Symlinks are never followed; files over the cap are skipped.
// Security: bounded by `Limits` (files, bytes per file, total bytes, depth: CWE-400); path text is relative and
//          lossy-decoded; nothing is executed; the scanners are the hand-written ones of nexus-codescan.
// =============================================================================

use crate::lang::{classify, is_vendored, Breakdown, Class, Skip};
use crate::license;
use crate::store::{Snippet, Store};
use nexus_codescan::{scan, Lang};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_files: u64,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 100_000,
            max_file_bytes: 1 << 20,
            max_total_bytes: 1 << 30,
            max_depth: 32,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub source: String,
    pub rev: String,
    pub license: String,
    pub files_seen: u64,
    pub files_learned: u64,
    pub files_too_large: u64,
    pub snippets_new: u64,
    pub snippets_duplicate: u64,
    pub percentages: Vec<(String, f64)>,
    pub skipped: std::collections::BTreeMap<String, u64>,
    pub truncated: bool,
}

fn sha_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn read_capped(p: &Path, cap: u64) -> Option<Vec<u8>> {
    let f = fs::File::open(p).ok()?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= cap).then_some(buf)
}

/// Lists regular files under `root` (sorted, no symlinks, vendored folders pruned) as `(relative path, absolute)`.
fn walk(root: &Path, lim: &Limits) -> (Vec<(String, PathBuf)>, bool) {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut truncated = false;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                if depth < lim.max_depth && !is_vendored(&format!("{rel}/x")) {
                    stack.push((p, depth + 1));
                }
            } else if md.is_file() {
                if out.len() as u64 >= lim.max_files {
                    truncated = true;
                    return (out, truncated);
                }
                out.push((rel, p));
            }
        }
    }
    out.sort();
    (out, truncated)
}

const SNIPPET_KINDS: &[&str] = &[
    "fn",
    "method",
    "function",
    "def",
    "class",
    "struct",
    "enum",
    "trait",
    "interface",
];

/// Learns every file under `root` into `store`. The caller deletes `root` afterwards (see `fetch::Workspace`).
pub fn ingest_dir(
    root: &Path,
    source: &str,
    rev: &str,
    store: &mut Store,
    lim: &Limits,
) -> Result<Report, String> {
    let (files, mut truncated) = walk(root, lim);

    // Repository licence: the best-recognised licence file in the root folder.
    let mut repo_license = String::new();
    for (rel, abs) in &files {
        if !rel.contains('/') && license::is_license_file(rel) {
            if let Some(b) = read_capped(abs, 256 * 1024) {
                if let Some(id) = license::detect_text(&String::from_utf8_lossy(&b)) {
                    repo_license = id.to_string();
                    break;
                }
            }
        }
    }

    let repo = store.add_repo(source, rev, &repo_license)?;
    let mut breakdown = Breakdown::default();
    let (mut seen, mut learned, mut too_large, mut s_new, mut s_dup) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut total = 0u64;

    store.begin()?;
    let res = (|| -> Result<(), String> {
        for (rel, abs) in &files {
            seen += 1;
            let Some(bytes) = read_capped(abs, lim.max_file_bytes) else {
                too_large += 1;
                continue;
            };
            total = total.saturating_add(bytes.len() as u64);
            if total > lim.max_total_bytes {
                truncated = true;
                break;
            }
            let head = &bytes[..bytes.len().min(8192)];
            let (lang, kind) = match classify(rel, head) {
                Class::Lang(l, k) => (l, k),
                Class::Skip(why) => {
                    breakdown.skip(why);
                    continue;
                }
            };
            breakdown.add(lang, kind, bytes.len() as u64);
            learned += 1;
            let file_license =
                license::detect_header(&bytes).unwrap_or_else(|| repo_license.clone());
            store.add_file(
                repo,
                rel,
                lang,
                bytes.len() as u64,
                &sha_hex(&bytes),
                &file_license,
            )?;

            if let Some(cl) = Lang::from_path(rel) {
                for sym in scan(rel, &bytes, cl) {
                    if !SNIPPET_KINDS.contains(&sym.kind.as_str()) {
                        continue;
                    }
                    let Some(slice) = bytes.get(sym.start_byte..sym.end_byte) else {
                        continue;
                    };
                    let lines = sym.end_line.saturating_sub(sym.start_line) + 1;
                    if !(3..=400).contains(&lines) || slice.len() > 32 * 1024 {
                        continue;
                    }
                    let text = String::from_utf8_lossy(slice).into_owned();
                    let snip = Snippet {
                        path: rel.clone(),
                        lang: lang.to_string(),
                        kind: sym.kind.clone(),
                        name: sym.name.clone(),
                        license: file_license.clone(),
                        sha256: sha_hex(text.as_bytes()),
                        text,
                    };
                    if store.add_snippet(repo, &snip)? {
                        s_new += 1;
                    } else {
                        s_dup += 1;
                    }
                }
            }
        }
        store.add_stats(repo, &breakdown)
    })();
    match res {
        Ok(()) => store.commit()?,
        Err(e) => {
            store.rollback();
            return Err(e);
        }
    }
    let _ = Skip::Unknown; // all skip reasons are tallied in `breakdown.skipped`
    Ok(Report {
        source: source.to_string(),
        rev: rev.to_string(),
        license: repo_license,
        files_seen: seen,
        files_learned: learned,
        files_too_large: too_large,
        snippets_new: s_new,
        snippets_duplicate: s_dup,
        percentages: breakdown.percentages(),
        skipped: breakdown.skipped.clone(),
        truncated,
    })
}
