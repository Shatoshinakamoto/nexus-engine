//! File: crates/nexus-audit/src/profile.rs
//!
//! Purpose: finds out what a folder contains (which project types, with the files that show it) and keeps the bounded
//! file list the built-in checks and the scanners use.
//! Inputs: a folder of the person's own project (untrusted content). Outputs: [`Profile`].
//! Security: only reads; links are never followed, so nothing outside the folder is read (CWE-59, CWE-22); entry
//! count, depth and bytes read per file are capped, and hitting a cap is reported, not hidden (CWE-400, CWE-770).
//! Dependencies: std, regex, the catalogue.

use crate::catalog::{catalog, name_matches};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Most files listed (a full Linux tree has about 90,000).
pub const MAX_FILES: usize = 250_000;
const MAX_DEPTH: usize = 40;
/// Bytes of a file read to look for a content marker.
const MARKER_BYTES: u64 = 256 * 1024;
/// Files opened per content marker of a type.
const MARKER_FILES: usize = 400;
/// Example files kept per type.
const MAX_EVIDENCE: usize = 5;

/// Folders that hold other people's code, build output or our own reports.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".next",
    ".gradle",
    ".terraform",
    "bower_components",
    ".nexus-audit",
];

/// One regular file of the project.
#[derive(Clone, Debug)]
pub struct FileEntry {
    /// Path below the folder, with `/`.
    pub rel: String,
    pub size: u64,
}

/// One project type that was found.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DetectedType {
    pub id: String,
    pub name: String,
    pub group: String,
    /// Files that show the type.
    pub evidence: Vec<String>,
    /// Matching files in total.
    pub count: usize,
}

/// What a folder contains.
#[derive(Clone, Debug)]
pub struct Profile {
    pub root: PathBuf,
    pub types: Vec<DetectedType>,
    pub files: Vec<FileEntry>,
    /// SHA-256 over every path, size and change time: an approval stops working when the project changes.
    pub inventory_sha256: String,
    /// True when a cap stopped the listing.
    pub truncated: bool,
    /// Links that were left out.
    pub links_skipped: usize,
}

fn walk(root: &Path) -> std::io::Result<(Vec<FileEntry>, String, bool, usize)> {
    let mut files = Vec::new();
    let mut truncated = false;
    let mut links = 0usize;
    let mut stamp: BTreeMap<String, (u64, u128)> = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if depth == 0 => return Err(e),
            Err(_) => {
                truncated = true;
                continue;
            }
        };
        for e in entries.flatten() {
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                // A name that is not text cannot be passed on safely; say that the list is incomplete.
                truncated = true;
                continue;
            };
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            // SECURITY: symlink_metadata never follows a link (CWE-59).
            let Ok(md) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if md.file_type().is_symlink() {
                links += 1;
            } else if md.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                if depth >= MAX_DEPTH {
                    truncated = true;
                    continue;
                }
                stack.push((e.path(), child, depth + 1));
            } else if md.is_file() {
                if name.starts_with("nexus-audit-") && name.ends_with(".sarif") {
                    continue;
                }
                if files.len() >= MAX_FILES {
                    return Ok((files, String::new(), true, links));
                }
                let changed = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                stamp.insert(child.clone(), (md.len(), changed));
                files.push(FileEntry {
                    rel: child,
                    size: md.len(),
                });
            }
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    let mut h = Sha256::new();
    for (path, (size, changed)) in &stamp {
        h.update(path.as_bytes());
        h.update([0]);
        h.update(size.to_le_bytes());
        h.update(changed.to_le_bytes());
    }
    Ok((files, hex::encode(h.finalize()), truncated, links))
}

/// Reads at most `cap` bytes of a project file as text; `None` for a link, a missing or a binary file.
pub fn read_text(root: &Path, rel: &str, cap: u64) -> Option<String> {
    let path = root.join(rel);
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(cap)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.iter().take(4096).any(|b| *b == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

static MARKERS: LazyLock<Vec<Vec<(String, Regex)>>> = LazyLock::new(|| {
    catalog()
        .types
        .iter()
        .map(|t| {
            t.content
                .iter()
                .map(|m| {
                    (
                        m.file.clone(),
                        Regex::new(&m.pattern).expect("catalogue marker compiles"),
                    )
                })
                .collect()
        })
        .collect()
});

/// Profiles `root`. Errors when the folder cannot be read.
pub fn profile(root: &Path) -> std::io::Result<Profile> {
    // The person names the folder, so the folder itself may be a link; everything below it may not.
    let root = fs::canonicalize(root)?;
    let (files, inventory_sha256, truncated, links_skipped) = walk(&root)?;
    let mut types = Vec::new();
    for (t, content) in catalog().types.iter().zip(MARKERS.iter()) {
        let mut evidence: Vec<String> = Vec::new();
        let mut count = 0usize;
        for f in &files {
            if t.files.iter().any(|m| name_matches(m, &f.rel)) {
                count += 1;
                if evidence.len() < MAX_EVIDENCE {
                    evidence.push(f.rel.clone());
                }
            }
        }
        for (file, re) in content {
            let hits = files
                .iter()
                .filter(|f| name_matches(file, &f.rel))
                .take(MARKER_FILES)
                .filter(|f| {
                    read_text(&root, &f.rel, MARKER_BYTES).is_some_and(|s| re.is_match(&s))
                });
            for f in hits {
                if !evidence.contains(&f.rel) {
                    count += 1;
                    if evidence.len() < MAX_EVIDENCE {
                        evidence.push(f.rel.clone());
                    }
                }
            }
        }
        if count > 0 {
            types.push(DetectedType {
                id: t.id.clone(),
                name: t.name.clone(),
                group: t.group.clone(),
                evidence,
                count,
            });
        }
    }
    Ok(Profile {
        root,
        types,
        files,
        inventory_sha256,
        truncated,
        links_skipped,
    })
}

impl Profile {
    pub fn has(&self, id: &str) -> bool {
        self.types.iter().any(|t| t.id == id)
    }
    /// Files with one of the endings or names, at most `max`.
    pub fn matching(&self, exts: &[String], max: usize) -> Vec<&str> {
        self.files
            .iter()
            .filter(|f| crate::catalog::ext_matches(exts, &f.rel))
            .map(|f| f.rel.as_str())
            .take(max)
            .collect()
    }
}
