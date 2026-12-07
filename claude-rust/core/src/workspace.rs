//! File: claude-rust/core/src/workspace.rs
//!
//! Purpose: the chat Workspace (desktop plan P22 and P51, phase 7): the person attaches a folder of their own to
//! the app, and the Chat page can then list, read and search text files inside it and propose edits that are
//! shown as a diff and saved only after a native confirmation. This module holds the file rules; the bridge
//! (crate::bridge) adds the confirmations and the activity log.
//! Inputs: a folder path the person typed (attach) and, for every other call, a workspace id and a path relative
//! to that folder, all from the window (untrusted). Outputs: file lists, text, search hits, diffs, saved files.
//! Trust boundary: the window may only reach files inside a folder the person allowed in a native dialog during
//! this run of the app; nothing is remembered across restarts.
//!
//! Security controls:
//! - Confinement (CWE-22, CWE-59, NIST AC-3): relative paths only, no `..`, `.` or empty parts, no drive or root
//!   prefix; the resolved file is canonicalised (links resolved) and must still be inside the canonical folder.
//!   Listing and search never follow links (`symlink_metadata`), so a link cannot pull outside files in.
//! - Secret files are never read, searched or written (CWE-200, CWE-538): `.git`, `.ssh`, `.gnupg`, `.aws`
//!   folders and files such as `.env*`, `*.pem`, `*.key`, `id_rsa*`, `.npmrc`, `.netrc` (see [`is_blocked`]).
//! - Bounded work (CWE-400, CWE-770): at most [`MAX_WORKSPACES`] folders, [`MAX_FILES`] listed files,
//!   [`MAX_READ_BYTES`] per file, [`MAX_SEARCH_BYTES`] read per search, [`MAX_HITS`] hits; search is a plain
//!   substring match, never a regular expression the window supplies (no ReDoS, CWE-1333).
//! - Text only (CWE-20): files with NUL bytes or invalid UTF-8 are refused.
//! - Lost-update protection (CWE-362, CWE-367): a save names the SHA-256 of the file it was based on; the file is
//!   read again just before writing and the save is refused when it changed. Writes go to a temporary file in the
//!   same folder that is flushed and renamed over the target (atomic), and an existing link at the target is
//!   refused rather than followed.
//! - Fixed error texts that do not echo file contents (CWE-209).
//!
//! Dependencies: the standard library, sha2 via crate::audit, crate::rng for ids and temporary names.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::audit::sha256_hex_bytes;
use crate::rng::random_hex;

/// Folders attached at once.
pub const MAX_WORKSPACES: usize = 8;
/// Files listed per folder (the list says when it was cut).
pub const MAX_FILES: usize = 5_000;
/// Folder depth walked by list and search.
pub const MAX_DEPTH: usize = 12;
/// Largest file read, searched or saved, in bytes.
pub const MAX_READ_BYTES: usize = 1024 * 1024;
/// Bytes read by one search in total.
pub const MAX_SEARCH_BYTES: usize = 64 * 1024 * 1024;
/// Search hits returned.
pub const MAX_HITS: usize = 200;
/// Longest search text, in characters.
pub const MAX_QUERY_CHARS: usize = 200;
/// Longest relative path, in characters.
pub const MAX_REL_PATH_CHARS: usize = 1_024;
/// Longest folder path accepted for attach, in characters.
pub const MAX_ROOT_CHARS: usize = 1_024;
/// Longest line text in a search hit, in characters.
const MAX_HIT_LINE_CHARS: usize = 200;
/// Largest diff text returned, in bytes.
pub const MAX_DIFF_BYTES: usize = 256 * 1024;

/// Folders the walker skips because they are large and generated (not a security control).
const SKIPPED_DIRS: [&str; 9] = [
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".cache",
];

/// One attached folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    /// `ws_` and 16 lowercase hex characters, made by the app.
    pub id: String,
    /// Canonical absolute folder.
    pub root: PathBuf,
    /// The folder's own name, for display.
    pub name: String,
}

impl Workspace {
    /// The value the window sees.
    pub fn to_value(&self) -> Value {
        json!({ "id": self.id, "name": self.name, "path": self.root.to_string_lossy() })
    }
}

/// The folders attached during this run of the app.
#[derive(Default)]
pub struct Workspaces {
    list: Mutex<Vec<Workspace>>,
}

impl Workspaces {
    /// All attached folders, oldest first.
    pub fn list(&self) -> Vec<Workspace> {
        self.list.lock().map(|l| l.clone()).unwrap_or_default()
    }

    /// The folder with this id.
    pub fn get(&self, id: &str) -> Option<Workspace> {
        self.list.lock().ok()?.iter().find(|w| w.id == id).cloned()
    }

    /// The folder already attached at this canonical path, if any.
    pub fn find_root(&self, root: &Path) -> Option<Workspace> {
        self.list
            .lock()
            .ok()?
            .iter()
            .find(|w| w.root == root)
            .cloned()
    }

    /// Whether another folder may be attached.
    pub fn has_room(&self) -> bool {
        self.list
            .lock()
            .map(|l| l.len() < MAX_WORKSPACES)
            .unwrap_or(false)
    }

    /// Adds a folder the person allowed; returns it, or None when the list is full.
    /// Precondition: `root` came from [`check_root`] and the person allowed it.
    pub fn add(&self, root: PathBuf) -> Option<Workspace> {
        let mut list = self.list.lock().ok()?;
        if let Some(w) = list.iter().find(|w| w.root == root) {
            return Some(w.clone());
        }
        // SECURITY: bounded list (CWE-770).
        if list.len() >= MAX_WORKSPACES {
            return None;
        }
        let id = format!("ws_{}", random_hex(8).ok()?);
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| root.to_string_lossy().into_owned());
        let w = Workspace { id, root, name };
        list.push(w.clone());
        Some(w)
    }

    /// Removes a folder; true when it was attached.
    pub fn remove(&self, id: &str) -> bool {
        let Ok(mut list) = self.list.lock() else {
            return false;
        };
        let before = list.len();
        list.retain(|w| w.id != id);
        list.len() != before
    }
}

/// True for an id the app made: `ws_` and 16 lowercase hex characters.
pub fn is_workspace_id(id: &str) -> bool {
    id.len() == 19
        && id.starts_with("ws_")
        && id[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks a folder the person typed and returns its canonical path.
/// @param raw the typed path (untrusted). @param home the person's home folder.
/// @returns the canonical folder, or a fixed error text.
/// Security: absolute only; links resolved; must be an existing folder; the filesystem root and the home folder
/// itself are refused as far too broad to hand to a chat (least privilege, NIST AC-6).
pub fn check_root(raw: &str, home: &Path) -> Result<PathBuf, &'static str> {
    if raw.trim().is_empty()
        || raw.chars().count() > MAX_ROOT_CHARS
        || raw.chars().any(char::is_control)
    {
        return Err("Type the full path of a folder.");
    }
    let p = Path::new(raw.trim());
    if !p.is_absolute() {
        return Err("Type the full path of a folder, starting at the drive or /.");
    }
    let canon = p
        .canonicalize()
        .ok()
        .filter(|c| c.is_dir())
        .ok_or("No folder was found at that path.")?;
    if canon.parent().is_none() {
        return Err("A whole drive cannot be attached; pick a project folder inside it.");
    }
    if home.canonicalize().map(|h| h == canon).unwrap_or(false) {
        return Err("Your whole home folder cannot be attached; pick a project folder inside it.");
    }
    if is_blocked_path(&canon) {
        return Err("That folder holds keys or other secrets, so it cannot be attached.");
    }
    Ok(canon)
}

/// True for a folder or file name that holds secrets and is never read, searched or written.
pub fn is_blocked(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    // SECURITY: deny-list of secret stores (CWE-200, CWE-538); defence in depth next to the person's own choice.
    matches!(
        n.as_str(),
        ".git"
            | ".ssh"
            | ".gnupg"
            | ".aws"
            | ".azure"
            | ".kube"
            | ".docker"
            | ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".git-credentials"
            | "credentials"
            | "credentials.json"
            | ".htpasswd"
    ) || n == ".env"
        || n.starts_with(".env.")
        || n.starts_with("id_rsa")
        || n.starts_with("id_ecdsa")
        || n.starts_with("id_ed25519")
        || n.starts_with("id_dsa")
        || [
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".keystore",
            ".kdbx",
            ".gpg",
            ".asc",
        ]
        .iter()
        .any(|ext| n.ends_with(ext))
}

/// True when any part of an absolute path is a blocked name.
fn is_blocked_path(p: &Path) -> bool {
    p.components().any(|c| match c {
        Component::Normal(s) => is_blocked(&s.to_string_lossy()),
        _ => false,
    })
}

/// Checks a path relative to the folder and returns its parts.
/// Security: rejects absolute paths, drive prefixes, `..`, `.`, empty parts, control characters and blocked
/// names before anything touches the disk (CWE-22, CWE-200).
pub fn check_rel(rel: &str) -> Result<Vec<String>, &'static str> {
    if rel.is_empty()
        || rel.chars().count() > MAX_REL_PATH_CHARS
        || rel.chars().any(char::is_control)
    {
        return Err("Name a file inside the folder.");
    }
    let mut parts = Vec::new();
    for part in rel.split(['/', '\\']) {
        // SECURITY: `..` and `.` would step out of or around the folder; ':' would name a Windows drive or stream.
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return Err("Name a file inside the folder, without .. or a drive.");
        }
        if is_blocked(part) {
            return Err("That file may hold keys or other secrets, so the app does not open it.");
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// Resolves an existing file inside the folder.
/// Security: canonicalised after joining, then checked to still be inside `root` (links resolved, CWE-59).
pub fn resolve_existing(root: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    let parts = check_rel(rel)?;
    let joined = parts.iter().fold(root.to_path_buf(), |p, s| p.join(s));
    let canon = joined
        .canonicalize()
        .map_err(|_| "No such file in the folder.")?;
    if !canon.starts_with(root) || is_blocked_path(canon.strip_prefix(root).unwrap_or(&canon)) {
        return Err("That file is outside the attached folder.");
    }
    if !canon.is_file() {
        return Err("That is not a file.");
    }
    Ok(canon)
}

/// Reads at most `MAX_READ_BYTES` of text.
/// @returns the text and the SHA-256 of its bytes. Fails on larger files, NUL bytes or invalid UTF-8.
fn read_text_file(path: &Path) -> Result<(String, String), &'static str> {
    let file = fs::File::open(path).map_err(|_| "The file cannot be read.")?;
    let mut bytes = Vec::new();
    // SECURITY: read one byte past the cap to tell "exactly the cap" from "too large" (CWE-400).
    file.take(MAX_READ_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "The file cannot be read.")?;
    if bytes.len() > MAX_READ_BYTES {
        return Err("The file is larger than 1 MiB.");
    }
    if bytes.contains(&0) {
        return Err("The file is not text.");
    }
    let digest = sha256_hex_bytes(&bytes);
    let text = String::from_utf8(bytes).map_err(|_| "The file is not UTF-8 text.")?;
    Ok((text, digest))
}

/// Reads a text file inside the folder.
/// @returns `{ path, text, sha256, bytes }`.
pub fn read(root: &Path, rel: &str) -> Result<Value, &'static str> {
    let path = resolve_existing(root, rel)?;
    let (text, sha256) = read_text_file(&path)?;
    Ok(json!({ "path": rel, "bytes": text.len(), "sha256": sha256, "text": text }))
}

/// Walks the folder without following links and calls `visit` with each file's relative path and metadata.
/// Stops early when `visit` returns false. Skips blocked names, hidden folders and generated folders.
fn walk(root: &Path, visit: &mut dyn FnMut(&str, &Path, &fs::Metadata) -> bool) {
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<_> = entries.filter_map(Result::ok).collect();
        names.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();
        for entry in names {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_blocked(&name) || name.chars().any(char::is_control) {
                continue;
            }
            // SECURITY: symlink_metadata does not follow links, so a link to /etc is skipped (CWE-59).
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if meta.is_dir() {
                if depth + 1 < MAX_DEPTH
                    && !name.starts_with('.')
                    && !SKIPPED_DIRS.contains(&name.as_str())
                {
                    subdirs.push((entry.path(), rel, depth + 1));
                }
            } else if meta.is_file() && !visit(&rel, &entry.path(), &meta) {
                return;
            }
        }
        // Reverse so the stack visits folders in name order.
        stack.extend(subdirs.into_iter().rev());
    }
}

/// Visits the folder's files with the same rules as [`files`] (no links followed, blocked names and generated
/// folders skipped, depth capped) but without the listing cap; `visit(rel, bytes)` returns false to stop.
/// Used by the credit scan (DEV-7), which sorts code files first and keeps its own read budget.
/// Security: same walker as every other workspace read (CWE-59, CWE-22); the caller bounds the work (CWE-400).
pub(crate) fn walk_files(root: &Path, visit: &mut dyn FnMut(&str, u64) -> bool) {
    walk(root, &mut |rel, _, meta| visit(rel, meta.len()));
}

/// Lists the text-sized files of the folder.
/// @returns `{ files: [{ path, bytes }], truncated }`.
pub fn files(root: &Path) -> Value {
    let mut out = Vec::new();
    let mut truncated = false;
    walk(root, &mut |rel, _, meta| {
        if out.len() >= MAX_FILES {
            truncated = true;
            return false;
        }
        out.push(json!({ "path": rel, "bytes": meta.len() }));
        true
    });
    json!({ "files": out, "truncated": truncated })
}

/// Cuts text to `max` characters.
fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// Finds lines that contain `query` (case-insensitive, plain text) in the folder's text files.
/// @returns `{ hits: [{ path, line, text }], truncated }`, or a fixed error for an empty or long query.
/// Security: substring match only, no pattern syntax (CWE-1333); total bytes read and hits are capped.
pub fn search(root: &Path, query: &str) -> Result<Value, &'static str> {
    let q = query.trim();
    if q.is_empty() || q.chars().count() > MAX_QUERY_CHARS || q.chars().any(char::is_control) {
        return Err("Type 1 to 200 characters to search for.");
    }
    let needle = q.to_lowercase();
    let mut hits = Vec::new();
    let mut read_total = 0usize;
    let mut truncated = false;
    walk(root, &mut |rel, path, meta| {
        if meta.len() as usize > MAX_READ_BYTES {
            return true;
        }
        if read_total + meta.len() as usize > MAX_SEARCH_BYTES || hits.len() >= MAX_HITS {
            truncated = true;
            return false;
        }
        read_total += meta.len() as usize;
        let Ok((text, _)) = read_text_file(path) else {
            return true;
        };
        for (i, line) in text.lines().enumerate() {
            if line.to_lowercase().contains(&needle) {
                hits.push(json!({ "path": rel, "line": i + 1, "text": cut(line.trim(), MAX_HIT_LINE_CHARS) }));
                if hits.len() >= MAX_HITS {
                    truncated = true;
                    return false;
                }
            }
        }
        true
    });
    Ok(json!({ "hits": hits, "truncated": truncated }))
}

/// A line diff between two texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineDiff {
    /// Lines only in the new text.
    pub added: usize,
    /// Lines only in the old text.
    pub removed: usize,
    /// Unified-style text (`-` / `+` / ` ` prefixes), cut at MAX_DIFF_BYTES.
    pub text: String,
    /// The first changed lines, for the confirmation dialog.
    pub preview: Vec<String>,
}

/// Compares two texts line by line: the common start and end are kept and the middle is shown as replaced.
/// This is not always the shortest diff, but it is linear in size and never hides a changed line (every line
/// between the first and last difference is shown), which is what a review needs.
pub fn line_diff(old: &str, new: &str) -> LineDiff {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let mut start = 0;
    while start < a.len() && start < b.len() && a[start] == b[start] {
        start += 1;
    }
    let mut end = 0;
    while end < a.len() - start
        && end < b.len() - start
        && a[a.len() - 1 - end] == b[b.len() - 1 - end]
    {
        end += 1;
    }
    let removed = &a[start..a.len() - end];
    let added = &b[start..b.len() - end];
    let mut text = String::new();
    let mut push = |line: String| {
        if text.len() + line.len() < MAX_DIFF_BYTES {
            text.push_str(&line);
            text.push('\n');
        }
    };
    if !removed.is_empty() || !added.is_empty() {
        push(format!(
            "@@ -{},{} +{},{} @@",
            start + 1,
            removed.len(),
            start + 1,
            added.len()
        ));
        for l in &a[start.saturating_sub(3)..start] {
            push(format!(" {l}"));
        }
        for l in removed {
            push(format!("-{l}"));
        }
        for l in added {
            push(format!("+{l}"));
        }
        for l in a.iter().skip(a.len() - end).take(3) {
            push(format!(" {l}"));
        }
    }
    let preview = removed
        .iter()
        .map(|l| format!("- {}", cut(l, 120)))
        .chain(added.iter().map(|l| format!("+ {}", cut(l, 120))))
        .take(8)
        .collect();
    LineDiff {
        added: added.len(),
        removed: removed.len(),
        text,
        preview,
    }
}

/// What a proposed save would change.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// Target file (canonical parent joined with the file name).
    pub target: PathBuf,
    /// SHA-256 of the current file, or None when the file does not exist yet.
    pub current_sha256: Option<String>,
    pub diff: LineDiff,
    /// Folders (relative to the attached folder, outermost first) that do not exist yet and are made on save.
    /// DEV-3 real run 2026-12-07: "Save to folder" writes `docs/develop/<kind>/<slug>.md`, and the first save in a
    /// project failed with "The folder for that file does not exist." because `docs/develop/brainstorm` was new.
    pub new_dirs: Vec<String>,
}

/// Most new folders one save may make (a note path needs three).
pub const MAX_NEW_DIRS: usize = 4;

/// Prepares a save: checks the path and the new text, reads the current file, and computes the diff.
/// Security: the parent folder is canonicalised and must be inside `root`; an existing link or non-file at the
/// target is refused (CWE-59); the new text is capped and must be text (CWE-400, CWE-20).
pub fn propose(root: &Path, rel: &str, content: &str) -> Result<Proposal, &'static str> {
    let parts = check_rel(rel)?;
    if content.len() > MAX_READ_BYTES || content.contains('\0') {
        return Err("The new text must be at most 1 MiB of text.");
    }
    let (file_name, dirs) = parts.split_last().ok_or("Name a file inside the folder.")?;
    // The folders that already exist are resolved as before; the missing tail becomes new_dirs.
    let mut have = 0;
    while have < dirs.len() {
        let p = dirs[..=have].iter().fold(root.to_path_buf(), |p, s| p.join(s));
        if fs::symlink_metadata(&p).is_err() {
            break;
        }
        have += 1;
    }
    let new_dirs: Vec<String> = dirs[have..].to_vec();
    // SECURITY: bounded folder creation (CWE-400); hidden folders (.git, .ssh, ...) are never made, since the
    // walker skips them and a save must not plant files where the person does not look (CWE-73).
    if new_dirs.len() > MAX_NEW_DIRS || new_dirs.iter().any(|d| d.starts_with('.')) {
        return Err("The folder for that file does not exist.");
    }
    let parent = dirs[..have].iter().fold(root.to_path_buf(), |p, s| p.join(s));
    let parent = parent
        .canonicalize()
        .map_err(|_| "The folder for that file does not exist.")?;
    // SECURITY: the existing part is canonicalised (links resolved) and must stay inside the folder (CWE-22/59).
    if !parent.is_dir()
        || !parent.starts_with(root)
        || is_blocked_path(parent.strip_prefix(root).unwrap_or(&parent))
    {
        return Err("That file is outside the attached folder.");
    }
    let parent = new_dirs.iter().fold(parent, |p, s| p.join(s));
    let target = parent.join(file_name);
    let (current_sha256, old_text) = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_file() => {
            let (text, sha) = read_text_file(&target)?;
            (Some(sha), text)
        }
        // SECURITY: a link or folder at the target is never written through (CWE-59).
        Ok(_) => return Err("That path is a link or a folder, so it is not changed."),
        Err(_) => (None, String::new()),
    };
    Ok(Proposal {
        target,
        current_sha256,
        diff: line_diff(&old_text, content),
        new_dirs,
    })
}

/// Saves new text after the person allowed it.
/// @param expected the SHA-256 the person's review was based on, or None for a new file.
/// @returns the SHA-256 of the saved text.
/// Security: re-reads the file right before writing and refuses when it changed since the review (CWE-367);
/// writes a temporary file with create_new in the same folder, flushes it and renames it over the target, so a
/// reader never sees half a file and a planted temporary name cannot be reused.
pub fn save(
    root: &Path,
    rel: &str,
    content: &str,
    expected: Option<&str>,
) -> Result<String, &'static str> {
    let now = propose(root, rel, content)?;
    if now.current_sha256.as_deref() != expected {
        return Err(
            "The file changed after you reviewed it. Look at the new version and try again.",
        );
    }
    let dir = now
        .target
        .parent()
        .ok_or("The folder for that file does not exist.")?;
    // Make the missing folders, outermost first. SECURITY: create_dir (not create_dir_all) fails if a name
    // appeared since the check, so a link planted in between is never followed (CWE-367, CWE-59); each new
    // folder is checked to be a real folder before the next one is made.
    if !now.new_dirs.is_empty() {
        let mut first = dir.to_path_buf();
        for _ in 0..now.new_dirs.len() {
            first.pop();
        }
        let mut p = first;
        for d in &now.new_dirs {
            p.push(d);
            fs::create_dir(&p).map_err(|_| "The folder for that file could not be made.")?;
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => {}
                _ => return Err("The folder for that file could not be made."),
            }
        }
    }
    let tmp = dir.join(format!(
        ".nexus-{}.tmp",
        random_hex(8).map_err(|_| "The file could not be saved.")?
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| "The file could not be saved.")?;
    let written = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    // Keep the old file's permissions (for example an executable script).
    if written.is_ok() {
        if let Ok(meta) = fs::metadata(&now.target) {
            let _ = fs::set_permissions(&tmp, meta.permissions());
        }
    }
    if written.is_err() || fs::rename(&tmp, &now.target).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("The file could not be saved.");
    }
    Ok(sha256_hex_bytes(content.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-ws-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    /// DEV-3: a save may make up to MAX_NEW_DIRS missing folders inside the attached folder, never hidden ones,
    /// never through a link that points outside, and the proposal names them for the confirmation.
    #[test]
    fn save_makes_missing_folders_inside_only() {
        let d = temp("newdirs");
        let p = propose(&d, "docs/develop/brainstorm/idea.md", "# Idea\n").unwrap();
        assert_eq!(p.new_dirs, vec!["docs", "develop", "brainstorm"]);
        save(&d, "docs/develop/brainstorm/idea.md", "# Idea\n", None).unwrap();
        assert_eq!(fs::read_to_string(d.join("docs/develop/brainstorm/idea.md")).unwrap(), "# Idea\n");
        assert!(propose(&d, "docs/develop/brainstorm/idea.md", "# Idea 2\n").unwrap().new_dirs.is_empty());
        assert!(propose(&d, "a/b/c/d/e/f.md", "x").is_err(), "too many new folders");
        assert!(propose(&d, "docs/.hidden/f.md", "x").is_err(), "hidden folder");
        #[cfg(unix)]
        {
            let outside = temp("newdirs-out");
            std::os::unix::fs::symlink(&outside, d.join("out")).unwrap();
            assert!(propose(&d, "out/new/f.md", "x").is_err(), "a link to outside the folder");
            assert!(fs::read_dir(&outside).unwrap().next().is_none());
            let _ = fs::remove_dir_all(outside);
        }
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn attach_needs_a_real_folder_that_is_not_too_broad() {
        let d = temp("attach");
        let home = d.join("home");
        fs::create_dir_all(home.join("project")).unwrap();
        assert_eq!(
            check_root(home.join("project").to_str().unwrap(), &home).unwrap(),
            home.join("project")
        );
        assert!(check_root("relative/dir", &home).is_err());
        assert!(check_root("/", &home).is_err(), "a whole drive");
        assert!(
            check_root(home.to_str().unwrap(), &home).is_err(),
            "the home folder itself"
        );
        assert!(check_root(d.join("missing").to_str().unwrap(), &home).is_err());
        fs::create_dir_all(home.join(".ssh")).unwrap();
        assert!(
            check_root(home.join(".ssh").to_str().unwrap(), &home).is_err(),
            "a secret store"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn paths_stay_inside_the_folder() {
        let d = temp("rel");
        let root = d.join("ws");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.txt"), "hello").unwrap();
        fs::write(d.join("secret.txt"), "outside").unwrap();
        fs::write(root.join(".env"), "TOKEN=x").unwrap();
        assert_eq!(read(&root, "src/a.txt").unwrap()["text"], "hello");
        for bad in [
            "../secret.txt",
            "/etc/passwd",
            "src/../../secret.txt",
            "./src/a.txt",
            "C:\\x",
            "src//a.txt",
            "",
            ".env",
            ".git/config",
            "keys/id_rsa",
            "server.pem",
        ] {
            assert!(read(&root, bad).is_err(), "{bad}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("secret.txt"), root.join("link.txt")).unwrap();
            assert!(
                read(&root, "link.txt").is_err(),
                "CWE-59: a link out of the folder"
            );
            assert!(
                propose(&root, "link.txt", "x").is_err(),
                "a link is not written through"
            );
            let listed = files(&root).to_string();
            assert!(
                !listed.contains("link.txt") && !listed.contains(".env"),
                "{listed}"
            );
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn reads_only_small_text() {
        let d = temp("text");
        fs::write(d.join("bin"), [0u8, 1, 2]).unwrap();
        fs::write(d.join("big"), vec![b'a'; MAX_READ_BYTES + 1]).unwrap();
        fs::write(d.join("latin1"), [0xe9u8]).unwrap();
        for f in ["bin", "big", "latin1"] {
            assert!(read(&d, f).is_err(), "{f}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn search_is_plain_text_and_capped() {
        let d = temp("search");
        fs::create_dir_all(d.join("node_modules")).unwrap();
        fs::write(d.join("a.rs"), "fn main() {}\n// TODO(security): check\n").unwrap();
        fs::write(d.join("node_modules/x.js"), "TODO").unwrap();
        let r = search(&d, "todo(").unwrap();
        assert_eq!(r["hits"].as_array().unwrap().len(), 1, "{r}");
        assert_eq!(r["hits"][0]["line"], 2);
        assert!(search(&d, "  ").is_err());
        assert!(search(&d, &"x".repeat(201)).is_err());
        assert_eq!(
            search(&d, ".*").unwrap()["hits"].as_array().unwrap().len(),
            0,
            "no pattern syntax"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn diffs_show_every_changed_line() {
        let d = line_diff("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n");
        assert_eq!(
            (d.added, d.removed),
            (4, 3),
            "b..d replaced by B..e is not minimal but complete"
        );
        assert!(
            d.text.contains("-b") && d.text.contains("+B") && d.text.contains("+e"),
            "{}",
            d.text
        );
        assert_eq!(line_diff("same", "same").text, "");
        let new_file = line_diff("", "x\ny");
        assert_eq!((new_file.added, new_file.removed), (2, 0));
    }

    #[test]
    fn saves_are_atomic_and_refuse_a_changed_file() {
        let d = temp("save");
        fs::write(d.join("a.txt"), "one\n").unwrap();
        let p = propose(&d, "a.txt", "two\n").unwrap();
        let sha = p.current_sha256.clone().unwrap();
        fs::write(d.join("a.txt"), "changed meanwhile\n").unwrap();
        assert!(save(&d, "a.txt", "two\n", Some(&sha)).is_err(), "CWE-367");
        let sha = propose(&d, "a.txt", "two\n")
            .unwrap()
            .current_sha256
            .unwrap();
        let saved = save(&d, "a.txt", "two\n", Some(&sha)).unwrap();
        assert_eq!(fs::read_to_string(d.join("a.txt")).unwrap(), "two\n");
        assert_eq!(saved, sha256_hex_bytes(b"two\n"));
        assert!(
            save(&d, "new.txt", "x", Some(&sha)).is_err(),
            "a new file has no earlier version"
        );
        save(&d, "new.txt", "x", None).unwrap();
        // DEV-3 (2026-12-07): a missing inner folder is now made on save (see save_makes_missing_folders_inside_only).
        assert!(save(&d, "missing/dir.txt", "x", None).is_ok());
        assert!(d.join("missing/dir.txt").is_file());
        let leftovers: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_list_is_bounded_and_ids_are_checked() {
        let w = Workspaces::default();
        let d = temp("list");
        let mut ids = Vec::new();
        for i in 0..MAX_WORKSPACES {
            let p = d.join(format!("p{i}"));
            fs::create_dir_all(&p).unwrap();
            ids.push(w.add(p).unwrap().id);
        }
        fs::create_dir_all(d.join("extra")).unwrap();
        assert!(w.add(d.join("extra")).is_none(), "CWE-770");
        assert_eq!(
            w.add(d.join("p0")).unwrap().id,
            ids[0],
            "the same folder is attached once"
        );
        assert!(ids.iter().all(|id| is_workspace_id(id)));
        assert!(!is_workspace_id("ws_../../etc") && !is_workspace_id("ws_ABCDEF0123456789"));
        assert!(w.remove(&ids[0]) && !w.remove(&ids[0]));
        let _ = fs::remove_dir_all(&d);
    }
}
