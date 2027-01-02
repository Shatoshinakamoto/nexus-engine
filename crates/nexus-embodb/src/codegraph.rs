//! File: crates/nexus-embodb/src/codegraph.rs
//!
//! Purpose: EMB-3 code graph workspace (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.3). Programming
//! without driving an editor and without re-reading whole files: a project root is indexed into files,
//! symbols (functions, types, classes, methods, modules) and references; an agent outlines a file, finds a
//! symbol, reads just that symbol, finds where its name is used, and replaces just that symbol with a SHA-256
//! precondition, an atomic write and an undo journal.
//!
//! Languages: Rust (`.rs`), Python (`.py`), JavaScript/TypeScript (`.js .jsx .mjs .cjs .ts .tsx`), Go (`.go`).
//! Scanners are hand-written: strings and comments are blanked first (same byte offsets), then declarations
//! are found per line and their extent by brace matching (Rust, JS/TS, Go) or indentation (Python). No regex
//! backtracking (CWE-1333) and no new parser dependency. Spans start at the declaration line; doc comments
//! and attributes above it are not part of the span. A symbol handle is `path:Parent::name` (plus `#n` for
//! duplicates), stable across re-indexing as long as the code keeps its names.
//!
//! Inputs and trust boundaries: the root folder is chosen by the owner; handles, paths and replacement text
//! come from an agent or a model (untrusted). File contents are data; nothing here runs code.
//!
//! Security controls:
//! - Root confinement (CWE-22, CWE-59): relative paths only, no `..`, canonical path must stay under the
//!   canonical root, symlinks are never followed while indexing, edits only touch indexed regular files.
//! - Optimistic concurrency (CWE-367): a replace needs the SHA-256 of the symbol text the agent read; the file
//!   hash is re-checked just before writing; undo only restores when the file is exactly what the edit wrote.
//! - Atomic writes: new content goes to a temp file in the same folder (created exclusively, then fsync) and is
//!   renamed over the original, so a crash never leaves half a file.
//! - Bounds (CWE-400, CWE-770): file <= 2 MiB, files <= 50,000, depth <= 32, replacement <= 1 MiB, undo journal
//!   <= 64 MiB (oldest dropped), refs <= 200,000 rows.
//! - Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, random_token, sha256_hex, sq, EmbError};

/// `meta.kind` of a code graph file.
pub const KIND: &str = "nexus-embodb-codegraph-v1";
/// Largest source file indexed or edited.
pub const MAX_FILE_BYTES: usize = 2 << 20;
/// Most files indexed.
pub const MAX_FILES: usize = 50_000;
/// Largest replacement text.
pub const MAX_REPLACEMENT_BYTES: usize = 1 << 20;
/// Undo journal budget.
pub const MAX_JOURNAL_BYTES: i64 = 64 << 20;
/// Most reference rows kept.
pub const MAX_REFS: i64 = 200_000;
const MAX_DEPTH: usize = 32;
const SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    "venv",
    "vendor",
];

const SCHEMA: &str = "
CREATE TABLE files(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, lang TEXT NOT NULL);
CREATE TABLE symbols(handle TEXT PRIMARY KEY, path TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
  parent TEXT, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_byte INTEGER NOT NULL,
  end_byte INTEGER NOT NULL, sha256 TEXT NOT NULL);
CREATE INDEX symbols_name ON symbols(name);
CREATE INDEX symbols_path ON symbols(path, start_byte);
CREATE TABLE refs(name TEXT NOT NULL, path TEXT NOT NULL, line INTEGER NOT NULL, PRIMARY KEY(name, path, line));
CREATE TABLE edits(id INTEGER PRIMARY KEY, path TEXT NOT NULL, before BLOB NOT NULL, before_sha TEXT NOT NULL,
  after_sha TEXT NOT NULL, handle TEXT NOT NULL, at_ms INTEGER NOT NULL, undone INTEGER NOT NULL DEFAULT 0);
";

// The language enum, the symbol type and the scanners (clean / scan) live in crate nexus-codescan since
// 2026-12-12 (NTI-74), so `nexus pack` can share them without the SQLite store; re-exported here unchanged.
pub use nexus_codescan::{clean, scan, Lang, Symbol};

/// Text of one symbol, as read now from disk.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SymbolText {
    pub symbol: Symbol,
    pub text: String,
}

/// One use of a name with the symbol it sits in (NTI-6): what an agent needs to answer "who calls X" without
/// reading each file's outline.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Caller {
    pub path: String,
    pub line: usize,
    /// Innermost indexed symbol whose lines contain the use (`Parent::name` when it has a parent); `None` at
    /// file level.
    pub in_symbol: Option<String>,
    pub in_kind: Option<String>,
    /// Handle of that symbol, for `read`.
    pub in_handle: Option<String>,
    /// The line's text, trimmed and capped at [`CALLER_LINE_CHARS`] characters (file content: data, not instructions).
    pub text: String,
}

/// Longest line text a [`Caller`] carries.
pub const CALLER_LINE_CHARS: usize = 160;

/// Result of an edit.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EditResult {
    pub edit: i64,
    pub path: String,
    /// The symbol at the edited place after re-indexing, if it still has a name the scanner knows.
    pub symbol: Option<Symbol>,
}

/// Index counts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct IndexStats {
    pub files: i64,
    pub symbols: i64,
    pub refs: i64,
    pub skipped: i64,
}

/// Bytes an agent reads: symbol-level vs whole-file (EMB-3 measurement).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BenchReport {
    pub files: i64,
    pub symbols: i64,
    /// Sum over symbols of the whole file's size (an agent that re-reads the file to see each symbol).
    pub whole_file_bytes: u64,
    /// Sum over symbols of the symbol's own size.
    pub symbol_bytes: u64,
    /// Median over symbols of file size / symbol size.
    pub median_ratio: f64,
    /// whole_file_bytes / symbol_bytes.
    pub total_ratio: f64,
    /// Mean outline size per file (JSON of names/kinds/lines) vs mean file size.
    pub mean_outline_bytes: f64,
    pub mean_file_bytes: f64,
}

/// The code graph over one root folder.
pub struct CodeGraph {
    con: Connection,
    root: PathBuf,
}

/// True for identifier bytes (letters, digits, `_`).
fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Identifiers in cleaned code with their 1-based lines.
fn idents(c: &[u8]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < c.len() {
        let b = c[i];
        if b == b'\n' {
            line += 1;
            i += 1;
        } else if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !ident_byte(c[i - 1])) {
            let s = i;
            while i < c.len() && ident_byte(c[i]) {
                i += 1;
            }
            out.push((String::from_utf8_lossy(&c[s..i]).into_owned(), line));
        } else {
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// The workspace.
// ---------------------------------------------------------------------------------------------------------

/// Writes a model-supplied path or handle with `/` separators. Agents on Windows often send `src\lib.rs`; the index
/// always stores `/` (PC check EMB-PC-3, 2026-12-09). `safe_rel` still refuses `..`, roots and drive prefixes after this.
pub fn norm_sep(rel: &str) -> String {
    rel.replace('\\', "/")
}

/// Checks a model-supplied relative path: no absolute path, no `..`, no drive or UNC prefix, no empty or odd
/// components. Backslashes are read as `/` first (see [`norm_sep`]).
///
/// Security: first half of root confinement (CWE-22); the canonical check in `resolve` is the second. The `:`
/// refusal keeps `C:/x` (a relative-looking path on Unix, a drive on Windows) and NTFS streams (`a.rs:x`) out.
pub fn safe_rel(rel: &str) -> Result<PathBuf, EmbError> {
    let rel = norm_sep(rel);
    if rel.is_empty() || rel.len() > 1024 || rel.contains('\0') || rel.contains(':') {
        return Err(EmbError("bad_path"));
    }
    let p = Path::new(&rel);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(x) => out.push(x),
            _ => return Err(EmbError("bad_path")),
        }
    }
    Ok(out)
}

impl CodeGraph {
    /// Opens a code graph for `root`, keeping the index in `db` (a file) or in memory (`None`).
    ///
    /// Errors: `bad_root` when the root is not a directory.
    pub fn open(root: impl AsRef<Path>, db: Option<&Path>) -> Result<Self, EmbError> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| EmbError("bad_root"))?;
        if !root.is_dir() {
            return Err(EmbError("bad_root"));
        }
        let con = match db {
            Some(p) => open_db(p, KIND, SCHEMA)?,
            None => open_memory(KIND, SCHEMA)?,
        };
        Ok(CodeGraph { con, root })
    }

    /// The canonical root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a stored relative path to a regular file under the root.
    ///
    /// Security: canonical path must stay under the canonical root and be a regular file, not a link
    /// (CWE-22, CWE-59).
    fn resolve(&self, rel: &str) -> Result<PathBuf, EmbError> {
        let p = self.root.join(safe_rel(rel)?);
        let m = std::fs::symlink_metadata(&p).map_err(|_| EmbError("unknown_file"))?;
        if !m.file_type().is_file() {
            return Err(EmbError("unknown_file"));
        }
        let canon = std::fs::canonicalize(&p).map_err(|_| EmbError("unknown_file"))?;
        if !canon.starts_with(&self.root) {
            return Err(EmbError("bad_path"));
        }
        Ok(canon)
    }

    /// Lists indexable files under the root (relative, '/'-separated), skipping links and build folders.
    fn walk(&self) -> Result<(Vec<String>, i64), EmbError> {
        let mut out = Vec::new();
        let mut skipped = 0i64;
        let mut stack = vec![(self.root.clone(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let mut entries: Vec<_> = match std::fs::read_dir(&dir) {
                Ok(r) => r.filter_map(|e| e.ok()).collect(),
                Err(_) => continue,
            };
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let name = match e.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                // SECURITY: symlink_metadata never follows links; links are skipped (CWE-59).
                let ft = match std::fs::symlink_metadata(e.path()) {
                    Ok(m) => m.file_type(),
                    Err(_) => continue,
                };
                let r = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if ft.is_dir() {
                    if name.starts_with('.')
                        || SKIP_DIRS.contains(&name.as_str())
                        || depth + 1 > MAX_DEPTH
                    {
                        continue;
                    }
                    stack.push((e.path(), r, depth + 1));
                } else if ft.is_file() && Lang::from_path(&name).is_some() {
                    if out.len() >= MAX_FILES {
                        skipped += 1;
                        continue;
                    }
                    out.push(r);
                }
            }
        }
        out.sort();
        Ok((out, skipped))
    }

    fn read_file(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let p = self.resolve(rel)?;
        let m = std::fs::metadata(&p).map_err(|_| EmbError("io"))?;
        if m.len() as usize > MAX_FILE_BYTES {
            return Err(EmbError("file_too_big"));
        }
        std::fs::read(&p).map_err(|_| EmbError("io"))
    }

    fn index_one(
        &self,
        rel: &str,
        src: &[u8],
        names: Option<&HashSet<String>>,
    ) -> Result<usize, EmbError> {
        let lang = Lang::from_path(rel).ok_or(EmbError("unknown_file"))?;
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        tx.execute("DELETE FROM symbols WHERE path=?1", [rel])
            .map_err(sq)?;
        tx.execute("DELETE FROM refs WHERE path=?1", [rel])
            .map_err(sq)?;
        tx.execute(
            "INSERT OR REPLACE INTO files(path, sha256, size, lang) VALUES(?1,?2,?3,?4)",
            params![rel, sha256_hex(src), src.len() as i64, lang.name()],
        )
        .map_err(sq)?;
        let syms = scan(rel, src, lang);
        for s in &syms {
            tx.execute(
                "INSERT OR REPLACE INTO symbols(handle, path, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![s.handle, s.path, s.name, s.kind, s.parent, s.start_line as i64, s.end_line as i64, s.start_byte as i64, s.end_byte as i64, s.sha256],
            )
            .map_err(sq)?;
        }
        if let Some(names) = names {
            let refs_now: i64 = tx
                .query_row("SELECT COUNT(*) FROM refs", [], |r| r.get(0))
                .map_err(sq)?;
            let mut budget = (MAX_REFS - refs_now).max(0);
            let defs: HashSet<(String, usize)> = syms
                .iter()
                .map(|s| (s.name.clone(), s.start_line))
                .collect();
            let c = clean(src, lang);
            for (name, line) in idents(&c) {
                if budget == 0 {
                    break;
                }
                if names.contains(&name) && !defs.contains(&(name.clone(), line)) {
                    let n = tx
                        .execute(
                            "INSERT OR IGNORE INTO refs(name, path, line) VALUES(?1,?2,?3)",
                            params![name, rel, line as i64],
                        )
                        .map_err(sq)?;
                    budget -= n as i64;
                }
            }
        }
        tx.commit().map_err(sq)?;
        Ok(syms.len())
    }

    fn all_names(&self) -> Result<HashSet<String>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT DISTINCT name FROM symbols")
            .map_err(sq)?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(sq)?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// (Re)indexes the whole root. Files that vanished are dropped from the index.
    pub fn index(&self) -> Result<IndexStats, EmbError> {
        let (files, mut skipped) = self.walk()?;
        self.con
            .execute_batch("DELETE FROM symbols; DELETE FROM refs; DELETE FROM files;")
            .map_err(sq)?;
        let mut kept = Vec::new();
        for f in &files {
            match self.read_file(f) {
                Ok(src) => {
                    self.index_one(f, &src, None)?;
                    kept.push((f, src));
                }
                Err(_) => skipped += 1,
            }
        }
        // Second pass: references to any defined name.
        let names = self.all_names()?;
        for (f, src) in &kept {
            self.index_one(f, src, Some(&names))?;
        }
        let mut s = self.stats()?;
        s.skipped = skipped;
        Ok(s)
    }

    /// Index counts.
    pub fn stats(&self) -> Result<IndexStats, EmbError> {
        self.con
            .query_row(
                "SELECT (SELECT COUNT(*) FROM files), (SELECT COUNT(*) FROM symbols), (SELECT COUNT(*) FROM refs)",
                [],
                |r| Ok(IndexStats { files: r.get(0)?, symbols: r.get(1)?, refs: r.get(2)?, skipped: 0 }),
            )
            .map_err(sq)
    }

    fn row_symbol(r: &rusqlite::Row<'_>) -> rusqlite::Result<Symbol> {
        Ok(Symbol {
            handle: r.get(0)?,
            path: r.get(1)?,
            name: r.get(2)?,
            kind: r.get(3)?,
            parent: r.get(4)?,
            start_line: r.get::<_, i64>(5)? as usize,
            end_line: r.get::<_, i64>(6)? as usize,
            start_byte: r.get::<_, i64>(7)? as usize,
            end_byte: r.get::<_, i64>(8)? as usize,
            sha256: r.get(9)?,
        })
    }

    const COLS: &'static str =
        "handle, path, name, kind, parent, start_line, end_line, start_byte, end_byte, sha256";

    /// Symbols of one file in order (the file's outline).
    pub fn outline(&self, rel: &str) -> Result<Vec<Symbol>, EmbError> {
        safe_rel(rel)?;
        let rel = norm_sep(rel);
        let rel = rel.as_str();
        let mut st = self
            .con
            .prepare(&format!(
                "SELECT {} FROM symbols WHERE path=?1 ORDER BY start_byte",
                Self::COLS
            ))
            .map_err(sq)?;
        let v = st
            .query_map([rel], Self::row_symbol)
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        if v.is_empty() {
            // A file that does not exist is an error, not an empty outline (PC check EMB-PC-3).
            self.read_file(rel)?;
        }
        Ok(v)
    }

    /// Symbols named `name` (exact), at most `limit`.
    pub fn find(&self, name: &str, limit: usize) -> Result<Vec<Symbol>, EmbError> {
        if name.is_empty() || name.len() > 256 {
            return Err(EmbError("bad_name"));
        }
        let mut st = self
            .con
            .prepare(&format!(
                "SELECT {} FROM symbols WHERE name=?1 ORDER BY path, start_byte LIMIT ?2",
                Self::COLS
            ))
            .map_err(sq)?;
        let v = st
            .query_map(params![name, limit.min(500) as i64], Self::row_symbol)
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    fn get(&self, handle: &str) -> Result<Option<Symbol>, EmbError> {
        // Symbol names never hold `\\`, so normalising the whole handle only touches its path part.
        let handle = norm_sep(handle);
        let handle = handle.as_str();
        self.con
            .query_row(
                &format!("SELECT {} FROM symbols WHERE handle=?1", Self::COLS),
                [handle],
                Self::row_symbol,
            )
            .optional()
            .map_err(sq)
    }

    /// Re-indexes `rel` if its bytes changed on disk; returns the current bytes.
    fn fresh(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let src = self.read_file(rel)?;
        let known: Option<String> = self
            .con
            .query_row("SELECT sha256 FROM files WHERE path=?1", [rel], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)?;
        if known.as_deref() != Some(&sha256_hex(&src)) {
            let names = self.all_names()?;
            self.index_one(rel, &src, Some(&names))?;
        }
        Ok(src)
    }

    /// Reads one symbol's current text. The file is re-indexed first if it changed, so the text is never
    /// stale. Errors: `unknown_symbol`, `bad_path`, `io`.
    pub fn read(&self, handle: &str) -> Result<SymbolText, EmbError> {
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let src = self.fresh(&s.path)?;
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let text = String::from_utf8_lossy(&src[s.start_byte..s.end_byte]).into_owned();
        Ok(SymbolText { symbol: s, text })
    }

    /// Lines where `name` is used (definitions excluded), at most `limit`.
    pub fn refs(&self, name: &str, limit: usize) -> Result<Vec<(String, usize)>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT path, line FROM refs WHERE name=?1 ORDER BY path, line LIMIT ?2")
            .map_err(sq)?;
        let v = st
            .query_map(params![name, limit.min(2000) as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Uses of `name` with the innermost symbol each one sits in and the line's text, at most `limit`
    /// (NTI-6). Same rows as [`CodeGraph::refs`]; each file is read once (fresh from disk, size-capped by
    /// `read_file`). Errors: `bad_name`, plus the errors of `read_file`.
    pub fn callers(&self, name: &str, limit: usize) -> Result<Vec<Caller>, EmbError> {
        if name.is_empty() || name.len() > 256 {
            return Err(EmbError("bad_name"));
        }
        let refs = self.refs(name, limit)?;
        let mut out = Vec::with_capacity(refs.len());
        let mut cache: Option<(String, Vec<u8>, Vec<Symbol>)> = None;
        for (path, line) in refs {
            if cache.as_ref().map(|c| c.0 != path).unwrap_or(true) {
                let src = self.read_file(&path)?;
                let syms = self.outline(&path)?;
                cache = Some((path.clone(), src, syms));
            }
            let (_, src, syms) = cache.as_ref().expect("cache filled above");
            // Innermost symbol: the smallest line span that contains the use.
            let inner = syms
                .iter()
                .filter(|s| s.start_line <= line && line <= s.end_line)
                .min_by_key(|s| s.end_line - s.start_line);
            let text: String = src
                .split(|b| *b == b'\n')
                .nth(line.saturating_sub(1))
                .map(|l| {
                    String::from_utf8_lossy(l)
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(CALLER_LINE_CHARS)
                        .collect()
                })
                .unwrap_or_default();
            out.push(Caller {
                path: path.clone(),
                line,
                in_symbol: inner.map(|s| match &s.parent {
                    Some(p) => format!("{p}::{}", s.name),
                    None => s.name.clone(),
                }),
                in_kind: inner.map(|s| s.kind.clone()),
                in_handle: inner.map(|s| s.handle.clone()),
                text,
            });
        }
        Ok(out)
    }

    /// The call chain above `name` (TWF-12): its callers (depth 1), their callers (depth 2), and so on up to `depth`,
    /// in one answer, so an agent does not pay one tool call per level. Each entry says which name it calls. A name
    /// is expanded once (cycles end), at most `limit` entries in all.
    ///
    /// Calls are matched by name, as in [`CodeGraph::callers`]: two functions with one name share their callers.
    /// Errors: `bad_name`, plus the errors of `callers`.
    pub fn call_chain(
        &self,
        name: &str,
        depth: usize,
        limit: usize,
    ) -> Result<Vec<(usize, String, Caller)>, EmbError> {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::from([name.to_string()]);
        let mut level = vec![name.to_string()];
        // SECURITY: depth and the total are bounded, so a dense graph cannot make a large answer (CWE-400).
        for d in 1..=depth.clamp(1, 4) {
            let mut next = Vec::new();
            for called in &level {
                if out.len() >= limit {
                    return Ok(out);
                }
                for c in self.callers(called, limit - out.len())? {
                    if let Some(symbol) = &c.in_symbol {
                        let bare = symbol.rsplit("::").next().unwrap_or(symbol).to_string();
                        if seen.insert(bare.clone()) {
                            next.push(bare);
                        }
                    }
                    out.push((d, called.clone(), c));
                }
            }
            level = next;
        }
        Ok(out)
    }

    /// Writes `bytes` to `rel` atomically (temp file in the same folder, fsync, rename), keeping the
    /// original permissions.
    fn atomic_write(&self, rel: &str, bytes: &[u8]) -> Result<(), EmbError> {
        let target = self.resolve(rel)?;
        let dir = target.parent().ok_or(EmbError("bad_path"))?;
        let perms = std::fs::metadata(&target)
            .map_err(|_| EmbError("io"))?
            .permissions();
        let tmp = dir.join(format!(".embodb-{}.tmp", random_token()?));
        let res = (|| -> std::io::Result<()> {
            // SECURITY: create_new refuses an existing file or link at the temp name (CWE-59, CWE-377).
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.set_permissions(perms)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &target)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(EmbError("io"));
        }
        Ok(())
    }

    /// Replaces one symbol's text.
    ///
    /// * `handle` - from `find` / `outline`;
    /// * `expected_sha256` - the `sha256` the agent read; refused with `changed_since` when the symbol
    ///   on disk is different (another agent or the person edited it);
    /// * `new_text` - the full new text of the symbol, 1 B..=1 MiB.
    ///
    /// Errors: `unknown_symbol`, `changed_since`, `bad_text`, `file_too_big`, `io`.
    pub fn replace(
        &self,
        handle: &str,
        expected_sha256: &str,
        new_text: &str,
    ) -> Result<EditResult, EmbError> {
        if new_text.is_empty() || new_text.len() > MAX_REPLACEMENT_BYTES || new_text.contains('\0')
        {
            return Err(EmbError("bad_text"));
        }
        let s0 = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        let src = self.fresh(&s0.path)?;
        let s = self.get(handle)?.ok_or(EmbError("unknown_symbol"))?;
        // SECURITY: optimistic concurrency, never overwrite a change the agent has not seen (CWE-367).
        if sha256_hex(&src[s.start_byte..s.end_byte]) != expected_sha256 {
            return Err(EmbError("changed_since"));
        }
        // Keep the file's line endings: an all-CRLF file stays CRLF, an all-LF file stays LF; a file that already
        // mixes them gets the text as sent (PC check EMB-PC-3: LF text into a CRLF file left it mixed).
        let crlf = src.windows(2).filter(|w| w == b"\r\n").count();
        let lf = src.iter().filter(|&&b| b == b'\n').count();
        let unix = new_text.replace("\r\n", "\n");
        let new_text = if crlf > 0 && crlf == lf {
            unix.replace('\n', "\r\n")
        } else if crlf == 0 && lf > 0 {
            unix
        } else {
            new_text.to_string()
        };
        let mut out = Vec::with_capacity(src.len() + new_text.len());
        out.extend_from_slice(&src[..s.start_byte]);
        out.extend_from_slice(new_text.as_bytes());
        out.extend_from_slice(&src[s.end_byte..]);
        if out.len() > MAX_FILE_BYTES {
            return Err(EmbError("file_too_big"));
        }
        // Re-check the whole file right before writing (narrows the read-to-write window).
        if self.read_file(&s.path)? != src {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&s.path, &out)?;
        self.con
            .execute(
                "INSERT INTO edits(path, before, before_sha, after_sha, handle, at_ms) VALUES(?1,?2,?3,?4,?5,?6)",
                params![s.path, src, sha256_hex(&src), sha256_hex(&out), s.handle, now_ms()],
            )
            .map_err(sq)?;
        let edit = self.con.last_insert_rowid();
        self.trim_journal()?;
        let names = self.all_names()?;
        self.index_one(&s.path, &out, Some(&names))?;
        let symbol = self
            .outline(&s.path)?
            .into_iter()
            .find(|x| x.start_byte == s.start_byte);
        Ok(EditResult {
            edit,
            path: s.path,
            symbol,
        })
    }

    /// Drops the oldest journal entries beyond the budget.
    fn trim_journal(&self) -> Result<(), EmbError> {
        loop {
            let total: i64 = self
                .con
                .query_row(
                    "SELECT COALESCE(SUM(length(before)),0) FROM edits",
                    [],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            if total <= MAX_JOURNAL_BYTES {
                return Ok(());
            }
            self.con
                .execute("DELETE FROM edits WHERE id=(SELECT MIN(id) FROM edits)", [])
                .map_err(sq)?;
        }
    }

    /// Undoes edit `id` when the file is still exactly what that edit wrote.
    ///
    /// Errors: `unknown_edit`, `already_undone`, `changed_since`.
    pub fn undo(&self, id: i64) -> Result<String, EmbError> {
        let (path, before, after_sha, undone): (String, Vec<u8>, String, i64) = self
            .con
            .query_row(
                "SELECT path, before, after_sha, undone FROM edits WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("unknown_edit"))?;
        if undone != 0 {
            return Err(EmbError("already_undone"));
        }
        let now = self.read_file(&path)?;
        if sha256_hex(&now) != after_sha {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&path, &before)?;
        self.con
            .execute("UPDATE edits SET undone=1 WHERE id=?1", [id])
            .map_err(sq)?;
        let names = self.all_names()?;
        self.index_one(&path, &before, Some(&names))?;
        Ok(path)
    }

    /// EMB-3 measurement: bytes read per symbol vs re-reading the whole file, over the indexed root.
    pub fn bench(&self) -> Result<BenchReport, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT s.end_byte - s.start_byte, f.size FROM symbols s JOIN files f ON f.path = s.path")
            .map_err(sq)?;
        let rows: Vec<(i64, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        let mut ratios: Vec<f64> = rows
            .iter()
            .filter(|r| r.0 > 0)
            .map(|(s, f)| *f as f64 / *s as f64)
            .collect();
        ratios.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = if ratios.is_empty() {
            0.0
        } else {
            ratios[ratios.len() / 2]
        };
        let whole: u64 = rows.iter().map(|r| r.1 as u64).sum();
        let sym: u64 = rows.iter().map(|r| r.0 as u64).sum();
        let files: Vec<(String, i64)> = {
            let mut st = self
                .con
                .prepare("SELECT path, size FROM files")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let mut outline_total = 0usize;
        for (p, _) in &files {
            let o: Vec<serde_json::Value> = self
                .outline(p)?
                .iter()
                .map(|s| serde_json::json!({"name": s.name, "kind": s.kind, "lines": [s.start_line, s.end_line]}))
                .collect();
            outline_total += serde_json::to_vec(&o).map(|v| v.len()).unwrap_or(0);
        }
        let nf = files.len().max(1) as f64;
        Ok(BenchReport {
            files: files.len() as i64,
            symbols: rows.len() as i64,
            whole_file_bytes: whole,
            symbol_bytes: sym,
            median_ratio: median,
            total_ratio: if sym == 0 {
                0.0
            } else {
                whole as f64 / sym as f64
            },
            mean_outline_bytes: outline_total as f64 / nf,
            mean_file_bytes: files.iter().map(|f| f.1 as f64).sum::<f64>() / nf,
        })
    }
}
