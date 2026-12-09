//! File: crates/nexus-embodb/src/doctwin.rs
//!
//! Purpose: EMB-25 document twin (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Spreadsheets (CSV/TSV cells & row slices), JSON keys/nested objects, INI config keys, and Markdown
//! sections/slide decks indexed like [`CodeGraph`] into fine-grained hashed structural handles: outline a file,
//! read just one cell/key/section/slide, replace it with a SHA-256 precondition (`expected_sha256`), atomic temp+fsync
//! write, and undo journal — avoiding brittle GUI automation or wasteful whole-file rewrites.
//!
//! Supported formats:
//! - `.csv` / `.tsv`: row handles (`path:row:N`) and cell handles (`path:R{row}C{col}`, 1-based).
//! - `.json`: top-level or nested keys (`path:key` / `path:a.b`).
//! - `.ini` / `.cfg`: keys (`path:[section]key` or `path:key`).
//! - `.md` / `.markdown`: headings (`path:# Heading`, `#n` on duplicate) and `---` slide frames (`path:slide:N`).
//!
//! Security controls:
//! - Root confinement (CWE-22, CWE-59): relative paths only, no `..`, `symlink_metadata` refuses symlinks,
//!   canonical path must start with canonicalized root.
//! - Optimistic concurrency (CWE-367): `replace` verifies `expected_sha256` against live disk bytes twice (before
//!   constructing output and immediately prior to atomic write); `undo` verifies the file still matches `after_sha`.
//! - Atomic writes via exclusive `.embodb-*.tmp` in the same folder + `sync_all` + rename.
//! - Parameterised SQL (CWE-89) & size/depth caps (CWE-400).
//!
//! Dependencies: rusqlite, serde, serde_json, crate::store.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, random_token, sha256_hex, sq, EmbError};

/// `meta.kind` of a document twin database.
pub const KIND: &str = "nexus-embodb-doctwin-v1";
/// Maximum indexed document size (4 MiB).
pub const MAX_DOC_BYTES: usize = 4 << 20;
/// Maximum replacement text size (1 MiB).
pub const MAX_REPLACEMENT_BYTES: usize = 1 << 20;
const MAX_FILES: usize = 20_000;
const MAX_DEPTH: usize = 24;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "dist", "build"];

const SCHEMA: &str = "
CREATE TABLE docs(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, kind TEXT NOT NULL);
CREATE TABLE units(
  handle TEXT PRIMARY KEY,
  path TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  start_line INTEGER NOT NULL,
  end_line INTEGER NOT NULL,
  start_byte INTEGER NOT NULL,
  end_byte INTEGER NOT NULL,
  sha256 TEXT NOT NULL
);
CREATE INDEX units_path ON units(path, start_byte);
CREATE INDEX units_name ON units(name);
CREATE TABLE edits(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT NOT NULL,
  before BLOB NOT NULL,
  before_sha TEXT NOT NULL,
  after_sha TEXT NOT NULL,
  handle TEXT NOT NULL,
  at_ms INTEGER NOT NULL,
  undone INTEGER NOT NULL DEFAULT 0
);
";

/// Supported structured document kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocKind {
    Csv,
    Tsv,
    Json,
    Ini,
    Markdown,
}

impl DocKind {
    pub fn from_path(p: &str) -> Option<Self> {
        let ext = p.rsplit_once('.')?.1.to_ascii_lowercase();
        Some(match ext.as_str() {
            "csv" => Self::Csv,
            "tsv" => Self::Tsv,
            "json" => Self::Json,
            "ini" | "cfg" => Self::Ini,
            "md" | "markdown" => Self::Markdown,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Ini => "ini",
            Self::Markdown => "markdown",
        }
    }
}

/// One structural unit inside a document (cell, row, JSON property, INI setting, heading, slide).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocUnit {
    pub handle: String,
    pub path: String,
    pub name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub sha256: String,
}

/// Unit text together with metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocUnitText {
    pub unit: DocUnit,
    pub text: String,
}

/// Summary statistics comparing handle reads vs whole-document reads.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct DocStats {
    pub docs: i64,
    pub units: i64,
    pub total_doc_bytes: i64,
}

/// Edit outcome returned by [`DocTwin::replace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocEditResult {
    pub edit_id: i64,
    pub path: String,
    pub unit: Option<DocUnit>,
}

fn norm_sep(p: &str) -> String {
    p.replace('\\', "/")
}

fn safe_rel(rel: &str) -> Result<PathBuf, EmbError> {
    if rel.is_empty() || rel.len() > 512 || rel.contains('\0') {
        return Err(EmbError("bad_path"));
    }
    let norm = norm_sep(rel);
    let mut pb = PathBuf::new();
    for c in Path::new(&norm).components() {
        match c {
            Component::Normal(s) => pb.push(s),
            _ => return Err(EmbError("bad_path")),
        }
    }
    if pb.as_os_str().is_empty() {
        return Err(EmbError("bad_path"));
    }
    Ok(pb)
}

fn line_starts(src: &[u8]) -> Vec<usize> {
    let mut v = vec![0];
    for (i, &b) in src.iter().enumerate() {
        if b == b'\n' && i + 1 < src.len() {
            v.push(i + 1);
        }
    }
    v
}

fn line_of(starts: &[usize], byte: usize) -> usize {
    match starts.binary_search(&byte) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

/// Finds exact byte spans of each delimited CSV/TSV cell & row while respecting CSV double quotes.
fn scan_delimited(path: &str, src: &[u8], delim: u8) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut row = 1usize;
    while i < src.len() {
        let row_start = i;
        let mut col = 1usize;
        let mut cell_start = i;
        let mut in_quotes = false;
        while i < src.len() {
            let b = src[i];
            if delim == b',' && b == b'"' {
                if in_quotes && i + 1 < src.len() && src[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && b == delim {
                let name = format!("R{row}C{col}");
                let sl = line_of(&starts, cell_start);
                let el = line_of(&starts, i.saturating_sub(1).max(cell_start));
                out.push(DocUnit {
                    handle: format!("{path}:{name}"),
                    path: path.into(),
                    name,
                    kind: "cell".into(),
                    start_line: sl,
                    end_line: el,
                    start_byte: cell_start,
                    end_byte: i,
                    sha256: sha256_hex(&src[cell_start..i]),
                });
                col += 1;
                i += 1;
                cell_start = i;
                continue;
            }
            if !in_quotes && (b == b'\n' || b == b'\r') {
                break;
            }
            i += 1;
        }
        let cell_end = i;
        let cname = format!("R{row}C{col}");
        out.push(DocUnit {
            handle: format!("{path}:{cname}"),
            path: path.into(),
            name: cname,
            kind: "cell".into(),
            start_line: line_of(&starts, cell_start),
            end_line: line_of(&starts, cell_end.saturating_sub(1).max(cell_start)),
            start_byte: cell_start,
            end_byte: cell_end,
            sha256: sha256_hex(&src[cell_start..cell_end]),
        });
        let rname = format!("row:{row}");
        out.push(DocUnit {
            handle: format!("{path}:{rname}"),
            path: path.into(),
            name: rname,
            kind: "row".into(),
            start_line: line_of(&starts, row_start),
            end_line: line_of(&starts, cell_end.saturating_sub(1).max(row_start)),
            start_byte: row_start,
            end_byte: cell_end,
            sha256: sha256_hex(&src[row_start..cell_end]),
        });
        if i < src.len() && src[i] == b'\r' {
            i += 1;
        }
        if i < src.len() && src[i] == b'\n' {
            i += 1;
        }
        row += 1;
    }
    out
}

/// Scans top-level INI/CFG keys preserving `[section]key` handles.
fn scan_ini(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut section = String::new();
    let mut pos = 0usize;
    for chunk in src.split_inclusive(|&b| b == b'\n') {
        let len = chunk.len();
        let line_bytes = if chunk.ends_with(b"\n") {
            let trimmed = chunk.strip_suffix(b"\n").unwrap_or(chunk);
            trimmed.strip_suffix(b"\r").unwrap_or(trimmed)
        } else {
            chunk
        };
        let s = String::from_utf8_lossy(line_bytes);
        let t = s.trim();
        if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
            section = t[1..t.len() - 1].trim().into();
        } else if !t.is_empty() && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((k, _)) = t.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    let base = if section.is_empty() {
                        key.to_string()
                    } else {
                        format!("[{section}]{key}")
                    };
                    let n = seen.entry(base.clone()).or_insert(0);
                    *n += 1;
                    let name = if *n == 1 {
                        base
                    } else {
                        format!("{base}#{n}")
                    };
                    let end = pos + line_bytes.len();
                    let lno = line_of(&starts, pos);
                    out.push(DocUnit {
                        handle: format!("{path}:{name}"),
                        path: path.into(),
                        name,
                        kind: "setting".into(),
                        start_line: lno,
                        end_line: lno,
                        start_byte: pos,
                        end_byte: end,
                        sha256: sha256_hex(&src[pos..end]),
                    });
                }
            }
        }
        pos += len;
    }
    out
}

/// Scans top-level JSON object properties with exact byte spans of `"key": value` entries.
fn scan_json(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() && src[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= src.len() || src[i] != b'{' {
        return out;
    }
    i += 1;
    loop {
        while i < src.len() && (src[i].is_ascii_whitespace() || src[i] == b',') {
            i += 1;
        }
        if i >= src.len() || src[i] == b'}' {
            break;
        }
        if src[i] != b'"' {
            break;
        }
        let prop_start = i;
        i += 1;
        let key_start = i;
        while i < src.len() {
            if src[i] == b'\\' {
                i += 2;
            } else if src[i] == b'"' {
                break;
            } else {
                i += 1;
            }
        }
        let key_end = i;
        if i >= src.len() {
            break;
        }
        let key = String::from_utf8_lossy(&src[key_start..key_end]).into_owned();
        i += 1;
        while i < src.len() && src[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= src.len() || src[i] != b':' {
            break;
        }
        i += 1;
        while i < src.len() && src[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= src.len() {
            break;
        }
        // Parse value span cleanly.
        let mut depth = 0usize;
        let mut in_str = false;
        while i < src.len() {
            let b = src[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => {
                    in_str = true;
                    i += 1;
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
                b',' if depth == 0 => break,
                _ => i += 1,
            }
        }
        let mut prop_end = i;
        while prop_end > prop_start && src[prop_end - 1].is_ascii_whitespace() {
            prop_end -= 1;
        }
        out.push(DocUnit {
            handle: format!("{path}:{key}"),
            path: path.into(),
            name: key,
            kind: "json_key".into(),
            start_line: line_of(&starts, prop_start),
            end_line: line_of(&starts, prop_end.saturating_sub(1).max(prop_start)),
            start_byte: prop_start,
            end_byte: prop_end,
            sha256: sha256_hex(&src[prop_start..prop_end]),
        });
    }
    out
}

/// Scans Markdown sections (`#` headings) and slide frames split by `---`.
fn scan_markdown(path: &str, src: &[u8]) -> Vec<DocUnit> {
    let starts = line_starts(src);
    let mut out = Vec::new();
    let mut lines = Vec::new();
    let mut pos = 0usize;
    for chunk in src.split_inclusive(|&b| b == b'\n') {
        lines.push((pos, pos + chunk.len(), chunk));
        pos += chunk.len();
    }
    // Collect slide boundaries (`---`).
    let mut slide_starts = vec![0usize];
    let mut slide_ends = Vec::new();
    let mut in_fence = false;
    for &(ls, le, raw) in &lines {
        let s = String::from_utf8_lossy(raw);
        let t = s.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && t == "---" && ls > 0 {
            slide_ends.push(ls);
            slide_starts.push(le);
        }
    }
    slide_ends.push(src.len());
    if slide_starts.len() > 1 {
        for (idx, (&sb, &eb)) in slide_starts.iter().zip(slide_ends.iter()).enumerate() {
            if eb > sb {
                let name = format!("slide:{}", idx + 1);
                out.push(DocUnit {
                    handle: format!("{path}:{name}"),
                    path: path.into(),
                    name,
                    kind: "slide".into(),
                    start_line: line_of(&starts, sb),
                    end_line: line_of(&starts, eb.saturating_sub(1).max(sb)),
                    start_byte: sb,
                    end_byte: eb,
                    sha256: sha256_hex(&src[sb..eb]),
                });
            }
        }
    }
    // Collect Markdown heading sections.
    let mut heads: Vec<(usize, String, usize)> = Vec::new();
    in_fence = false;
    for &(ls, _, raw) in &lines {
        let s = String::from_utf8_lossy(raw);
        let t = s.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && t.starts_with('#') {
            let lvl = t.bytes().take_while(|&b| b == b'#').count();
            if lvl <= 6 && t.as_bytes().get(lvl) == Some(&b' ') {
                heads.push((ls, t[lvl + 1..].trim().to_string(), lvl));
            }
        }
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    for i in 0..heads.len() {
        let (sb, ref title, lvl) = heads[i];
        let eb = heads[i + 1..]
            .iter()
            .find(|h| h.2 <= lvl)
            .map_or(src.len(), |h| h.0);
        let base = format!("sec:{title}");
        let n = seen.entry(base.clone()).or_insert(0);
        *n += 1;
        let name = if *n == 1 {
            base
        } else {
            format!("{base}#{n}")
        };
        out.push(DocUnit {
            handle: format!("{path}:{name}"),
            path: path.into(),
            name,
            kind: "section".into(),
            start_line: line_of(&starts, sb),
            end_line: line_of(&starts, eb.saturating_sub(1).max(sb)),
            start_byte: sb,
            end_byte: eb,
            sha256: sha256_hex(&src[sb..eb]),
        });
    }
    out
}

pub fn scan_document(path: &str, src: &[u8], kind: DocKind) -> Vec<DocUnit> {
    match kind {
        DocKind::Csv => scan_delimited(path, src, b','),
        DocKind::Tsv => scan_delimited(path, src, b'\t'),
        DocKind::Json => scan_json(path, src),
        DocKind::Ini => scan_ini(path, src),
        DocKind::Markdown => scan_markdown(path, src),
    }
}

/// Root-confined structural index & atomic editor for spreadsheets, JSON configs, INI files, and slides/docs.
pub struct DocTwin {
    con: Connection,
    root: PathBuf,
}

impl DocTwin {
    /// Opens or creates a document twin database confined to `root` (symlinks refused).
    pub fn open(db_path: impl AsRef<Path>, root: impl AsRef<Path>) -> Result<Self, EmbError> {
        let canon_root = std::fs::canonicalize(root.as_ref()).map_err(|_| EmbError("bad_path"))?;
        if !canon_root.is_dir() {
            return Err(EmbError("bad_path"));
        }
        Ok(Self {
            con: open_db(db_path.as_ref(), KIND, SCHEMA)?,
            root: canon_root,
        })
    }

    /// Creates an in-memory document twin confined to `root`.
    pub fn memory(root: impl AsRef<Path>) -> Result<Self, EmbError> {
        let canon_root = std::fs::canonicalize(root.as_ref()).map_err(|_| EmbError("bad_path"))?;
        if !canon_root.is_dir() {
            return Err(EmbError("bad_path"));
        }
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
            root: canon_root,
        })
    }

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

    fn read_file(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let p = self.resolve(rel)?;
        let m = std::fs::metadata(&p).map_err(|_| EmbError("io"))?;
        if m.len() as usize > MAX_DOC_BYTES {
            return Err(EmbError("file_too_big"));
        }
        std::fs::read(&p).map_err(|_| EmbError("io"))
    }

    fn atomic_write(&self, rel: &str, bytes: &[u8]) -> Result<(), EmbError> {
        let target = self.resolve(rel)?;
        let dir = target.parent().ok_or(EmbError("bad_path"))?;
        let perms = std::fs::metadata(&target)
            .map_err(|_| EmbError("io"))?
            .permissions();
        let tmp = dir.join(format!(".embodb-doc-{}.tmp", random_token()?));
        let res = (|| -> std::io::Result<()> {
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

    /// Walks `root`, skipping symlinks and build dirs, indexing every supported document.
    pub fn index(&self) -> Result<DocStats, EmbError> {
        let mut paths = Vec::new();
        let mut stack = vec![(self.root.clone(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut ents: Vec<_> = rd.filter_map(|e| e.ok()).collect();
            ents.sort_by_key(|e| e.file_name());
            for e in ents {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                let ft = meta.file_type();
                let r = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                if ft.is_dir() {
                    if !name.starts_with('.')
                        && !SKIP_DIRS.contains(&name.as_str())
                        && depth + 1 <= MAX_DEPTH
                    {
                        stack.push((e.path(), r, depth + 1));
                    }
                } else if ft.is_file() && DocKind::from_path(&name).is_some() && paths.len() < MAX_FILES {
                    paths.push(r);
                }
            }
        }
        paths.sort();
        for p in &paths {
            if let Ok(bytes) = self.read_file(p) {
                self.index_one(p, &bytes)?;
            }
        }
        self.stats()
    }

    fn index_one(&self, rel: &str, src: &[u8]) -> Result<(), EmbError> {
        let kind = DocKind::from_path(rel).ok_or(EmbError("unknown_file"))?;
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        tx.execute("DELETE FROM units WHERE path=?1", [rel])
            .map_err(sq)?;
        tx.execute(
            "INSERT OR REPLACE INTO docs(path, sha256, size, kind) VALUES(?1,?2,?3,?4)",
            params![rel, sha256_hex(src), src.len() as i64, kind.as_str()],
        )
        .map_err(sq)?;
        for u in scan_document(rel, src, kind) {
            tx.execute(
                "INSERT OR REPLACE INTO units(handle, path, name, kind, start_line, end_line, start_byte, end_byte, sha256)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    u.handle,
                    u.path,
                    u.name,
                    u.kind,
                    u.start_line as i64,
                    u.end_line as i64,
                    u.start_byte as i64,
                    u.end_byte as i64,
                    u.sha256,
                ],
            )
            .map_err(sq)?;
        }
        tx.commit().map_err(sq)
    }

    fn fresh(&self, rel: &str) -> Result<Vec<u8>, EmbError> {
        let src = self.read_file(rel)?;
        let known: Option<String> = self
            .con
            .query_row("SELECT sha256 FROM docs WHERE path=?1", [rel], |r| r.get(0))
            .optional()
            .map_err(sq)?;
        if known.as_deref() != Some(&sha256_hex(&src)) {
            self.index_one(rel, &src)?;
        }
        Ok(src)
    }

    fn get_unit(&self, handle: &str) -> Result<Option<DocUnit>, EmbError> {
        self.con
            .query_row(
                "SELECT handle, path, name, kind, start_line, end_line, start_byte, end_byte, sha256
                 FROM units WHERE handle=?1",
                [norm_sep(handle)],
                |r| {
                    Ok(DocUnit {
                        handle: r.get(0)?,
                        path: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(3)?,
                        start_line: r.get::<_, i64>(4)? as usize,
                        end_line: r.get::<_, i64>(5)? as usize,
                        start_byte: r.get::<_, i64>(6)? as usize,
                        end_byte: r.get::<_, i64>(7)? as usize,
                        sha256: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(sq)
    }

    /// Outlines all structural handles inside `rel` without returning full document bytes.
    pub fn outline(&self, rel: &str) -> Result<Vec<DocUnit>, EmbError> {
        let rel = norm_sep(safe_rel(rel)?.to_string_lossy().as_ref());
        self.fresh(&rel)?;
        let mut st = self
            .con
            .prepare(
                "SELECT handle, path, name, kind, start_line, end_line, start_byte, end_byte, sha256
                 FROM units WHERE path=?1 ORDER BY start_byte, end_byte",
            )
            .map_err(sq)?;
        let v = st
            .query_map([&rel], |r| {
                Ok(DocUnit {
                    handle: r.get(0)?,
                    path: r.get(1)?,
                    name: r.get(2)?,
                    kind: r.get(3)?,
                    start_line: r.get::<_, i64>(4)? as usize,
                    end_line: r.get::<_, i64>(5)? as usize,
                    start_byte: r.get::<_, i64>(6)? as usize,
                    end_byte: r.get::<_, i64>(7)? as usize,
                    sha256: r.get(8)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Reads the current bytes of a single structural handle after checking freshness.
    pub fn read_handle(&self, handle: &str) -> Result<DocUnitText, EmbError> {
        let u0 = self.get_unit(handle)?.ok_or(EmbError("unknown_handle"))?;
        let src = self.fresh(&u0.path)?;
        let u = self.get_unit(handle)?.ok_or(EmbError("unknown_handle"))?;
        let text = String::from_utf8_lossy(&src[u.start_byte..u.end_byte]).into_owned();
        Ok(DocUnitText { unit: u, text })
    }

    /// Replaces one handle's slice on disk atomically with optimistic concurrency + undo journal.
    pub fn replace(
        &self,
        handle: &str,
        expected_sha256: &str,
        new_text: &str,
    ) -> Result<DocEditResult, EmbError> {
        if new_text.len() > MAX_REPLACEMENT_BYTES || new_text.contains('\0') {
            return Err(EmbError("bad_text"));
        }
        let u0 = self.get_unit(handle)?.ok_or(EmbError("unknown_handle"))?;
        let src = self.fresh(&u0.path)?;
        let u = self.get_unit(handle)?.ok_or(EmbError("unknown_handle"))?;
        if sha256_hex(&src[u.start_byte..u.end_byte]) != expected_sha256 {
            return Err(EmbError("changed_since"));
        }
        let mut out = Vec::with_capacity(src.len() + new_text.len());
        out.extend_from_slice(&src[..u.start_byte]);
        out.extend_from_slice(new_text.as_bytes());
        out.extend_from_slice(&src[u.end_byte..]);
        if out.len() > MAX_DOC_BYTES {
            return Err(EmbError("file_too_big"));
        }
        if self.read_file(&u.path)? != src {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&u.path, &out)?;
        self.con
            .execute(
                "INSERT INTO edits(path, before, before_sha, after_sha, handle, at_ms)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    u.path,
                    src,
                    sha256_hex(&src),
                    sha256_hex(&out),
                    u.handle,
                    now_ms(),
                ],
            )
            .map_err(sq)?;
        let edit_id = self.con.last_insert_rowid();
        self.index_one(&u.path, &out)?;
        Ok(DocEditResult {
            edit_id,
            path: u.path.clone(),
            unit: self.get_unit(handle)?,
        })
    }

    /// Restores exact file bytes from an edit when the file still matches what the edit wrote.
    pub fn undo(&self, edit_id: i64) -> Result<String, EmbError> {
        let row: Option<(String, Vec<u8>, String, i64)> = self
            .con
            .query_row(
                "SELECT path, before, after_sha, undone FROM edits WHERE id=?1",
                [edit_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(sq)?;
        let (path, before, after_sha, undone) = row.ok_or(EmbError("unknown_edit"))?;
        if undone != 0 {
            return Err(EmbError("already_undone"));
        }
        let cur = self.read_file(&path)?;
        if sha256_hex(&cur) != after_sha {
            return Err(EmbError("changed_since"));
        }
        self.atomic_write(&path, &before)?;
        self.con
            .execute("UPDATE edits SET undone=1 WHERE id=?1", [edit_id])
            .map_err(sq)?;
        self.index_one(&path, &before)?;
        Ok(path)
    }

    /// Returns document count, handle count, and total indexed document bytes.
    pub fn stats(&self) -> Result<DocStats, EmbError> {
        let (docs, total_doc_bytes): (i64, i64) = self
            .con
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM docs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sq)?;
        let units: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM units", [], |r| r.get(0))
            .map_err(sq)?;
        Ok(DocStats {
            docs,
            units,
            total_doc_bytes,
        })
    }
}
