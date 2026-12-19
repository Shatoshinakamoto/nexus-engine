//! @security NIST SP 800-53 AC-3 / SI-10 / SC-5, OWASP ASVS L2 V5.1 / V12.3, CWE-22, CWE-59, CWE-400.
//! Sweep sources: turn stored data into [`SweepSlice`]s so a sweep can run over it directly.
//!
//! # Purpose
//! Roadmap `docs/roadmap/SWEEP-MODES-ROADMAP.md`:
//! - **SWP-15**: sweep an ingested document (the `documents.rs` index, chunk by chunk) or the `.nxdataset`
//!   ledger rows, instead of making the caller paste the text again.
//! - **SWP-16**: sweep a codebase folder, one slice per top-level definition (function, class, ...) or file
//!   piece, with ids `path:line` so an answer cites the exact place.
//!
//! # Inputs, outputs, trust boundaries
//! - The document index and the ledger are runtime state (already validated when stored); their text is still
//!   untrusted model input, so the sweep's prompt marks it as data (OWASP LLM01) and the content gate runs on it
//!   in the server route.
//! - A folder is a **trust boundary**: the caller names it, so every path is confined to the canonical root
//!   (CWE-22), symbolic links are never followed (CWE-59), and only regular text files with an allow-listed
//!   extension are read, each and all of them size-capped before reading (CWE-400). The server only accepts
//!   folders under roots the operator lists in `NEXUS_SWEEP_ROOTS` (deny by default, NIST AC-3).
//! - Output: slices bounded by the sweep executor's caps ([`MAX_SLICES`], [`MAX_SLICE_BYTES`],
//!   [`MAX_TOTAL_BYTES`]) and a [`FolderReport`] of what was skipped and why (no absolute paths, CWE-200).
//!
//! # Dependencies
//! Standard library only.

use crate::documents::DocumentIndex;
use crate::error::{Result, RuntimeError};
use crate::fourth_mode::NxDatasetRow;
use crate::sweep_exec::{
    SweepSlice, MAX_SLICES, MAX_SLICE_BYTES, MAX_SLICE_ID_BYTES, MAX_TOTAL_BYTES,
};
use serde::Serialize;
use std::path::{Component, Path, PathBuf};

/// Largest single source file read for a folder sweep (CWE-400).
pub const MAX_FOLDER_FILE_BYTES: u64 = 512 * 1024;
/// Most files read for one folder sweep (CWE-400).
pub const MAX_FOLDER_FILES: usize = 2000;
/// Most directory entries looked at for one folder sweep (bounds the walk itself, CWE-400).
pub const MAX_FOLDER_ENTRIES: usize = 50_000;
/// Deepest folder level walked.
pub const MAX_FOLDER_DEPTH: usize = 24;
/// Environment variable listing the roots the server may sweep (OS path-list separator).
pub const ENV_SWEEP_ROOTS: &str = "NEXUS_SWEEP_ROOTS";

/// File extensions read as source text (allow-list, CWE-434 style: anything else is skipped).
const TEXT_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "java", "kt", "c", "h", "cc", "cpp",
    "hpp", "cs", "rb", "php", "swift", "scala", "sh", "bash", "ps1", "sql", "md", "txt", "toml",
    "yaml", "yml", "json", "html", "css", "lua", "zig", "dart", "r", "jl", "ex", "exs", "hs", "ml",
    "vue", "svelte",
];

/// Folder names never walked (build output, dependencies, VCS data): large and not the user's own code.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".cache",
    "vendor",
];

/// Line starts that open a new top-level definition (language-agnostic heuristic for SWP-16 slicing).
const DEF_STARTS: &[&str] = &[
    "fn ",
    "pub fn ",
    "pub(crate) fn ",
    "async fn ",
    "pub async fn ",
    "impl ",
    "impl<",
    "struct ",
    "pub struct ",
    "enum ",
    "pub enum ",
    "trait ",
    "pub trait ",
    "mod ",
    "pub mod ",
    "def ",
    "async def ",
    "class ",
    "function ",
    "export function ",
    "export default function ",
    "export class ",
    "export const ",
    "export async function ",
    "func ",
    "interface ",
    "export interface ",
    "type ",
    "export type ",
    "## ",
    "# ",
];

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Keeps printable characters of an id and cuts it to [`MAX_SLICE_ID_BYTES`] on a char boundary.
fn clean_id(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_SLICE_ID_BYTES {
            break;
        }
        out.push(c);
    }
    if out.is_empty() {
        out.push('?');
    }
    out
}

/// Cuts `text` to at most `max` bytes on a char boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// SWP-15: slices from one ingested document, one per stored chunk; ids `name#chunk`.
///
/// # Errors
/// `InvalidInput` when the document id is unknown or the document has no chunks.
///
/// # Security
/// Read-only view of the index; the chunk caps of `documents.rs` already bound the size (CWE-400), and the
/// executor validates the slices again before use.
pub fn slices_from_document(index: &DocumentIndex, doc_id: &str) -> Result<Vec<SweepSlice>> {
    let chunks = index.chunks_of(doc_id);
    if chunks.is_empty() {
        return Err(bad("no ingested document with that id (or it has no text)"));
    }
    Ok(chunks
        .into_iter()
        .take(MAX_SLICES)
        .map(|c| SweepSlice {
            id: clean_id(&format!("{}#{}", c.name, c.chunk)),
            text: cut(&c.text, MAX_SLICE_BYTES).to_string(),
        })
        .collect())
}

/// SWP-15: slices from `.nxdataset` ledger rows, one per row (id = row id). `domain` keeps only rows carrying that
/// domain tag. The slice text is the row's tags and verified solution (the negative example is left out: it is
/// a known-wrong answer and would only mislead the sweep).
///
/// # Errors
/// `InvalidInput` when no row matches.
pub fn slices_from_dataset<'a>(
    rows: impl IntoIterator<Item = &'a NxDatasetRow>,
    domain: Option<&str>,
) -> Result<Vec<SweepSlice>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for r in rows {
        if let Some(d) = domain {
            if !r.domain_tags.iter().any(|t| t == d) {
                continue;
            }
        }
        let text = format!(
            "[{}] {}",
            r.domain_tags.join(", "),
            r.verified_solution_dpo_positive
        );
        let text = cut(&text, MAX_SLICE_BYTES).to_string();
        // SECURITY: stop at the executor's caps instead of failing late (CWE-400).
        if out.len() >= MAX_SLICES || total + text.len() > MAX_TOTAL_BYTES {
            break;
        }
        total += text.len();
        out.push(SweepSlice {
            id: clean_id(&r.row_id),
            text,
        });
    }
    if out.is_empty() {
        return Err(bad("no .nxdataset rows match"));
    }
    Ok(out)
}

/// Options for [`slices_from_folder`].
#[derive(Debug, Clone)]
pub struct FolderSliceOptions {
    /// Largest slice in characters (200..=16000).
    pub max_chars: usize,
    /// Also read files whose extension is not in the allow-list (still text-checked). Off by default.
    pub any_extension: bool,
}

impl Default for FolderSliceOptions {
    fn default() -> Self {
        Self {
            max_chars: 1500,
            any_extension: false,
        }
    }
}

/// What a folder walk read and skipped (relative paths only, CWE-200).
#[derive(Debug, Clone, Default, Serialize)]
pub struct FolderReport {
    /// Files read into slices.
    pub files_read: usize,
    /// Files skipped by extension.
    pub skipped_extension: usize,
    /// Files skipped because they were too large.
    pub skipped_large: usize,
    /// Files skipped because they were not UTF-8 text.
    pub skipped_binary: usize,
    /// Symbolic links skipped (never followed, CWE-59).
    pub skipped_links: usize,
    /// True when a cap (files, entries, slices, bytes) stopped the walk early.
    pub truncated: bool,
}

/// Lexically checks a relative path: no root, no prefix, no `..` (CWE-22). Returns it with `/` separators.
///
/// # Errors
/// `InvalidInput` naming the problem.
pub fn safe_relative(rel: &str) -> Result<PathBuf> {
    if rel.len() > 1024 || rel.contains('\0') {
        return Err(bad("folder path is too long or holds a NUL"));
    }
    let p = Path::new(rel);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            // SECURITY: `..`, a root or a drive prefix could leave the approved root (CWE-22).
            _ => {
                return Err(bad(
                    "folder path must stay inside the approved root (no '..' or absolute parts)",
                ))
            }
        }
    }
    Ok(out)
}

/// The roots the server may sweep: `NEXUS_SWEEP_ROOTS` (OS path-list), each canonicalised; empty = none allowed.
pub fn approved_roots_from_env() -> Vec<PathBuf> {
    std::env::var_os(ENV_SWEEP_ROOTS)
        .map(|v| {
            std::env::split_paths(&v)
                .filter_map(|p| p.canonicalize().ok())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default()
}

/// Resolves `"<root name>/<relative path>"` against approved roots, where `<root name>` is the last component of
/// an approved root. The result is canonical and inside that root.
///
/// # Errors
/// `InvalidInput` when no roots are approved, the root name is unknown, the path escapes, or it is not a folder.
///
/// # Security
/// Deny by default (NIST AC-3): nothing can be swept until the operator lists roots. Lexical check first, then a
/// canonical prefix check after resolving, so a symbolic link inside the root cannot point outside (CWE-22/59).
pub fn resolve_folder(roots: &[PathBuf], spec: &str) -> Result<PathBuf> {
    if roots.is_empty() {
        return Err(bad(format!(
            "folder sweeps are off: no folders are approved (set {ENV_SWEEP_ROOTS})"
        )));
    }
    let spec = spec.trim().trim_start_matches('/');
    let (name, rest) = spec.split_once('/').unwrap_or((spec, ""));
    let root = roots
        .iter()
        .find(|r| r.file_name().and_then(|n| n.to_str()) == Some(name))
        .ok_or_else(|| bad("that folder is not under an approved root"))?;
    let rel = safe_relative(rest)?;
    let full = root
        .join(rel)
        .canonicalize()
        .map_err(|_| bad("folder not found"))?;
    if !full.starts_with(root) || !full.is_dir() {
        return Err(bad("that folder is not under an approved root"));
    }
    Ok(full)
}

/// SWP-16: walks `root` and returns slices per top-level definition, ids `relative/path:line`.
///
/// Files are visited in sorted order so the same folder always gives the same slices (and the same corpus
/// digest, so incremental states stay valid). A definition longer than `max_chars` is split into pieces that
/// each keep the starting line in their id.
///
/// # Errors
/// `InvalidInput` when the root is not a folder, `max_chars` is out of range, or nothing readable was found.
///
/// # Security
/// CWE-22/CWE-59: links are never followed (`symlink_metadata`), every entry is checked to stay under the
/// canonical root; CWE-400: file, entry, depth, slice and byte caps decided before reading.
pub fn slices_from_folder(
    root: &Path,
    opts: &FolderSliceOptions,
) -> Result<(Vec<SweepSlice>, FolderReport)> {
    if !(200..=16_000).contains(&opts.max_chars) {
        return Err(bad("max_chars must be 200..=16000"));
    }
    let root = root.canonicalize().map_err(|_| bad("folder not found"))?;
    if !root.is_dir() {
        return Err(bad("not a folder"));
    }
    let mut files = Vec::new();
    let mut report = FolderReport::default();
    let mut entries = 0usize;
    // Iterative walk (no recursion limit surprises), depth-bounded.
    let mut stack = vec![(root.clone(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        names.sort_by_key(|e| e.file_name());
        for e in names {
            entries += 1;
            if entries > MAX_FOLDER_ENTRIES {
                report.truncated = true;
                break;
            }
            let path = e.path();
            // SECURITY: symlink_metadata never follows a link (CWE-59).
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                report.skipped_links += 1;
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if depth + 1 <= MAX_FOLDER_DEPTH
                    && !SKIP_DIRS.contains(&name.as_str())
                    && !name.starts_with('.')
                {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|x| x.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !opts.any_extension && !TEXT_EXTENSIONS.contains(&ext.as_str()) {
                report.skipped_extension += 1;
                continue;
            }
            if meta.len() > MAX_FOLDER_FILE_BYTES {
                report.skipped_large += 1;
                continue;
            }
            files.push((path, meta.len()));
            if files.len() >= MAX_FOLDER_FILES {
                report.truncated = true;
                break;
            }
        }
        if report.truncated {
            break;
        }
    }
    files.sort();
    let mut slices = Vec::new();
    let mut total = 0usize;
    'files: for (path, _) in files {
        // SECURITY: re-check containment right before reading (defence in depth against a swapped entry).
        if !path.starts_with(&root) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() as u64 > MAX_FOLDER_FILE_BYTES {
            report.skipped_large += 1;
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            report.skipped_binary += 1;
            continue;
        };
        if text.contains('\0') {
            report.skipped_binary += 1;
            continue;
        }
        report.files_read += 1;
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        for (line, piece) in split_definitions(&text, opts.max_chars) {
            if piece.trim().is_empty() {
                continue;
            }
            if slices.len() >= MAX_SLICES || total + piece.len() > MAX_TOTAL_BYTES {
                report.truncated = true;
                break 'files;
            }
            total += piece.len();
            slices.push(SweepSlice {
                id: clean_id(&format!("{rel}:{line}")),
                text: piece,
            });
        }
    }
    if slices.is_empty() {
        return Err(bad("no readable source text in that folder"));
    }
    Ok((slices, report))
}

/// Splits source text at top-level definitions (lines with no indent that start like [`DEF_STARTS`]), then cuts
/// units longer than `max_chars` at line ends. Returns `(1-based start line, text)`.
pub fn split_definitions(text: &str, max_chars: usize) -> Vec<(usize, String)> {
    let mut units: Vec<(usize, String)> = Vec::new();
    let mut cur = String::new();
    let mut cur_line = 1usize;
    for (i, line) in text.lines().enumerate() {
        let no_indent = !line.starts_with([' ', '\t']);
        let starts_def = no_indent && DEF_STARTS.iter().any(|d| line.starts_with(d));
        if starts_def && !cur.trim().is_empty() {
            units.push((cur_line, std::mem::take(&mut cur)));
            cur_line = i + 1;
        } else if cur.is_empty() {
            cur_line = i + 1;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        units.push((cur_line, cur));
    }
    // Cut long units at line ends; a single over-long line is cut on a char boundary.
    let mut out = Vec::new();
    for (start, unit) in units {
        if unit.chars().count() <= max_chars {
            out.push((start, unit));
            continue;
        }
        let mut piece = String::new();
        let mut piece_line = start;
        for (k, line) in unit.lines().enumerate() {
            let l = format!("{line}\n");
            if !piece.is_empty() && piece.chars().count() + l.chars().count() > max_chars {
                out.push((piece_line, std::mem::take(&mut piece)));
                piece_line = start + k;
            }
            if l.chars().count() > max_chars {
                let c: String = l.chars().take(max_chars).collect();
                out.push((start + k, c));
                piece_line = start + k + 1;
                continue;
            }
            piece.push_str(&l);
        }
        if !piece.trim().is_empty() {
            out.push((piece_line, piece));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-sweep-src-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn definitions_split_with_line_ids() {
        let src = "use x;\n\nfn a() {\n    1\n}\n\npub fn b() {\n    2\n}\n";
        let parts = split_definitions(src, 1500);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[1].0, 3);
        assert!(parts[1].1.starts_with("fn a()"));
        assert_eq!(parts[2].0, 7);
    }

    #[test]
    fn long_units_are_cut_and_keep_their_line() {
        let body: String = (0..100).map(|i| format!("    let v{i} = {i};\n")).collect();
        let src = format!("fn big() {{\n{body}}}\n");
        let parts = split_definitions(&src, 300);
        assert!(parts.len() > 3);
        assert!(parts.iter().all(|(_, t)| t.chars().count() <= 300));
        assert_eq!(parts[0].0, 1);
        assert!(parts[1].0 > 1);
    }

    #[test]
    fn folder_sweep_reads_code_and_skips_links_and_binaries() {
        let d = tmpdir("walk");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("node_modules/x")).unwrap();
        std::fs::write(d.join("src/lib.rs"), "fn alpha() {}\n\nfn beta() {}\n").unwrap();
        std::fs::write(d.join("node_modules/x/i.js"), "function skip() {}\n").unwrap();
        std::fs::write(d.join("blob.bin"), [0u8, 1, 2]).unwrap();
        std::fs::write(d.join("nul.txt"), b"a\0b").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", d.join("escape")).unwrap();
        let (slices, rep) = slices_from_folder(&d, &FolderSliceOptions::default()).unwrap();
        let ids: Vec<_> = slices.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["src/lib.rs:1", "src/lib.rs:3"]);
        assert_eq!(rep.skipped_extension, 1);
        assert_eq!(rep.skipped_binary, 1);
        #[cfg(unix)]
        assert_eq!(rep.skipped_links, 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn folder_specs_cannot_escape_the_root() {
        let d = tmpdir("roots");
        std::fs::create_dir_all(d.join("proj/sub")).unwrap();
        let root = d.join("proj").canonicalize().unwrap();
        let roots = vec![root.clone()];
        assert_eq!(
            resolve_folder(&roots, "proj/sub").unwrap(),
            root.join("sub")
        );
        assert_eq!(resolve_folder(&roots, "proj").unwrap(), root);
        assert!(resolve_folder(&roots, "proj/../").is_err());
        assert!(resolve_folder(&roots, "proj/../../etc").is_err());
        assert!(resolve_folder(&roots, "other/x").is_err());
        assert!(resolve_folder(&[], "proj").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/", root.join("out")).unwrap();
            assert!(resolve_folder(&roots, "proj/out/etc").is_err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dataset_rows_become_slices_and_filter_by_domain() {
        let row = |id: &str, tag: &str, sol: &str| NxDatasetRow {
            row_id: id.into(),
            domain_tags: vec![tag.into()],
            problem_ast_hash: "h".into(),
            failed_attempt_dpo_negative: Some("wrong".into()),
            verified_solution_dpo_positive: sol.into(),
            verifier_proof_hash: "p".into(),
            origin_trust: crate::fourth_mode::OriginTrustClass::ExternalSource,
            surprise_score: 0.0,
            spdx_license: "MIT".into(),
            merkle_lineage_hash: "m".into(),
            origin_peer_pubkey: "k".into(),
        };
        let rows = vec![
            row("r1", "rust", "use Vec::with_capacity"),
            row("r2", "sql", "use parameters"),
        ];
        let all = slices_from_dataset(&rows, None).unwrap();
        assert_eq!(all.len(), 2);
        assert!(!all[0].text.contains("wrong"));
        let sql = slices_from_dataset(&rows, Some("sql")).unwrap();
        assert_eq!(sql.len(), 1);
        assert_eq!(sql[0].id, "r2");
        assert!(slices_from_dataset(&rows, Some("go")).is_err());
    }

    #[test]
    fn document_chunks_become_slices() {
        let mut idx = DocumentIndex::default();
        let text = "The keeper paints the door violet every spring. ".repeat(40);
        let out = idx.ingest("notes.txt", text.as_bytes(), false).unwrap();
        let doc_id = idx.list()[0].doc_id.clone();
        let _ = out;
        let s = slices_from_document(&idx, &doc_id).unwrap();
        assert!(!s.is_empty());
        assert!(s[0].id.starts_with("notes.txt#"));
        assert!(slices_from_document(&idx, "nope").is_err());
    }
}
