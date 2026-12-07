// =============================================================================
// tensor_dedup.rs — how many tensor bytes are identical across model files (RTM-12)
// =============================================================================
//
// Purpose: RTM-12 asks whether loading several models could map identical tensors once.
//          Before building that into the loader, this tool measures the opportunity: it
//          hashes every tensor of every GGUF file given (SHA-256 of the stored bytes) and
//          reports total bytes, unique bytes and which files share tensors. The loader
//          change is only worth building if the shared share is >= 5 % of the catalog.
//
// Usage:   cargo run --release -p nexus-runtime --example tensor_dedup -- [--json] FILE.gguf|DIR ...
//          Directories are searched (depth <= 4) for *.gguf files and for extension-less
//          files that start with the GGUF magic (Ollama blobs).
//
// Inputs:  operator-chosen model files (untrusted content, parsed by nexus-ollama's bounded
//          GGUF reader, which checks every tensor slice against the mapped file).
// Outputs: a text table or JSON on stdout. Files are named by base name only (CWE-200).
//
// Security controls:
//   - CWE-125 / CWE-400: tensor slices come from `GgufFile::tensor_bytes`, which checks
//     offsets against the mapping; memory use is the mapping (OS-paged) plus one hash
//     state; at most 4,096 files.
//   - CWE-22: only paths the operator passes, read-only; directory walk depth-limited and
//     does not follow symlinked directories.
//   - CWE-200: report shows base names, never full paths.
//
// Dependencies: nexus-ollama (GGUF reader), sha2, hex, serde_json — all already in the crate.
// Removal: delete this file (examples are not built into the product).
// =============================================================================

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 4096;

/// Collects *.gguf files under `p` (or `p` itself), depth-limited, no symlinked dirs.
fn collect(p: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_FILES {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return;
    };
    if meta.is_dir() {
        if depth > 4 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(p) else { return };
        let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        v.sort();
        for c in v {
            collect(&c, depth + 1, out);
        }
    } else if meta.is_file() || meta.file_type().is_symlink() {
        let named = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gguf"));
        // Ollama stores GGUF files as extension-less `sha256-...` blobs: sniff the 4-byte magic.
        if named || has_gguf_magic(p) {
            out.push(p.to_path_buf());
        }
    }
}

/// True when the file starts with the GGUF magic. Reads 4 bytes only.
fn has_gguf_magic(p: &Path) -> bool {
    use std::io::Read;
    let mut m = [0u8; 4];
    std::fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut m))
        .is_ok()
        && &m == b"GGUF"
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let mut files = Vec::new();
    for a in args.iter().filter(|a| !a.starts_with("--")) {
        collect(Path::new(a), 0, &mut files);
    }
    if files.is_empty() {
        eprintln!("usage: tensor_dedup [--json] FILE.gguf|DIR ...");
        std::process::exit(2);
    }
    // hash -> (bytes, list of (file index, tensor name))
    let mut by_hash: HashMap<[u8; 32], (u64, Vec<(usize, String)>)> = HashMap::new();
    let mut names = Vec::new();
    let mut per_file_bytes = Vec::new();
    for (fi, f) in files.iter().enumerate() {
        let base = f
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let g = match nexus_ollama::gguf::GgufFile::open(f) {
            Ok(g) => g,
            Err(_) => {
                eprintln!("skip {base}: not a readable GGUF file");
                names.push(base);
                per_file_bytes.push(0);
                continue;
            }
        };
        let mut total = 0u64;
        for t in &g.tensors {
            let Ok(b) = g.tensor_bytes(t) else { continue };
            let h: [u8; 32] = Sha256::digest(b).into();
            total += b.len() as u64;
            let e = by_hash.entry(h).or_insert((b.len() as u64, Vec::new()));
            e.1.push((fi, t.name.clone()));
        }
        eprintln!(
            "hashed {base}: {} tensors, {:.1} MiB",
            g.tensors.len(),
            total as f64 / 1048576.0
        );
        names.push(base);
        per_file_bytes.push(total);
    }
    let total: u64 = per_file_bytes.iter().sum();
    let unique: u64 = by_hash.values().map(|(b, _)| *b).sum();
    // Bytes saved per file pair (only tensors shared across different files count).
    let mut pairs: BTreeMap<(usize, usize), (u64, u64)> = BTreeMap::new();
    let mut cross_saved = 0u64;
    let mut within_saved = 0u64;
    for (bytes, users) in by_hash.values() {
        if users.len() < 2 {
            continue;
        }
        let mut fs: Vec<usize> = users.iter().map(|u| u.0).collect();
        fs.sort_unstable();
        fs.dedup();
        let copies = users.len() as u64 - 1;
        if fs.len() > 1 {
            cross_saved += bytes * (fs.len() as u64 - 1);
            within_saved += bytes * (copies - (fs.len() as u64 - 1));
            for i in 0..fs.len() {
                for j in i + 1..fs.len() {
                    let e = pairs.entry((fs[i], fs[j])).or_insert((0, 0));
                    e.0 += bytes;
                    e.1 += 1;
                }
            }
        } else {
            within_saved += bytes * copies;
        }
    }
    let pct = |x: u64| {
        if total > 0 {
            100.0 * x as f64 / total as f64
        } else {
            0.0
        }
    };
    if json {
        let pair_rows: Vec<_> = pairs
            .iter()
            .map(|((a, b), (bytes, n))| {
                serde_json::json!({"a": names[*a], "b": names[*b], "shared_bytes": bytes, "shared_tensors": n,
                    "share_of_smaller": *bytes as f64 / per_file_bytes[*a].min(per_file_bytes[*b]).max(1) as f64})
            })
            .collect();
        let report = serde_json::json!({
            "files": names.iter().zip(&per_file_bytes).map(|(n, b)| serde_json::json!({"file": n, "tensor_bytes": b})).collect::<Vec<_>>(),
            "total_bytes": total, "unique_bytes": unique,
            "dedup_saved_bytes": total - unique, "dedup_saved_pct": (pct(total - unique) * 100.0).round() / 100.0,
            "cross_file_saved_bytes": cross_saved, "within_file_saved_bytes": within_saved,
            "pairs": pair_rows,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "{} files, {:.1} MiB tensor bytes, {:.1} MiB unique",
            names.len(),
            total as f64 / 1048576.0,
            unique as f64 / 1048576.0
        );
        println!(
            "dedup would save {:.1} MiB ({:.2} %): {:.1} MiB across files, {:.1} MiB inside files",
            (total - unique) as f64 / 1048576.0,
            pct(total - unique),
            cross_saved as f64 / 1048576.0,
            within_saved as f64 / 1048576.0
        );
        for ((a, b), (bytes, n)) in &pairs {
            println!(
                "  {} <-> {}: {} tensors, {:.1} MiB",
                names[*a],
                names[*b],
                n,
                *bytes as f64 / 1048576.0
            );
        }
    }
}
