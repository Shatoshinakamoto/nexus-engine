//! File: claude-rust/core/src/model_intake.rs
//!
//! Purpose: turns files and folders the person dropped on the window, or chose in the native "Browse files" /
//! "Browse folder" dialogs, into the model list the Model Workshop's Convert, Merge and Fuse pages add
//! (owner request 2026-11-30: drag and drop of files AND folders, folders added recursively, plus Browse buttons).
//! Inputs: absolute paths from the operating system's drag-and-drop event or file dialog. They are produced by the
//!         OS, not typed by the page, but are still treated as untrusted: a dropped item can be a link, a device,
//!         a huge folder tree or a file of the wrong type.
//! Outputs: `{ ok, models: LocalModel[], skipped: {name, reason}[], truncated }` (the same model shape as
//!          `models.scan`, so the pages treat a dropped model exactly like a detected one).
//! Security:
//!  - Allow-listed model types only: the extensions of `models::format_of` (.gguf, .safetensors and its
//!    .safetensors.index.json, .nxm, .nexus, .dbrt, .onnx, .pt/.pth/pytorch_model*.bin, .npy/.npz) and Ollama blobs
//!    (`sha256-<64 hex>`) that start with the GGUF magic. Everything else is skipped with a reason (CWE-434,
//!    deny by default).
//!  - No symlink escapes (CWE-59, CWE-61): a dropped item that is itself a link is refused; inside a dropped folder
//!    linked folders are never entered and a linked file counts only when its real path stays inside that folder
//!    (the walk is `models::scan_models`, which already enforces this).
//!  - Only absolute, control-character-free paths; `..` segments are removed lexically before use (CWE-22).
//!  - Bounded work (CWE-400): at most 64 dropped items, the scan limits per folder (depth 6, 20,000 entries,
//!    10 s), and at most 512 models returned.
//!  - Nothing is copied, moved, opened for writing or executed; the runtime re-validates every path it is given
//!    (`fuse_native::validate_model_path`, `validate_convert_source`) before a job reads it (defence in depth).
//! Dependencies: std, serde_json, crate::models (walker, format allow-list, Ollama naming).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};

use crate::fsutil::lexical_normalize;
use crate::js::{js_round, number_value, utf16_prefix};
use crate::models::{
    collapse_safetensors_shards, format_of, has_gguf_magic, is_ollama_blob_name, scan_models,
    ScanLimits,
};

/// Most items one drop or one dialog may hand in.
pub const MAX_INTAKE_ITEMS: usize = 64;
/// Most models one intake returns.
pub const MAX_INTAKE_MODELS: usize = 512;
/// Smallest file that can be a model (the scan uses the same floor).
const MIN_MODEL_BYTES: u64 = 1024;

/// The allowed model types, as shown to the person when something is skipped.
pub const ALLOWED_TYPES: &str =
    ".gguf, .safetensors, .safetensors.index.json, .nxm, .nexus, .dbrt, .onnx, .pt, .pth, pytorch_model*.bin, .npy, .npz, Ollama blobs";

fn shown(p: &Path) -> String {
    // The last two path parts are enough to recognise an item without echoing a whole private path.
    let parts: Vec<String> = p
        .components()
        .rev()
        .take(2)
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let joined = parts.into_iter().rev().collect::<Vec<_>>().join("/");
    utf16_prefix(&crate::errors::clean_text(&joined, 200), 200)
}

fn skip(skipped: &mut Vec<Value>, p: &Path, reason: &str) {
    if skipped.len() < 200 {
        skipped.push(json!({ "name": shown(p), "reason": reason }));
    }
}

/// One dropped or chosen file, checked: regular file (not a link), allow-listed type, at least 1 KiB.
fn single_file(path: &Path, meta: &fs::Metadata) -> Result<Value, &'static str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("The file name is not valid text.")?;
    let format = match format_of(name) {
        Some(f) => f,
        // SECURITY: an extensionless file is accepted only as an Ollama blob that really is GGUF (CWE-434).
        None if is_ollama_blob_name(name) && has_gguf_magic(path) => "gguf",
        None => return Err("Not a model file type."),
    };
    if meta.len() < MIN_MODEL_BYTES {
        return Err("Too small to be a model.");
    }
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| js_round(d.as_secs_f64() * 1000.0));
    let root = path.parent().unwrap_or(path);
    Ok(json!({
        "name": name,
        "path": path.to_string_lossy(),
        "root": root.to_string_lossy(),
        "format": format,
        "sizeBytes": number_value(meta.len() as f64),
        "modifiedAt": modified.map(number_value).unwrap_or(Value::Null),
    }))
}

/// Validates dropped or chosen items and collects the models they hold (blocking: run on the blocking pool).
/// @param items absolute paths from the OS (drag and drop, file dialog); at most [`MAX_INTAKE_ITEMS`] are used.
/// @param home the person's home folder (the scan needs it for `~/` roots; dropped paths never use `~`).
/// @param limits per-folder scan limits.
/// @returns `{ ok: true, models, skipped, truncated }`; never fails as a whole, every refusal is a `skipped` row.
pub fn intake_paths(items: &[PathBuf], home: &Path, limits: ScanLimits) -> Value {
    let mut models: Vec<(f64, Value)> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut truncated = items.len() > MAX_INTAKE_ITEMS;
    for raw in items.iter().take(MAX_INTAKE_ITEMS) {
        let text = raw.to_string_lossy();
        // SECURITY: absolute paths without control characters only (CWE-22, CWE-20).
        if !raw.is_absolute() || text.chars().any(|c| (c as u32) < 0x20) || text.len() > 4096 {
            skip(&mut skipped, raw, "Not a usable absolute path.");
            continue;
        }
        let path = lexical_normalize(raw);
        // SECURITY: symlink_metadata does not follow a final link, so a dropped link is seen as a link (CWE-59).
        let Ok(meta) = fs::symlink_metadata(&path) else {
            skip(&mut skipped, &path, "Not found.");
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            skip(&mut skipped, &path, "Links are not followed; drop the real file or folder.");
            continue;
        }
        if ft.is_dir() {
            // Folders are added recursively through the same walker as models.scan (no linked folders, linked
            // files only inside the folder, bounded depth, entries and time).
            let roots = Value::Array(vec![Value::String(path.to_string_lossy().into_owned())]);
            match scan_models(Some(&roots), &[], limits, home) {
                Ok(found) => {
                    if found.get("truncated").and_then(Value::as_bool) == Some(true) {
                        truncated = true;
                    }
                    let list = found.get("models").and_then(Value::as_array).cloned().unwrap_or_default();
                    if list.is_empty() {
                        skip(&mut skipped, &path, "No model files in this folder.");
                    }
                    for m in list {
                        let key = m.get("path").and_then(Value::as_str).unwrap_or("").to_string();
                        if seen.insert(key) {
                            let when = m.get("modifiedAt").and_then(Value::as_f64).unwrap_or(0.0);
                            models.push((when, m));
                        }
                    }
                }
                Err(_) => skip(&mut skipped, &path, "The folder could not be read."),
            }
            continue;
        }
        if !ft.is_file() {
            skip(&mut skipped, &path, "Not a regular file.");
            continue;
        }
        match single_file(&path, &meta) {
            Ok(m) => {
                if seen.insert(path.to_string_lossy().into_owned()) {
                    let when = m.get("modifiedAt").and_then(Value::as_f64).unwrap_or(0.0);
                    models.push((when, m));
                }
            }
            Err(reason) => skip(&mut skipped, &path, reason),
        }
    }
    collapse_safetensors_shards(&mut models);
    if models.len() > MAX_INTAKE_MODELS {
        models.truncate(MAX_INTAKE_MODELS);
        truncated = true;
    }
    json!({
        "ok": true,
        "models": models.into_iter().map(|(_, m)| m).collect::<Vec<_>>(),
        "skipped": skipped,
        "truncated": truncated,
        "allowedTypes": ALLOWED_TYPES,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A temporary folder removed when the test ends (no extra dev-dependency).
    struct Tmp(PathBuf);
    impl Tmp {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tempdir() -> Tmp {
        let d = std::env::temp_dir().join(format!("nexus-intake-{}-{}", std::process::id(), crate::rng::random_hex(8).unwrap()));
        fs::create_dir_all(&d).unwrap();
        Tmp(fs::canonicalize(d).unwrap())
    }

    fn limits() -> ScanLimits {
        ScanLimits { max_depth: 6, max_entries: 1000, timeout: Duration::from_secs(5) }
    }

    fn write(p: &Path, bytes: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn names(v: &Value) -> Vec<String> {
        let mut n: Vec<String> = v["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["path"].as_str().unwrap().rsplit(['/', '\\']).next().unwrap().to_string())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn files_and_folders_are_added_recursively_with_allow_listed_types_only() {
        let dir = tempdir();
        let big = vec![0u8; 2048];
        let mut gguf = b"GGUF".to_vec();
        gguf.extend_from_slice(&big);
        write(&dir.path().join("a/b/c/model.gguf"), &gguf);
        write(&dir.path().join("a/notes.txt"), &big);
        write(&dir.path().join("a/w.safetensors"), &big);
        write(&dir.path().join("single.gguf"), &gguf);
        write(&dir.path().join("evil.exe"), &big);
        write(&dir.path().join("tiny.gguf"), b"GGUF");
        let items = vec![
            dir.path().join("a"),
            dir.path().join("single.gguf"),
            dir.path().join("evil.exe"),
            dir.path().join("tiny.gguf"),
            dir.path().join("missing.gguf"),
            PathBuf::from("relative/model.gguf"),
        ];
        let r = intake_paths(&items, dir.path(), limits());
        assert_eq!(names(&r), ["model.gguf", "single.gguf", "w.safetensors"]);
        let reasons: Vec<&str> = r["skipped"].as_array().unwrap().iter().map(|s| s["reason"].as_str().unwrap()).collect();
        assert!(reasons.contains(&"Not a model file type."), "{reasons:?}");
        assert!(reasons.contains(&"Too small to be a model."));
        assert!(reasons.contains(&"Not found."));
        assert!(reasons.contains(&"Not a usable absolute path."));
        // A dropped item is never listed twice.
        let again = intake_paths(&[dir.path().join("single.gguf"), dir.path().join("single.gguf")], dir.path(), limits());
        assert_eq!(names(&again), ["single.gguf"]);
    }

    #[test]
    fn ollama_blobs_need_the_gguf_magic_and_get_their_manifest_names() {
        let dir = tempdir();
        let models = dir.path().join("ollama/models");
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        let mut gguf = b"GGUF".to_vec();
        gguf.extend_from_slice(&[0u8; 4096]);
        write(&models.join(format!("blobs/sha256-{hex_a}")), &gguf);
        write(&models.join(format!("blobs/sha256-{hex_b}")), &[b'{'; 4096]);
        let manifest = json!({ "layers": [
            { "mediaType": "application/vnd.ollama.image.model", "digest": format!("sha256:{hex_a}") },
            { "mediaType": "application/vnd.ollama.image.template", "digest": format!("sha256:{hex_b}") },
        ]});
        write(&models.join("manifests/registry.ollama.ai/library/qwen2.5/0.5b"), manifest.to_string().as_bytes());
        let r = intake_paths(&[models.clone()], dir.path(), limits());
        let list = r["models"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{r}");
        assert_eq!(list[0]["format"], "gguf");
        assert_eq!(list[0]["name"], "ollama · qwen2.5:0.5b");
        assert_eq!(list[0]["ollamaRole"], "model");
        // The text blob is not GGUF, so dropping it alone is refused.
        let r = intake_paths(&[models.join(format!("blobs/sha256-{hex_b}"))], dir.path(), limits());
        assert_eq!(r["models"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn sharded_safetensors_show_as_one_model() {
        let dir = tempdir();
        let big = vec![0u8; 2048];
        write(&dir.path().join("m/model.safetensors.index.json"), &big);
        write(&dir.path().join("m/model-00001-of-00002.safetensors"), &big);
        write(&dir.path().join("m/model-00002-of-00002.safetensors"), &big);
        write(&dir.path().join("other/model-00001-of-00002.safetensors"), &big);
        let r = intake_paths(&[dir.path().to_path_buf()], dir.path(), limits());
        assert_eq!(names(&r), ["model-00001-of-00002.safetensors", "model.safetensors.index.json"]);
    }

    /// Unix only: making a link needs a special right on Windows. No Windows test covers this yet.
    #[cfg(unix)]
    #[test]
    fn links_never_escape() {
        let dir = tempdir();
        let outside = tempdir();
        let mut gguf = b"GGUF".to_vec();
        gguf.extend_from_slice(&[0u8; 2048]);
        write(&outside.path().join("secret.gguf"), &gguf);
        write(&outside.path().join("deep/other.gguf"), &gguf);
        fs::create_dir_all(dir.path().join("drop")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.gguf"), dir.path().join("drop/link.gguf")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("deep"), dir.path().join("drop/linked-dir")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.gguf"), dir.path().join("top.gguf")).unwrap();
        let r = intake_paths(&[dir.path().join("drop"), dir.path().join("top.gguf")], dir.path(), limits());
        assert!(r["models"].as_array().unwrap().is_empty(), "{r}");
        let reasons: Vec<&str> = r["skipped"].as_array().unwrap().iter().map(|s| s["reason"].as_str().unwrap()).collect();
        assert!(reasons.iter().any(|r| r.starts_with("Links are not followed")), "{reasons:?}");
    }

    #[test]
    fn too_many_items_are_cut_and_reported() {
        let dir = tempdir();
        let items: Vec<PathBuf> = (0..MAX_INTAKE_ITEMS + 3).map(|i| dir.path().join(format!("x{i}.gguf"))).collect();
        let r = intake_paths(&items, dir.path(), limits());
        assert_eq!(r["truncated"], true);
        assert_eq!(r["skipped"].as_array().unwrap().len(), MAX_INTAKE_ITEMS);
    }
}
