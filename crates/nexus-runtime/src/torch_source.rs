// =============================================================================
// File: crates/nexus-runtime/src/torch_source.rs
// Security: NIST SP 800-53 SC-39, AC-3; CWE-502 (pickle is read only inside the sandboxed converter), CWE-22 (shard
//          names are plain file names), CWE-400 (free-space check, bounded side files), CWE-459 (staging is removed).
// Purpose: Lets a normal conversion (`/nexus/models/convert` and the desktop's Convert step) take a PyTorch
//          checkpoint. The checkpoint is first turned into safetensors by the sandboxed converter
//          (sandboxed_converter.rs) in a private staging folder; the compiler then reads that folder as it reads any
//          Hugging Face model folder. Before 2026-12-26 the desktop offered these files and the job refused them.
// Inputs:  a file (`pytorch_model.bin`, `*.pt`, `*.pth`, `*.ckpt`), its index (`pytorch_model.bin.index.json`), or a
//          model folder that holds one of them and no safetensors. Untrusted: this process only hashes the
//          checkpoint, it never parses it.
// Outputs: [`Prepared`]: the staging folder with `*.safetensors` and copies of the config and tokenizer files. The
//          folder is removed when the value is dropped, on success, error and panic alike.
// Dependencies: std, serde_json; sandboxed_converter.rs, unx_routes.rs (pinned converter, index reader).
// =============================================================================

use crate::sandboxed_converter::SandboxedConverter;
use crate::RuntimeError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// File endings of a PyTorch checkpoint.
const CHECKPOINT_ENDINGS: &[&str] = &["bin", "pt", "pth", "ckpt"];

/// Names a model folder uses for its checkpoint, in the order they are tried.
const FOLDER_NAMES: &[&str] = &["pytorch_model.bin.index.json", "pytorch_model.bin"];

/// Files beside the weights that the compiler reads. SECURITY: a fixed list, nothing else is copied (CWE-22).
const SIDE_FILES: &[&str] = &[
    "config.json",
    "generation_config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "tokenizer.model",
    "special_tokens_map.json",
    "added_tokens.json",
    "vocab.json",
    "merges.txt",
    "chat_template.jinja",
    "chat_template.json",
];

/// Largest side file that is copied (CWE-400); the biggest known tokenizer.json is about 35 MB.
const MAX_SIDE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Disk space that stays free after the safetensors copy was written.
const FREE_RESERVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Makes the staging folder of every conversion in this process a different one.
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// A checkpoint that was converted to safetensors for one conversion. Dropping it removes the copy.
#[derive(Debug)]
pub struct Prepared {
    /// The staging folder: the source to compile.
    pub folder: PathBuf,
    /// The checkpoint (or its index) that the copy was made from: the input that the lineage records.
    pub checkpoint: PathBuf,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        // The weights in here are as sensitive as the model and can be many GiB (CWE-459).
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// The checkpoint to convert when `source` is a PyTorch model, else `None` (the compiler reads it itself).
///
/// The decision uses names only. A GGUF file with one of the endings (some tools write `.bin`) is told apart by its
/// first four bytes and stays with the compiler.
pub fn checkpoint_of(source: &Path) -> Option<PathBuf> {
    if source.is_dir() {
        // A folder with safetensors needs no conversion, also when it holds the older checkpoint too.
        let has_safetensors = std::fs::read_dir(source).ok()?.flatten().any(|e| {
            Path::new(&e.file_name())
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("safetensors"))
        });
        if has_safetensors {
            return None;
        }
        return FOLDER_NAMES
            .iter()
            .map(|n| source.join(n))
            .find(|p| p.is_file());
    }
    let name = source.file_name()?.to_str()?.to_ascii_lowercase();
    let is_checkpoint = name.ends_with(".bin.index.json")
        || Path::new(&name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| CHECKPOINT_ENDINGS.contains(&e));
    if !is_checkpoint || !source.is_file() || is_gguf(source) {
        return None;
    }
    Some(source.to_path_buf())
}

/// True when the file starts with the GGUF magic.
fn is_gguf(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && &magic == b"GGUF"
}

/// Converts a PyTorch `source` to safetensors in a private folder under `models_dir`. `Ok(None)` when `source` is not
/// a PyTorch checkpoint. Slow (reads and writes every weight): call it off the async workers.
///
/// # Errors
/// `InvalidInput` when no converter program is installed, the disk is too full, the index is damaged, or the sandbox
/// refuses the file. The message holds file names only, never folders (CWE-209).
///
/// # Security
/// The pickle in the checkpoint can carry code. It is opened only by the pinned converter in its sandbox (no network,
/// no other files for writing, bounded memory and time); its output is accepted only when it is valid safetensors.
pub fn prepare(source: &Path, models_dir: &Path) -> Result<Option<Prepared>, RuntimeError> {
    let Some(checkpoint) = checkpoint_of(source) else {
        return Ok(None);
    };
    let (program, _) = crate::unx_routes::pinned_s2_converter().ok_or_else(|| {
        RuntimeError::InvalidInput(
            "this is a PyTorch file, and the converter program for PyTorch files (nexus-s2-converter) is not \
             installed beside the runtime"
                .into(),
        )
    })?;
    prepare_with(program, checkpoint, models_dir).map(Some)
}

/// [`prepare`] with a given converter program (an absolute path); the tests pin the one that was just built.
pub fn prepare_with(
    program: PathBuf,
    checkpoint: PathBuf,
    models_dir: &Path,
) -> Result<Prepared, RuntimeError> {
    let refuse = |m: String| RuntimeError::InvalidInput(m);
    let runner = SandboxedConverter::new(vec![program]).map_err(refuse)?;
    let source_dir = checkpoint.parent().unwrap_or(Path::new("."));
    let is_index = checkpoint
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with(".index.json"));
    // SECURITY: every shard name in the index was checked to be a plain file name (CWE-22).
    let (inputs, weight_map) = if is_index {
        let (shards, map) = crate::unx_routes::read_s2_index(&checkpoint).map_err(refuse)?;
        let files: Vec<PathBuf> = shards.iter().map(|s| source_dir.join(s)).collect();
        (files, Some((shards, map)))
    } else {
        (vec![checkpoint.clone()], None)
    };

    // The copy is about as large as the checkpoint. Refuse before writing, not half way through (CWE-400).
    let mut need = FREE_RESERVE_BYTES;
    for f in &inputs {
        let len = std::fs::metadata(f)
            .map_err(|_| refuse(format!("the file {} is missing", file_name(f))))?
            .len();
        need = need.saturating_add(len);
    }
    if let Some(free) = nexus_ollama::write_guard::free_disk_bytes(models_dir) {
        if free < need {
            return Err(refuse(format!(
                "a PyTorch file is converted through a copy: {} MiB of free disk space are needed and {} MiB are free",
                need >> 20,
                free >> 20
            )));
        }
    }

    let base = crate::convert_repack::staging_path(models_dir, "torch")?
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| models_dir.to_path_buf());
    let folder = base.join(format!(
        "torch-{}-{}",
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    // A folder of the same name can only be left from a crashed process with this id; it is not reused.
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir(&folder)?;
    // From here on every return removes the folder (`Drop`).
    let prepared = Prepared { folder, checkpoint };

    let count = inputs.len();
    let scratch = prepared.folder.join("scratch");
    let mut written = Vec::with_capacity(count);
    for (i, input) in inputs.iter().enumerate() {
        let out = match count {
            1 if weight_map.is_none() => "model.safetensors".to_string(),
            _ => format!("model-{:05}-of-{count:05}.safetensors", i + 1),
        };
        // Hugging Face's cache holds links to its blob folder, so the file is resolved first. The person chose this
        // file for the conversion; the sandbox gets it as an open descriptor and no path.
        let real = input
            .canonicalize()
            .map_err(|_| refuse(format!("the file {} cannot be read", file_name(input))))?;
        let root = real.parent().unwrap_or(Path::new("/")).to_path_buf();
        runner
            .run_between(
                &real,
                &root,
                &prepared.folder.join(&out),
                &prepared.folder,
                "pytorch-bin",
                &scratch,
            )
            .map_err(|r| refuse(format!("{}: {}", file_name(input), r.reason)))?;
        written.push(out);
    }
    let _ = std::fs::remove_dir_all(&scratch);

    if let Some((shards, map)) = weight_map {
        // Same tensors, same order: every PyTorch shard name is replaced by the name of its converted file.
        let renamed: serde_json::Map<String, serde_json::Value> = map
            .into_iter()
            .filter_map(|(tensor, shard)| {
                let at = shards
                    .iter()
                    .position(|s| Some(s.as_str()) == shard.as_str())?;
                Some((tensor, written[at].clone().into()))
            })
            .collect();
        let index = serde_json::json!({ "metadata": {}, "weight_map": renamed });
        std::fs::write(
            prepared.folder.join("model.safetensors.index.json"),
            index.to_string(),
        )?;
    }
    for name in SIDE_FILES {
        let from = prepared
            .checkpoint
            .parent()
            .unwrap_or(Path::new("."))
            .join(name);
        match std::fs::metadata(&from) {
            Ok(m) if m.is_file() && m.len() <= MAX_SIDE_FILE_BYTES => {
                std::fs::copy(&from, prepared.folder.join(name))?;
            }
            _ => {} // Not there: the compiler says itself which file it misses.
        }
    }
    Ok(prepared)
}

/// The file name for a message, never its folder (CWE-209).
fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pytorch_model_is_told_apart_from_what_the_compiler_reads_itself() {
        let dir = std::env::temp_dir().join(format!("nexus-torch-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hf = dir.join("hf");
        std::fs::create_dir_all(&hf).unwrap();
        let put = |p: PathBuf, b: &[u8]| {
            std::fs::write(&p, b).unwrap();
            p
        };
        let bin = put(hf.join("pytorch_model.bin"), b"PK\x03\x04");
        assert_eq!(checkpoint_of(&hf), Some(bin.clone()));
        assert_eq!(checkpoint_of(&bin), Some(bin));
        let pth = put(dir.join("Net.PTH"), b"PK\x03\x04");
        assert_eq!(checkpoint_of(&pth), Some(pth));
        // The index wins over a single file of the same folder.
        let idx = put(hf.join("pytorch_model.bin.index.json"), b"{}");
        assert_eq!(checkpoint_of(&hf), Some(idx));
        // GGUF bytes under a .bin name, other files, missing files and names stay with the compiler.
        assert_eq!(checkpoint_of(&put(dir.join("m.bin"), b"GGUF1234")), None);
        assert_eq!(checkpoint_of(&put(dir.join("m.gguf"), b"GGUF1234")), None);
        assert_eq!(checkpoint_of(&dir.join("missing.bin")), None);
        assert_eq!(checkpoint_of(Path::new("llama3.2:latest")), None);
        // A folder that has safetensors is used as it is.
        put(hf.join("model.safetensors"), b"x");
        assert_eq!(checkpoint_of(&hf), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
