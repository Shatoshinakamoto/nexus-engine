// =============================================================================
// File: crates/nexus-ollama/src/nxdb_model.rs   (feature `nxdb`)
// Purpose: NXDB-50 bridge. Lets the native engine take an NXDB model folder (`model.nxdbp`, `layers/`, `globals.nxdbp`,
//          `rows.nxdbp`, kind `nxdb-model-v1`) as its only input: no GGUF file has to exist beforehand. The folder is
//          opened and verified by `nxdb::model::Model`, its source GGUF is rebuilt into a private temporary directory
//          (the rebuild is proved byte-identical to the source by SHA-256 before it is used), compiled with the same
//          `compile_gguf` every other GGUF goes through, and the temporary bytes are deleted again whatever happens.
//          Same compiler + same bytes => same `.nexus` => same logits as compiling the original GGUF.
// Inputs:  an NXDB model folder (untrusted until `Model::open` + `verify_rebuild` pass), an output path, options.
// Outputs: a `.nexus` v1 file (or `.dbrt` through `compile_nxdb_model_to_dbrt`) written atomically by the compiler.
// Trust boundary: partition bytes are untrusted; every chunk is hash-checked by nxdb while the GGUF is rebuilt and the
//          whole GGUF digest must equal the schema's `source.sha256` (CWE-345, NIST SI-7).
// Security controls: the scratch directory is created exclusively (`create_dir`, mode 0700 on Unix), lives beside the
//          output (same volume, same permissions policy), is removed by a drop guard on success, error and panic
//          (CWE-377, CWE-459); input folder and output path may not alias (CWE-367).
// Limits (honest): the weights are copied once into the temporary GGUF, so this is NOT yet the zero-copy
//          extent loader of NXDB-50's final form; it is the first working "NXDB-only in, running model out" path.
// Dependencies: `nxdb` (optional path dependency), crate::compiler, crate::dbrt.
// =============================================================================

use crate::compiler::{compile_gguf, CompileOptions};
use crate::dbrt::write_dbrt;
use crate::error::{fmt_err, Error, Result};
use crate::nexus_format::{NexusFile, NexusManifest};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

/// `true` when `dir` looks like an NXDB model folder (has `model.nxdbp`).
pub fn is_nxdb_model_dir(dir: &Path) -> bool {
    dir.is_dir() && dir.join("model.nxdbp").is_file()
}

/// Removes the scratch directory when dropped (success, error or panic).
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_scratch(beside: &Path) -> Result<Scratch> {
    let parent = beside.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let n = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = parent.join(format!(".nxdb-scratch-{}-{n}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| Error::Format(format!("cannot create scratch directory: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(Scratch(dir))
}

/// Opens, verifies and rebuilds the folder's GGUF inside a scratch directory, then hands it to `f`.
fn with_rebuilt_gguf<T>(
    model_dir: &Path,
    output: &Path,
    f: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    if !is_nxdb_model_dir(model_dir) {
        return fmt_err("not an NXDB model folder (no model.nxdbp)");
    }
    if let (Ok(a), Ok(b)) = (fs::canonicalize(model_dir), output.parent().map(fs::canonicalize).unwrap_or(Ok(PathBuf::new()))) {
        if b.starts_with(&a) {
            return fmt_err("output may not be written inside the NXDB model folder");
        }
    }
    let model = nxdb::model::Model::open(model_dir).map_err(|e| Error::Format(format!("nxdb model: {e}")))?;
    let scratch = make_scratch(output)?;
    // Named after the folder so the compiled manifest's `source.origin` is the model's name, not a scratch name.
    let stem = model_dir.file_stem().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).unwrap_or("model");
    let stem: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' }).collect();
    let gguf = scratch.0.join(format!("{stem}.gguf"));
    let rep = model
        .export_gguf(&gguf)
        .map_err(|e| Error::Format(format!("nxdb rebuild: {e}")))?;
    if !rep.matches_source {
        return fmt_err("rebuilt GGUF does not match the model's recorded source SHA-256; refusing");
    }
    f(&gguf)
    // `scratch` drops here: the temporary GGUF is deleted.
}

/// Compiles an NXDB model folder into `.nexus` v1 at `output`.
///
/// # Errors
/// A folder that is not an NXDB model, a failed chunk/root check, a rebuild that differs from the recorded source
/// digest, or any [`compile_gguf`] error. The scratch GGUF is always deleted.
pub fn compile_nxdb_model(model_dir: &Path, output: &Path, opts: &CompileOptions) -> Result<NexusManifest> {
    with_rebuilt_gguf(model_dir, output, |gguf| compile_gguf(gguf, output, opts))
}

/// Compiles an NXDB model folder into a `.dbrt` file at `output` (through a staged `.nexus`, also deleted).
pub fn compile_nxdb_model_to_dbrt(model_dir: &Path, output: &Path, opts: &CompileOptions) -> Result<NexusManifest> {
    with_rebuilt_gguf(model_dir, output, |gguf| {
        let staged = gguf.with_extension("nexus");
        let manifest = compile_gguf(gguf, &staged, opts)?;
        let nf = NexusFile::open(&staged)?;
        write_dbrt(&nf, output)?;
        Ok(manifest)
    })
}

/// Cached form for servers: returns `<cache_dir>/<name>-<root16>.nexus`, compiling it first when it is missing.
/// The key contains the model folder's partition root, so a changed model never reuses an old compile.
pub fn ensure_compiled(model_dir: &Path, cache_dir: &Path, opts: &CompileOptions) -> Result<PathBuf> {
    let model = nxdb::model::Model::open(model_dir).map_err(|e| Error::Format(format!("nxdb model: {e}")))?;
    let name = model_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect::<String>();
    let out = cache_dir.join(format!("{name}-{}.nexus", &model.root[..16.min(model.root.len())]));
    if out.is_file() {
        return Ok(out);
    }
    fs::create_dir_all(cache_dir).map_err(|e| Error::Format(format!("cannot create cache directory: {e}")))?;
    compile_nxdb_model(model_dir, &out, opts)?;
    Ok(out)
}
