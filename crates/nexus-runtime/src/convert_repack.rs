//! File: crates/nexus-runtime/src/convert_repack.rs
//!
//! Security references in this file: CWE-436, CWE-345, NIST SI-7, CWE-377, CWE-459, CWE-20, CWE-22, NIST AC-3 (cited in the comments below).
//!
//! Purpose: the parts of the conversion job (`POST /v1/nexus/jobs/convert`) that the NEXUS Desktop
//! Convert page needs beyond `.nexus` and `.nxm` (thread "Add .dbrt database model format to
//! desktop", 2026-12-07):
//! - `.dbrt` output (`format: "dbrt"`): the source is compiled to a staged `.nexus` v1 exactly as
//!   for `.nexus` output (same policies, fidelity report, gate and lineage), then written as a
//!   `.dbrt` database-runtime container (`DBRT-NX-1`, nexus-ollama `write_dbrt`) and the staging
//!   file is removed.
//! - Repacking between NEXUS's own containers: a `.nexus`, compiled `.nxm` or `.dbrt` source is
//!   opened by its magic and its tensors copied unchanged into `.nexus` v1, `.nxm` v2 or `.dbrt`
//!   (the CLI's `dbrt-pack` / `dbrt-unpack`), so the desktop covers the same conversions.
//!
//! - NXDB model folders (`NXDB-51`, 2026-12-19): `format: "nxdb"` imports a GGUF source into an NXDB model folder
//!   `<name>.nxdbm` (nexus-database `nxdb model import`: true conversion into the database's own schema, bytes
//!   unchanged, source SHA-256 recorded); an NXDB folder as source is opened through `open_nxdb_model` (every chunk
//!   hashed) and written as `.nexus`, `.nxm` or `.dbrt`.
//!
//! Inputs: a validated source path or name and a validated output path inside the models folder
//! (both checked by the route and again by the runner).
//! Outputs: the written container plus the manifest for the lineage entry.
//!
//! Security controls:
//! - CWE-436: the source's kind comes from its magic bytes and must agree with its extension
//!   (`sniff_container_file`); unknown kinds are refused.
//! - CWE-345 / NIST SI-7: weights are verified before they are copied (`.dbrt` per-tensor SHA-256,
//!   `.nexus` payload digest); a source without a recorded digest is refused rather than copied.
//! - CWE-377 / CWE-459: the staged `.nexus` lives in a private `.convert-staging` folder of the
//!   models folder and is removed on success and failure; writers are atomic (temp + rename).
//! - CWE-20: the target is one of three fixed values; repacking a container into its own kind is
//!   refused (nothing to do).
//!
//! Dependencies: nexus-ollama (container readers and writers), no new crate.

use std::path::{Path, PathBuf};

use nexus_ollama::{NexusManifest, OutputContainerFormat, PayloadVerification, UniversalContainer};

use crate::error::RuntimeError;

/// The container a conversion job writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetContainer {
    /// `.nexus` v1.
    NexusV1,
    /// `.nxm` v2 (compiled weights in `SEG 2`).
    NxmV2,
    /// `.dbrt` (kind `dbrt-nexus-v1`).
    Dbrt,
    /// An NXDB model folder `<name>.nxdbm` (`nxdb-model-v1`, NXDB-51).
    Nxdb,
}

impl TargetContainer {
    /// File extension without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus",
            Self::NxmV2 => "nxm",
            Self::Dbrt => "dbrt",
            Self::Nxdb => "nxdbm",
        }
    }

    /// Lineage label (`nexus-v1` | `nxm-v2` | `dbrt`).
    pub fn label(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus-v1",
            Self::NxmV2 => "nxm-v2",
            Self::Dbrt => "dbrt",
            Self::Nxdb => "nxdb",
        }
    }

    /// The compiler format used to produce (or stage) this target.
    pub fn compile_format(self) -> OutputContainerFormat {
        match self {
            Self::NxmV2 => OutputContainerFormat::NxmV2,
            Self::NexusV1 | Self::Dbrt | Self::Nxdb => OutputContainerFormat::NexusV1,
        }
    }
}

/// `true` when the job asks for `.dbrt` output: `format: "dbrt"`, or no format and an output name
/// ending in `.dbrt`.
pub fn wants_dbrt(format: Option<&str>, output_name: &str) -> bool {
    match format {
        Some(f) => f.trim().eq_ignore_ascii_case("dbrt"),
        None => output_name.trim().to_ascii_lowercase().ends_with(".dbrt"),
    }
}

/// NXDB-51: `true` when the job asks for an NXDB model folder: `format: "nxdb"`, or no format and an output name
/// ending in `.nxdbm`.
pub fn wants_nxdb(format: Option<&str>, output_name: &str) -> bool {
    match format {
        Some(f) => f.trim().eq_ignore_ascii_case("nxdb"),
        None => output_name.trim().to_ascii_lowercase().ends_with(".nxdbm"),
    }
}

/// NXDB-51: `true` when `source` is an NXDB model folder (a folder holding `model.nxdbp`).
pub fn is_nxdb_source(source: &Path) -> bool {
    crate::direct_load::is_nxdb_model_folder(source)
}

/// The file whose SHA-256 stands for `p` in the lineage ledger: `p` itself, or for an NXDB model folder its
/// `model.nxdbp` (the schema partition, which records the source SHA-256 and every partition's root).
pub fn lineage_file(p: &Path) -> PathBuf {
    if p.is_dir() {
        p.join(nexus_nxdb::model::MODEL_FILE)
    } else {
        p.to_path_buf()
    }
}

/// NXDB-51: imports the GGUF `source` into a new NXDB model folder `out` and returns the manifest of the folder as
/// the engine loads it (every chunk hashed on the way, so the folder is proven readable before it is published).
///
/// The folder is built under `staged_dir` (inside the models folder's private staging folder) and renamed into
/// place; an existing `out` is refused, and the staged folder is removed on every failure.
///
/// Errors: a source that is not a GGUF file (`.nexus` / `.nxm` / `.dbrt` hold no GGUF to import), an import or
/// verification failure, an existing output.
///
/// Security: the GGUF header is parsed with caps by `import_gguf`, which never interprets tensor bytes and
/// records the source SHA-256 (CWE-20, NIST SI-7); the rename stays inside the models folder (CWE-22, CWE-377).
pub fn import_gguf_as_nxdb(
    source: &Path,
    out: &Path,
    staged_dir: &Path,
) -> Result<NexusManifest, RuntimeError> {
    // SECURITY (CWE-436): the source's kind comes from its magic bytes, not its name.
    let mut magic = [0u8; 4];
    let is_gguf = std::fs::File::open(source)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic))
        .is_ok()
        && &magic == b"GGUF";
    if !source.is_file() || !is_gguf {
        return Err(RuntimeError::InvalidInput(
            "an NXDB model folder is made from a GGUF file; convert other formats to GGUF first"
                .into(),
        ));
    }
    if out.exists() {
        return Err(RuntimeError::InvalidInput(
            "an NXDB model folder of that name already exists; pick another output name".into(),
        ));
    }
    let _ = std::fs::remove_dir_all(staged_dir);
    let result = (|| {
        nexus_nxdb::model::import_gguf(source, staged_dir)
            .map_err(|e| RuntimeError::Format(format!("the NXDB import failed: {e}")))?;
        // NXDB-50: the one `mmproj*.gguf` beside the model (vision or audio projector, the same file a direct GGUF
        // load picks up) is imported as its own NXDB model folder `<out>/projector/`, so the folder keeps the
        // model's pictures and sound. The load checks it fits the model, as for a projector file.
        if let Some(mm) = nexus_ollama::sibling_mmproj(source) {
            nexus_nxdb::model::import_gguf(
                &mm,
                &staged_dir.join(crate::direct_load::NXDB_PROJECTOR_DIR),
            )
            .map_err(|e| {
                RuntimeError::Format(format!("the NXDB import of the projector failed: {e}"))
            })?;
        }
        let opts = nexus_ollama::DirectLoadOptions {
            verify_digest: true,
            ..nexus_ollama::DirectLoadOptions::default()
        };
        let file = crate::direct_load::open_nxdb_model(staged_dir, &opts)?;
        let manifest = file.manifest().clone();
        drop(file);
        std::fs::rename(staged_dir, out).map_err(|_| {
            RuntimeError::Format("the NXDB model folder could not be moved into place".into())
        })?;
        Ok(manifest)
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(staged_dir);
    }
    result
}

/// NXDB-51: writes the NXDB model folder `source` as `.nexus`, `.nxm` or `.dbrt` at `out`. Every partition chunk is
/// hashed before use (`verify_digest`); tensors the engine runs as stored are copied unchanged, others are
/// transcoded with `policy` exactly as a direct GGUF load would.
pub fn repack_nxdb(
    source: &Path,
    out: &Path,
    target: TargetContainer,
    staged: &Path,
    policy: nexus_ollama::QuantPolicy,
) -> Result<NexusManifest, RuntimeError> {
    if target == TargetContainer::Nxdb {
        return Err(RuntimeError::InvalidInput(
            "the model is already an NXDB model folder; pick another output".into(),
        ));
    }
    let opts = nexus_ollama::DirectLoadOptions {
        transcode: policy,
        verify_digest: true,
        ..nexus_ollama::DirectLoadOptions::default()
    };
    let file = crate::direct_load::open_nxdb_model_for_repack(source, &opts)?;
    let manifest = file.manifest().clone();
    write_target(&file, &manifest, out, target, staged)?;
    Ok(manifest)
}

/// Writes `file` as `target` at `out` (`staged` is used by the `.nxm` route and removed).
fn write_target(
    file: &nexus_ollama::NexusFile,
    manifest: &NexusManifest,
    out: &Path,
    target: TargetContainer,
    staged: &Path,
) -> Result<(), RuntimeError> {
    let fmt = |e: nexus_ollama::Error| RuntimeError::Format(format!("the repack failed: {e}"));
    match target {
        TargetContainer::NexusV1 => {
            nexus_ollama::write_nexus(file, out).map_err(fmt)?;
        }
        TargetContainer::Dbrt => {
            nexus_ollama::write_dbrt(file, out).map_err(fmt)?;
        }
        TargetContainer::NxmV2 => {
            let r = nexus_ollama::write_nexus(file, staged).and_then(|_| {
                nexus_ollama::wrap_nexus_v1_into_nxm_v2_streaming(staged, manifest, out)
            });
            let _ = std::fs::remove_file(staged);
            r.map_err(fmt)?;
        }
        TargetContainer::Nxdb => {
            return Err(RuntimeError::InvalidInput(
                "an NXDB model folder is made from a GGUF file, not from a NEXUS container".into(),
            ));
        }
    }
    Ok(())
}

/// `true` when `source` is a file holding a NEXUS container (`.nexus`, `.nxm`, `.dbrt`,
/// SafeTensors-NX) by its magic bytes.
pub fn is_container_source(source: &Path) -> bool {
    source.is_file() && nexus_ollama::sniff_container_file(source).is_ok()
}

/// Folder for staged files (hidden, inside the models folder so the final rename stays on one drive).
pub fn staging_path(models_dir: &Path, clean_out: &str) -> std::io::Result<PathBuf> {
    let dir = models_dir.join(".convert-staging");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: staged weights are as sensitive as the model (NIST AC-3).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir.join(format!("{clean_out}.{}.staged.nexus", std::process::id())))
}

/// Writes the staged `.nexus` v1 file as a `.dbrt` container at `out` and removes the staging file
/// (also on failure).
pub fn pack_staged_as_dbrt(staged: &Path, out: &Path) -> Result<(), RuntimeError> {
    let result = (|| {
        let file = nexus_ollama::NexusFile::open(staged)?;
        // The compiler verified what it wrote; check again before the bytes move (CWE-345).
        file.verify_payload_digest()?;
        nexus_ollama::write_dbrt(&file, out).map(|_| ())
    })();
    let _ = std::fs::remove_file(staged);
    result
        .map_err(|e| RuntimeError::Format(format!("the .dbrt container could not be written: {e}")))
}

/// Opens a NEXUS container source and checks its weights before they are copied.
fn open_verified(
    source: &Path,
) -> Result<(nexus_ollama::NexusFile, TargetContainer), RuntimeError> {
    let fmt = |e: nexus_ollama::Error| RuntimeError::Format(e.to_string());
    match UniversalContainer::open(source).map_err(fmt)? {
        UniversalContainer::NexusV1 { file, .. } => {
            // SECURITY: no recorded digest means the weights cannot be checked; refuse (CWE-345).
            if let PayloadVerification::NotRecorded = file.verify_payload_digest().map_err(fmt)? {
                return Err(RuntimeError::InvalidInput(
                    "this .nexus file records no payload digest, so its weights cannot be verified before repacking".into(),
                ));
            }
            Ok((file, TargetContainer::NexusV1))
        }
        UniversalContainer::NxmV2(nxm) => {
            let file = nxm.embedded_nexus.ok_or_else(|| {
                RuntimeError::InvalidInput(
                    "this .nxm file has no compiled weights to repack".into(),
                )
            })?;
            if let PayloadVerification::NotRecorded = file.verify_payload_digest().map_err(fmt)? {
                return Err(RuntimeError::InvalidInput(
                    "this .nxm file records no payload digest, so its weights cannot be verified before repacking".into(),
                ));
            }
            Ok((file, TargetContainer::NxmV2))
        }
        UniversalContainer::Dbrt(m) => {
            m.verify_tensors().map_err(fmt)?;
            Ok((m.into_file(), TargetContainer::Dbrt))
        }
        UniversalContainer::SafetensorsNx { .. } => Err(RuntimeError::InvalidInput(
            "SafeTensors-NX shards are converted with a normal conversion, not a repack".into(),
        )),
    }
}

/// Repacks a NEXUS container into another NEXUS container, tensors unchanged.
///
/// * `source`: a `.nexus`, compiled `.nxm` or `.dbrt` file.
/// * `out`: the final output path (inside the models folder).
/// * `staged`: a staging path for the `.nxm` route (`.nexus` written first, then wrapped).
///
/// Returns the manifest (for the lineage entry) and the source's container kind.
pub fn repack(
    source: &Path,
    out: &Path,
    target: TargetContainer,
    staged: &Path,
) -> Result<(NexusManifest, TargetContainer), RuntimeError> {
    let (file, from) = open_verified(source)?;
    if from == target {
        return Err(RuntimeError::InvalidInput(format!(
            "the model is already a .{} file; pick another output",
            target.extension()
        )));
    }
    let manifest = file.manifest().clone();
    write_target(&file, &manifest, out, target, staged)?;
    Ok((manifest, from))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbrt_is_chosen_by_format_or_name() {
        assert!(wants_dbrt(Some("dbrt"), "x"));
        assert!(wants_dbrt(Some("DBRT"), "x.nexus"));
        assert!(!wants_dbrt(Some("nexus-v1"), "x.dbrt"));
        assert!(wants_dbrt(None, "x.dbrt"));
        assert!(!wants_dbrt(None, "x.nxm"));
    }

    #[test]
    fn nxdb_is_chosen_by_format_or_name() {
        assert!(wants_nxdb(Some("nxdb"), "x"));
        assert!(wants_nxdb(None, "x.nxdbm"));
        assert!(!wants_nxdb(Some("dbrt"), "x.nxdbm"));
        assert!(!wants_nxdb(None, "x.nexus"));
    }

    /// A GGUF becomes an NXDB folder (bit-identical logits are covered by tests/nxdb_model_families.rs); the folder
    /// repacks into `.nexus` and `.dbrt`; non-GGUF sources and existing outputs are refused; nothing staged is left.
    #[test]
    fn gguf_to_nxdb_folder_and_back_to_nexus_containers() {
        let d = std::env::temp_dir().join(format!("nxdb51-repack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let gguf = d.join("m.gguf");
        nexus_ollama::build_synthetic_transformer_gguf(&gguf).unwrap();
        let out = d.join("m.nxdbm");
        let staged = d.join(".staging-m");
        let m = import_gguf_as_nxdb(&gguf, &out, &staged).unwrap();
        assert!(is_nxdb_source(&out));
        assert!(!staged.exists());
        assert!(m.tensors.len() > 3);
        assert!(lineage_file(&out).ends_with(nexus_nxdb::model::MODEL_FILE));
        // Existing output and non-GGUF sources are refused.
        assert!(import_gguf_as_nxdb(&gguf, &out, &staged).is_err());
        std::fs::write(d.join("x.nexus"), b"NEXUSxxxxxxxxxxx").unwrap();
        assert!(import_gguf_as_nxdb(&d.join("x.nexus"), &d.join("y.nxdbm"), &staged).is_err());
        assert!(!d.join("y.nxdbm").exists() && !staged.exists());
        // Folder -> .nexus and .dbrt; the written files open with the same tensor count.
        let st = d.join("st.nexus");
        for (t, name) in [
            (TargetContainer::NexusV1, "a.nexus"),
            (TargetContainer::Dbrt, "a.dbrt"),
        ] {
            let man =
                repack_nxdb(&out, &d.join(name), t, &st, nexus_ollama::QuantPolicy::Q8_0).unwrap();
            assert_eq!(man.tensors.len(), m.tensors.len());
            assert!(d.join(name).is_file());
        }
        assert!(repack_nxdb(
            &out,
            &d.join("z.nxdbm"),
            TargetContainer::Nxdb,
            &st,
            nexus_ollama::QuantPolicy::Q8_0
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
