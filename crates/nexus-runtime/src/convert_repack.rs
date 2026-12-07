//! File: crates/nexus-runtime/src/convert_repack.rs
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
}

impl TargetContainer {
    /// File extension without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus",
            Self::NxmV2 => "nxm",
            Self::Dbrt => "dbrt",
        }
    }

    /// Lineage label (`nexus-v1` | `nxm-v2` | `dbrt`).
    pub fn label(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus-v1",
            Self::NxmV2 => "nxm-v2",
            Self::Dbrt => "dbrt",
        }
    }

    /// The compiler format used to produce (or stage) this target.
    pub fn compile_format(self) -> OutputContainerFormat {
        match self {
            Self::NxmV2 => OutputContainerFormat::NxmV2,
            Self::NexusV1 | Self::Dbrt => OutputContainerFormat::NexusV1,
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
    let fmt = |e: nexus_ollama::Error| RuntimeError::Format(format!("the repack failed: {e}"));
    match target {
        TargetContainer::NexusV1 => {
            nexus_ollama::write_nexus(&file, out).map_err(fmt)?;
        }
        TargetContainer::Dbrt => {
            nexus_ollama::write_dbrt(&file, out).map_err(fmt)?;
        }
        TargetContainer::NxmV2 => {
            let r = nexus_ollama::write_nexus(&file, staged).and_then(|_| {
                nexus_ollama::wrap_nexus_v1_into_nxm_v2_streaming(staged, &manifest, out)
            });
            let _ = std::fs::remove_file(staged);
            r.map_err(fmt)?;
        }
    }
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
}
