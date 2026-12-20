// =============================================================================
// File: crates/nexus-ollama/src/container.rs
// Purpose: One entry point that opens every NEXUS model container: `.nexus` v1
//          (`NEXUS\0\x01\0`), `.nxm` v2 (`NXM\0\x02\0\0\0`) or `.dbrt`
//          (`DBRT\0\x01\0\0`, kind `dbrt-nexus-v1`, see `crate::dbrt`). The kind is decided
//          by the first eight bytes of the file, never by its name alone
//          (universal `.nxm` plan task `UNX-FMT-02`, consolidation plan Stage 2
//          task 1).
// Inputs:  A filesystem path to an untrusted model file, or its leading bytes.
// Outputs: `ContainerKind`, or an `OpenedContainer` holding the validated
//          `NexusFile` (memory-mapped) or `NxmV2Container` (bounded read).
// Trust boundary: Model files on disk are untrusted. Callers that take a model
//          name from a network request must still resolve it inside their models
//          directory first (`CWE-22`); this module does not resolve names.
// Security controls:
//   - CWE-20 / NIST SP 800-53 SI-10: unknown magic is refused (fail closed); a
//     known family with an unknown version is refused as unsupported.
//   - CWE-436 (interpretation conflict): a `.nexus` or `.nxm` extension that
//     disagrees with the magic is refused, so a file cannot be listed as one
//     kind and parsed as the other (`UNX-SR-02`, page 08 of the plan).
//   - CWE-400 / CWE-770: `.nxm` v2 is read whole into memory, so its size is
//     capped by the caller's limit before and during the read.
//   - CWE-367 (TOCTOU): the magic and the `.nxm` bytes are read from one open
//     handle. `.nexus` files are re-opened by `NexusFile::open`, which checks
//     the magic and the manifest digest again, so a swapped file fails closed.
//   - CWE-59: only regular files are opened; directories, devices and FIFOs
//     are refused before any read.
// Dependencies: standard library only, plus this crate's `NexusFile` and
//               `NxmV2Container` parsers.
// =============================================================================

//! Unified loader for `.nexus` v1 and `.nxm` v2 containers (`UNX-FMT-02`).
//!
//! ```no_run
//! use nexus_ollama::container::{open_container, OpenedContainer, DEFAULT_MAX_NXM_BYTES};
//! match open_container("model.nxm", DEFAULT_MAX_NXM_BYTES)? {
//!     OpenedContainer::NexusV1(nf) => println!("nexus v1, {} tensors", nf.manifest().tensors.len()),
//!     OpenedContainer::NxmV2 { file_size, .. } => println!("nxm v2, {file_size} bytes"),
//!     OpenedContainer::Dbrt(m) => println!("dbrt, {} tensors", m.file().manifest().tensors.len()),
//! }
//! # Ok::<(), nexus_ollama::Error>(())
//! ```

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::dbrt::{open_dbrt_from_handle, DbrtModel, DBRT_MAGIC};
use crate::error::{Error, Result};
use crate::nexus_format::{NexusFile, NEXUS_MAGIC};
use crate::safetensors_nx::{NxmV2Container, NXM_V2_MAGIC};

/// Number of leading bytes that identify a container (both magics are 8 bytes).
pub const CONTAINER_MAGIC_LEN: usize = 8;

/// Default cap for reading a `.nxm` v2 file into memory: 64 MiB, the same cap the
/// runtime already used for `.nxm` metadata inspection (`MAX_NXM_INSPECT_BYTES`).
pub const DEFAULT_MAX_NXM_BYTES: u64 = 64 * 1024 * 1024;

/// Family prefixes, used only to give a clearer error for a known family with an
/// unsupported version. They never make a file acceptable on their own.
const NEXUS_FAMILY_PREFIX: &[u8] = b"NEXUS\x00";
const NXM_FAMILY_PREFIX: &[u8] = b"NXM\x00";

/// The container kinds the unified loader accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerKind {
    /// `.nexus` v1: 64-byte header, SHA-256-checked JSON manifest, aligned payload.
    NexusV1,
    /// `.nxm` v2: page-aligned eight-segment Micro-Cell container.
    NxmV2,
    /// `.dbrt`: page-aligned database-runtime container carrying a `.nexus` manifest and per-tensor SHA-256
    /// (`DBRT-NX-1`).
    Dbrt,
}

impl ContainerKind {
    /// Stable format label used in APIs and listings (`"nexus-v1"` or `"nxm-v2"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus-v1",
            Self::NxmV2 => "nxm-v2",
            Self::Dbrt => "dbrt",
        }
    }

    /// File extension, without the dot, that this kind is stored under.
    pub fn extension(self) -> &'static str {
        match self {
            Self::NexusV1 => "nexus",
            Self::NxmV2 => "nxm",
            Self::Dbrt => "dbrt",
        }
    }

    /// The kind a file name claims through its extension (case-insensitive), if any.
    ///
    /// Returns `None` for any other extension: such a file is judged by its magic alone.
    pub fn claimed_by_extension(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("nexus") {
            Some(Self::NexusV1)
        } else if ext.eq_ignore_ascii_case("nxm") {
            Some(Self::NxmV2)
        } else if ext.eq_ignore_ascii_case("dbrt") {
            Some(Self::Dbrt)
        } else {
            None
        }
    }
}

/// Identifies a container from its leading bytes.
///
/// # Parameters
/// - `prefix`: at least the first [`CONTAINER_MAGIC_LEN`] bytes of the file. Extra
///   bytes are ignored.
///
/// # Errors
/// - [`Error::Format`] when fewer than eight bytes are given or the magic is unknown.
/// - [`Error::Unsupported`] when the family is known but the version bytes are not.
///
/// # Security
/// Exact match against the two known magics; everything else is refused (CWE-20).
/// The error never echoes the file's bytes, so nothing from the file reaches logs.
pub fn sniff_container_magic(prefix: &[u8]) -> Result<ContainerKind> {
    if prefix.len() < CONTAINER_MAGIC_LEN {
        return Err(Error::Format(format!(
            "file too short to hold a container magic ({} of {CONTAINER_MAGIC_LEN} bytes)",
            prefix.len()
        )));
    }
    let magic = &prefix[..CONTAINER_MAGIC_LEN];
    if magic == NEXUS_MAGIC {
        return Ok(ContainerKind::NexusV1);
    }
    if magic == NXM_V2_MAGIC {
        return Ok(ContainerKind::NxmV2);
    }
    if magic == DBRT_MAGIC {
        return Ok(ContainerKind::Dbrt);
    }
    // SECURITY: a known family with other version bytes is still refused (fail closed).
    if magic.starts_with(NEXUS_FAMILY_PREFIX) {
        return Err(Error::Unsupported(
            "`.nexus` container with an unsupported version (only v1 is read)".into(),
        ));
    }
    if magic.starts_with(NXM_FAMILY_PREFIX) {
        return Err(Error::Unsupported(
            "`.nxm` container with an unsupported version (only v2 is read)".into(),
        ));
    }
    Err(Error::Format(
        "unknown container magic: not a `.nexus` v1, `.nxm` v2 or `.dbrt` file".into(),
    ))
}

/// Refuses a file whose `.nexus` / `.nxm` extension disagrees with its magic.
///
/// # Security
/// Prevents interpretation conflicts (CWE-436): listings, digests and loaders all
/// see the same kind for the same file.
fn check_extension_agrees(path: &Path, kind: ContainerKind) -> Result<()> {
    match ContainerKind::claimed_by_extension(path) {
        Some(claimed) if claimed != kind => Err(Error::Security(format!(
            "file extension `.{}` does not match its `{}` content; refusing the file",
            claimed.extension(),
            kind.as_str()
        ))),
        _ => Ok(()),
    }
}

/// Opens `path` read-only after checking that it is a regular file.
fn open_regular_file(path: &Path) -> Result<(File, u64)> {
    let file = File::open(path)?;
    // SECURITY: metadata comes from the open handle, not a second path lookup (CWE-367),
    // and only regular files are read (no FIFOs, devices or directories; CWE-59/CWE-400).
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::Security("model path is not a regular file".into()));
    }
    Ok((file, meta.len()))
}

/// Reads the magic from an open handle and returns the kind.
fn sniff_open_file(file: &mut File) -> Result<ContainerKind> {
    let mut magic = [0u8; CONTAINER_MAGIC_LEN];
    let mut filled = 0;
    while filled < CONTAINER_MAGIC_LEN {
        let n = file.read(&mut magic[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    sniff_container_magic(&magic[..filled])
}

/// Identifies the container at `path` by its magic and checks its extension.
///
/// Reads only the first eight bytes. Use it where only the kind is needed, for
/// example to refuse text generation from a `.nxm` v2 file before loading it.
///
/// # Errors
/// I/O errors, a non-regular file, unknown magic, or an extension mismatch.
pub fn sniff_container_file(path: impl AsRef<Path>) -> Result<ContainerKind> {
    let path = path.as_ref();
    let (mut file, _) = open_regular_file(path)?;
    let kind = sniff_open_file(&mut file)?;
    check_extension_agrees(path, kind)?;
    Ok(kind)
}

/// A container opened and validated by [`open_container`].
// One value exists per opened file and is moved at most once, so the size gap between
// the variants costs nothing worth an extra allocation.
#[allow(clippy::large_enum_variant)]
pub enum OpenedContainer {
    /// A memory-mapped `.nexus` v1 file whose header, manifest digest and tensor
    /// ranges were checked by [`NexusFile::open`].
    NexusV1(NexusFile),
    /// A parsed `.nxm` v2 file whose segment bounds and overlaps were checked by
    /// [`NxmV2Container::from_page_aligned_bytes`].
    NxmV2 {
        /// Size of the file in bytes.
        file_size: u64,
        /// The parsed segments.
        container: NxmV2Container,
    },
    /// A `.dbrt` file whose header, extents and manifest digest were checked by
    /// [`crate::dbrt::open_dbrt_from_handle`]; weights are mapped zero-copy.
    Dbrt(Box<DbrtModel>),
}

impl std::fmt::Debug for OpenedContainer {
    /// Prints the kind and size only, never segment or tensor bytes (keeps logs small; CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedContainer")
            .field("kind", &self.kind())
            .field("file_size", &self.file_size())
            .finish()
    }
}

impl OpenedContainer {
    /// The kind of the opened container.
    pub fn kind(&self) -> ContainerKind {
        match self {
            Self::NexusV1(_) => ContainerKind::NexusV1,
            Self::NxmV2 { .. } => ContainerKind::NxmV2,
            Self::Dbrt(_) => ContainerKind::Dbrt,
        }
    }

    /// Size of the file in bytes.
    pub fn file_size(&self) -> u64 {
        match self {
            Self::NexusV1(nf) => nf.file_size(),
            Self::NxmV2 { file_size, .. } => *file_size,
            Self::Dbrt(m) => m.file_size(),
        }
    }
}

/// Opens a `.nexus` v1 or `.nxm` v2 container through one entry point (`UNX-FMT-02`).
///
/// # Parameters
/// - `path`: the model file. Callers serving network requests must have resolved
///   it inside their models directory already.
/// - `max_nxm_bytes`: the largest `.nxm` v2 file that may be read into memory.
///   [`DEFAULT_MAX_NXM_BYTES`] is a safe default. `.nexus` files are memory-mapped
///   and are not limited by it.
///
/// # Errors
/// Everything [`sniff_container_file`] refuses, a `.nxm` file over the cap
/// ([`Error::Security`]), and any validation error of the two parsers.
///
/// # Security
/// Fails closed on unknown magic, version or extension mismatch (CWE-20, CWE-436),
/// bounds memory for `.nxm` (CWE-400) and reads magic and body from one handle
/// (CWE-367). No model content is executed.
/// Legacy per-segment encryption warnings for a plain `.nxm` v2 container
/// (`UNX-CON-12`): a non-zero `encrypted_segments_mask` stays legal in v2 but
/// is always reported; a `.nxm` v2.1 composite refuses it outright.
/// Legacy per-segment encryption warnings for a plain `.nxm` v2 container
/// (`UNX-CON-12`): a non-zero `encrypted_segments_mask` stays legal in v2 but
/// is always reported; a `.nxm` v2.1 composite refuses it outright.
pub fn nxm_v2_mask_warnings(container: &NxmV2Container) -> Vec<String> {
    nxm_v2_mask_warnings_for_mask(container.encrypted_segments_mask)
}

/// Formats legacy per-segment encryption warnings for a raw `.nxm` v2
/// `encrypted_segments_mask` byte (`UNX-CON-12`).
///
/// # Security
/// Read-only inspection of the 8-bit segment mask; never suppresses warnings
/// for non-zero legacy encryption flags (`CWE-693`).
pub fn nxm_v2_mask_warnings_for_mask(encrypted_segments_mask: u8) -> Vec<String> {
    if encrypted_segments_mask == 0 {
        return Vec::new();
    }
    let masked: Vec<String> = (0..8)
        .filter(|i| encrypted_segments_mask & (1 << i) != 0)
        .map(|i| i.to_string())
        .collect();
    vec![format!(
        "encrypted_segments_mask is non-zero (0x{:02x}): legacy per-segment encryption flags set on segments {}",
        encrypted_segments_mask,
        masked.join(", ")
    )]
}

pub fn open_container(path: impl AsRef<Path>, max_nxm_bytes: u64) -> Result<OpenedContainer> {
    let path = path.as_ref();
    let (mut file, file_len) = open_regular_file(path)?;
    let kind = sniff_open_file(&mut file)?;
    check_extension_agrees(path, kind)?;

    match kind {
        ContainerKind::NexusV1 => {
            drop(file);
            // `NexusFile::open` re-checks the magic, the manifest SHA-256 and every
            // tensor range, so a file swapped after the sniff fails closed (CWE-367).
            Ok(OpenedContainer::NexusV1(NexusFile::open(path)?))
        }
        ContainerKind::Dbrt => {
            // SECURITY: parsed and mapped from the same handle the magic came from (CWE-367).
            Ok(OpenedContainer::Dbrt(Box::new(open_dbrt_from_handle(
                path.to_path_buf(),
                &mut file,
            )?)))
        }
        ContainerKind::NxmV2 => {
            // SECURITY: refuse before reading when the file is over the cap (CWE-400).
            if file_len > max_nxm_bytes {
                return Err(Error::Security(format!(
                    "`.nxm` file is {file_len} bytes, over the {max_nxm_bytes}-byte read cap"
                )));
            }
            let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
            bytes.extend_from_slice(&NXM_V2_MAGIC);
            // SECURITY: `take` keeps the cap even if the file grows during the read
            // (CWE-400); one byte over the cap is enough to detect growth.
            let remaining_cap = max_nxm_bytes.saturating_sub(CONTAINER_MAGIC_LEN as u64);
            file.take(remaining_cap.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max_nxm_bytes {
                return Err(Error::Security(
                    "`.nxm` file grew past the read cap while it was being read".into(),
                ));
            }
            let container = NxmV2Container::from_page_aligned_bytes(&bytes)?;
            Ok(OpenedContainer::NxmV2 {
                file_size: bytes.len() as u64,
                container,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests with malicious and malformed inputs (CLAUDE.md section 6 step 6).

    use super::*;
    use crate::nexus_format::NEXUS_HEADER_SIZE;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh, private scratch folder per test (no extra crate needed).
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "nexus-container-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tiny_nxm() -> Vec<u8> {
        NxmV2Container {
            seg0_superblock_json: r#"{"family":"unit"}"#.into(),
            seg1_execution_dag_json: "{}".into(),
            seg2_tiled_weights: vec![1, 2, 3],
            seg3_ssm_state_templates: vec![],
            seg4_spatial_engram_index: vec![],
            seg5_verifier_grammar_contracts: vec![],
            seg6_multimodal_codecs: vec![],
            seg7_cow_episodic_adapter_ring: vec![],
            encrypted_segments_mask: 0,
            global_merkle_root: [7u8; 32],
        }
        .to_page_aligned_bytes()
        .unwrap()
    }

    #[test]
    fn nonzero_mask_round_trips_in_v2_and_is_always_warned() {
        let bytes = NxmV2Container {
            seg0_superblock_json: r#"{"family":"unit"}"#.into(),
            seg1_execution_dag_json: "{}".into(),
            seg2_tiled_weights: vec![1, 2, 3],
            seg3_ssm_state_templates: vec![],
            seg4_spatial_engram_index: vec![],
            seg5_verifier_grammar_contracts: vec![],
            seg6_multimodal_codecs: vec![],
            seg7_cow_episodic_adapter_ring: vec![],
            encrypted_segments_mask: 0x21,
            global_merkle_root: [7u8; 32],
        }
        .to_page_aligned_bytes()
        .unwrap();
        let parsed = NxmV2Container::from_page_aligned_bytes(&bytes).unwrap();
        assert_eq!(
            parsed.encrypted_segments_mask, 0x21,
            "v2 round-trip preserves the mask"
        );
        let warnings = nxm_v2_mask_warnings(&parsed);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("0x21"), "{}", warnings[0]);
        assert!(warnings[0].contains("segments 0, 5"), "{}", warnings[0]);
        // Zero mask: silent.
        let mut quiet = parsed;
        quiet.encrypted_segments_mask = 0;
        assert!(nxm_v2_mask_warnings(&quiet).is_empty());
    }

    #[test]
    fn sniff_accepts_both_magics() {
        assert_eq!(
            sniff_container_magic(&NEXUS_MAGIC).unwrap(),
            ContainerKind::NexusV1
        );
        assert_eq!(
            sniff_container_magic(&NXM_V2_MAGIC).unwrap(),
            ContainerKind::NxmV2
        );
        assert_eq!(
            sniff_container_magic(&tiny_nxm()).unwrap(),
            ContainerKind::NxmV2
        );
    }

    #[test]
    fn sniff_refuses_unknown_short_and_other_versions() {
        assert!(matches!(
            sniff_container_magic(b"GGUF\x03\0\0\0"),
            Err(Error::Format(_))
        ));
        assert!(matches!(
            sniff_container_magic(b"PK\x03\x04abcd"),
            Err(Error::Format(_))
        ));
        assert!(matches!(
            sniff_container_magic(b"NXM"),
            Err(Error::Format(_))
        ));
        assert!(matches!(sniff_container_magic(b""), Err(Error::Format(_))));
        assert!(matches!(
            sniff_container_magic(b"NEXUS\x00\x02\x00"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            sniff_container_magic(b"NXM\x00\x03\x00\x00\x00"),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn open_reads_nxm_and_refuses_extension_mismatch() {
        let dir = Scratch::new();
        let good = dir.path().join("m.nxm");
        std::fs::write(&good, tiny_nxm()).unwrap();
        let opened = open_container(&good, DEFAULT_MAX_NXM_BYTES).unwrap();
        assert_eq!(opened.kind(), ContainerKind::NxmV2);
        match opened {
            OpenedContainer::NxmV2 { container, .. } => {
                assert_eq!(container.seg2_tiled_weights, vec![1, 2, 3])
            }
            other => panic!("unexpected {other:?}"),
        }

        // SECURITY: `.nxm` bytes under a `.nexus` name are refused (CWE-436).
        let disguised = dir.path().join("m.nexus");
        std::fs::write(&disguised, tiny_nxm()).unwrap();
        assert!(matches!(
            open_container(&disguised, DEFAULT_MAX_NXM_BYTES),
            Err(Error::Security(_))
        ));
        assert!(matches!(
            sniff_container_file(&disguised),
            Err(Error::Security(_))
        ));

        // Another extension is judged by its magic alone.
        let other = dir.path().join("m.bin");
        std::fs::write(&other, tiny_nxm()).unwrap();
        assert_eq!(sniff_container_file(&other).unwrap(), ContainerKind::NxmV2);
    }

    #[test]
    fn open_refuses_oversized_nxm_unknown_files_and_directories() {
        let dir = Scratch::new();
        let big = dir.path().join("big.nxm");
        let bytes = tiny_nxm();
        std::fs::write(&big, &bytes).unwrap();
        // SECURITY: the cap is enforced before parsing (CWE-400).
        assert!(matches!(
            open_container(&big, (bytes.len() - 1) as u64),
            Err(Error::Security(_))
        ));

        let junk = dir.path().join("junk.nexus");
        std::fs::write(&junk, vec![0u8; NEXUS_HEADER_SIZE]).unwrap();
        assert!(matches!(
            open_container(&junk, DEFAULT_MAX_NXM_BYTES),
            Err(Error::Format(_))
        ));

        let empty = dir.path().join("empty.nxm");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            open_container(&empty, DEFAULT_MAX_NXM_BYTES),
            Err(Error::Format(_))
        ));

        assert!(matches!(
            open_container(dir.path(), DEFAULT_MAX_NXM_BYTES),
            Err(Error::Security(_)) | Err(Error::Io(_))
        ));
    }

    #[test]
    fn truncated_nxm_with_valid_magic_is_refused_by_the_parser() {
        let dir = Scratch::new();
        let p = dir.path().join("cut.nxm");
        let mut bytes = tiny_nxm();
        bytes.truncate(4096 + 2);
        std::fs::write(&p, &bytes).unwrap();
        assert!(matches!(
            open_container(&p, DEFAULT_MAX_NXM_BYTES),
            Err(Error::Format(_))
        ));
    }
}
