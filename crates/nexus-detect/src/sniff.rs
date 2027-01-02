// =============================================================================
// File: crates/nexus-detect/src/sniff.rs
// Purpose: Stage 1 of detection, the byte sniffer (`UNX-DET-02`, page 04
//          sections 4.1 and 13): identifies a single file from its bytes using the
//          format registry, and flags renamed files (extension mismatch) and files
//          valid as more than one format (polyglots).
// Inputs:  A confined file handle (or any `Read + Seek`), its length and name.
// Outputs: `SniffReport`: format, trust, safety class, all matches with evidence,
//          and findings. Plain data; no local paths.
// Trust boundary: File bytes and names are attacker-controlled.
// Security controls:
//   - UNX-SR-02 / CWE-436 "bytes decide": the extension is only a hint; every start
//     signature is tested (the sniffer does not stop at the first match), the ZIP end
//     record is searched in the last 65,557 bytes, HDF5 is tested at 0, 512, 1024 and
//     each doubling, and bytes a container does not account for are measured. A second
//     structure or more than one page of unaccounted bytes sets `polyglot`, which caps
//     trust at `guessed` and raises the class to S2.
//   - UNX-SR-01: no payload is parsed beyond headers; nothing is decompressed,
//     unpickled or executed.
//   - CWE-400: header and metadata reads are capped by `Limits`, with a per-file
//     wall-clock limit checked between steps.
//   - CWE-190: checked arithmetic for every length read from the file.
//   - CWE-200: reports never contain the file's absolute path or raw bytes.
// Dependencies: standard library; this crate's registry, zip and tar readers.
// =============================================================================

//! Byte sniffer with extension-mismatch and polyglot detection (`UNX-DET-02`).

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

use serde::Serialize;

use crate::acquire::{ConfinedFile, Limits};
use crate::registry::{FormatEntry, FormatRegistry, Method, SafetyClass};
use crate::{tar, zip, DetectError, Result};

/// Bytes read from the start of every file for signature tests (at least).
const HEAD_BYTES: u64 = 64 * 1024;
/// Page size used for the "more than one page unaccounted" polyglot rule.
const PAGE: u64 = 4096;
/// HDF5 superblock signature (HDF5 format specification, cited on page 04).
const HDF5_MAGIC: [u8; 8] = [0x89, b'H', b'D', b'F', 0x0d, 0x0a, 0x1a, 0x0a];

/// How far a result can be trusted (page 03 trust levels, the subset stage 1 gives).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trust {
    /// Proven by the bytes.
    Derived,
    /// Only the name suggests it, or the file is a polyglot.
    Guessed,
}

/// One format the bytes match, with what was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormatMatch {
    /// Registry id.
    pub id: String,
    /// The format's safety class.
    pub safety_class: SafetyClass,
    /// Short description of the evidence (offsets and signatures, never raw bytes).
    pub evidence: String,
}

/// A finding about the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable code: `extension-mismatch`, `polyglot`, `trailing-bytes`,
    /// `inconsistent-archive`, `zip-archive`, `tar-archive`, `not-byte-verified`,
    /// `unknown`.
    pub code: String,
    /// Plain-language detail.
    pub detail: String,
}

/// Result of sniffing one file.
#[derive(Debug, Clone, Serialize)]
pub struct SniffReport {
    /// The format id, or `None` when unknown or when the archive is inconsistent.
    pub format: Option<String>,
    /// Version within `format`, when the bytes name one that the id does not: `2.1` for an `.nxm` composite, which has
    /// the same magic and the same id (`nxm-v2`) as a v2 file. Left out otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_version: Option<String>,
    /// Trust of `format`.
    pub trust: Option<Trust>,
    /// Effective safety class (S2 for polyglots and inconsistent archives).
    pub safety_class: Option<SafetyClass>,
    /// Registry `default_action` of `format`.
    pub default_action: Option<String>,
    /// Registry guidance of `format`, when it is refused.
    pub guidance: Option<String>,
    /// Every byte-level match.
    pub matches: Vec<FormatMatch>,
    /// The file's extension, lower-case with the dot.
    pub extension: Option<String>,
    /// Formats the extension claims.
    pub extension_claims: Vec<String>,
    /// True when the extension claims formats the bytes do not match.
    pub extension_mismatch: bool,
    /// True when the file is valid as more than one structure or has more than a
    /// page of bytes its format does not account for.
    pub polyglot: bool,
    /// Findings, in a stable order.
    pub findings: Vec<Finding>,
}

impl SniffReport {
    /// The format as people see it in lists: the id, or `nxm-v2.1` for an `.nxm` composite.
    pub fn format_label(&self) -> Option<String> {
        match (self.format.as_deref(), self.format_version.as_deref()) {
            (Some("nxm-v2"), Some(version)) => Some(format!("nxm-v{version}")),
            (format, _) => format.map(str::to_string),
        }
    }
}

/// Sniffs a confined file.
///
/// # Errors
/// I/O errors and [`DetectError::Limit`] when the per-file time limit is reached.
pub fn sniff_file(
    file: &mut ConfinedFile,
    registry: &FormatRegistry,
    limits: &Limits,
) -> Result<SniffReport> {
    let name = file.relative.clone();
    let len = file.len;
    sniff_reader(&mut file.file, len, &name, registry, limits)
}

struct Deadline(Instant, std::time::Duration);
impl Deadline {
    fn check(&self) -> Result<()> {
        if self.0.elapsed() > self.1 {
            Err(DetectError::Limit("per-file sniff time limit".into()))
        } else {
            Ok(())
        }
    }
}

fn read_at<R: Read + Seek>(r: &mut R, at: u64, n: u64) -> std::io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(at))?;
    let mut buf = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
    r.take(n).read_to_end(&mut buf)?;
    Ok(buf)
}

fn push_match(out: &mut Vec<FormatMatch>, f: &FormatEntry, evidence: String) {
    if !out.iter().any(|m| m.id == f.id) {
        out.push(FormatMatch {
            id: f.id.clone(),
            safety_class: f.safety_class,
            evidence,
        });
    }
}

/// Sniffs any seekable reader of `len` bytes named `name`.
///
/// # Security
/// See the module header: all signatures tested, ZIP end record searched from the
/// end, HDF5 doubling offsets tested, caps and a deadline on every read.
pub fn sniff_reader<R: Read + Seek>(
    r: &mut R,
    len: u64,
    name: &Path,
    registry: &FormatRegistry,
    limits: &Limits,
) -> Result<SniffReport> {
    let deadline = Deadline(Instant::now(), limits.per_file_timeout);
    let need = registry
        .formats()
        .iter()
        .map(|f| f.offset.saturating_add(f.magic.len() as u64))
        .max()
        .unwrap_or(0)
        .max(HEAD_BYTES)
        .max(1152)
        .max(tar::USTAR_OFFSET + 8);
    let head = read_at(r, 0, need.min(len))?;
    let mut matches: Vec<FormatMatch> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut structures: BTreeSet<String> = BTreeSet::new();
    let mut inconsistent_archive = false;
    let mut accounted: Option<u64> = None;

    // --- Fixed signatures (all of them, not the first one) ---------------------------
    for f in registry
        .formats()
        .iter()
        .filter(|f| f.method == Method::MagicBytes)
    {
        let start = usize::try_from(f.offset).unwrap_or(usize::MAX);
        let Some(end) = start.checked_add(f.magic.len()) else {
            continue;
        };
        if end > head.len() || head[start..end] != f.magic[..] {
            continue;
        }
        push_match(&mut matches, f, format!("signature at offset {}", f.offset));
    }
    // HDF5 superblock may also sit at 512, 1024, 2048, ... (page 04 section 13).
    if let Some(h5) = registry.formats().iter().find(|f| f.magic == HDF5_MAGIC) {
        let mut off = 512u64;
        while off.checked_add(8).is_some_and(|e| e <= len) {
            deadline.check()?;
            if read_at(r, off, 8)? == HDF5_MAGIC {
                push_match(&mut matches, h5, format!("HDF5 superblock at offset {off}"));
                break;
            }
            off = match off.checked_mul(2) {
                Some(v) => v,
                None => break,
            };
        }
    }
    refine_numpy(r, &head, &mut matches)?;
    refine_pickle(&head, &mut matches);
    refine_umf(&head, &mut matches);

    // --- Bounded ONNX ModelProto & OpenVINO XML root (`UNX-FMT-09`, `UNX-FMT-14`) ------
    if crate::onnx::sniff_onnx_prefix(&head) {
        if let Some(f) = registry
            .get("onnx")
            .filter(|f| f.method == Method::ProtobufBounded)
        {
            push_match(
                &mut matches,
                f,
                "ONNX ModelProto wire fields ir_version, opset_import and graph present".into(),
            );
        }
    }
    if head.len() >= 16 {
        let trimmed = head
            .iter()
            .position(|b| !b.is_ascii_whitespace() && *b != 0xEF && *b != 0xBB && *b != 0xBF)
            .map(|idx| &head[idx..])
            .unwrap_or(&[]);
        let xml_sample = String::from_utf8_lossy(&trimmed[..trimmed.len().min(512)]);
        if (xml_sample.starts_with("<?xml") || xml_sample.starts_with("<net "))
            && xml_sample.contains("<net ")
            && (xml_sample.contains("<layers") || xml_sample.contains("version="))
        {
            if let Some(f) = registry
                .formats()
                .iter()
                .find(|f| f.method == Method::XmlRoot)
            {
                push_match(&mut matches, f, "OpenVINO <net> XML root element".into());
            }
        }
    }

    // --- Framed JSON header (safetensors family) --------------------------------------
    if head.len() >= 9 {
        let n = u64::from_le_bytes(head[0..8].try_into().expect("8 bytes"));
        let fits = n >= 2
            && n <= limits.max_metadata_bytes
            && 8u64.checked_add(n).is_some_and(|e| e <= len);
        if fits && head[8] == b'{' {
            deadline.check()?;
            let header = read_at(r, 8, n)?;
            let nx_profile = header.windows(17).any(|w| w == b"SafeTensors-NX-v1");
            let page_aligned = (8 + n) % PAGE == 0;
            let id = if nx_profile && page_aligned {
                "safetensors-nx"
            } else {
                "safetensors"
            };
            if let Some(f) = registry
                .get(id)
                .filter(|f| f.method == Method::FramedJsonHeader)
            {
                push_match(
                    &mut matches,
                    f,
                    format!("u64 header length {n}, JSON object follows"),
                );
            }
        }
    }

    // --- Container accounting: bytes a format does not explain ------------------------
    if matches.iter().any(|m| m.id == "nexus-v1") && head.len() >= 32 {
        let payload_off = u64::from(u32::from_le_bytes(head[20..24].try_into().expect("4")));
        let payload_len = u64::from_le_bytes(head[24..32].try_into().expect("8"));
        accounted = payload_off.checked_add(payload_len);
    }
    let mut format_version: Option<String> = None;
    if matches.iter().any(|m| m.id == "nxm-v2") && head.len() >= 48 + 8 * 16 {
        let mut end = PAGE;
        for i in 0..8 {
            let b = 48 + i * 16;
            let off = u64::from_le_bytes(head[b..b + 8].try_into().expect("8"));
            let l = u64::from_le_bytes(head[b + 8..b + 16].try_into().expect("8"));
            let padded = l.div_ceil(PAGE).saturating_mul(PAGE).max(PAGE);
            end = end.max(off.saturating_add(padded));
        }
        // Additive `.nxm` v2.1 composite locator slots (`NXM21LOC` at Page 0 offsets
        // `512..640` and `1024..1152`, `UNX-CON-02`): account for `logical_eof`,
        // Directory Sector (`+24..40`), and Signature Sector (`+72..88`).
        for slot_off in [512usize, 1024usize] {
            if head.len() >= slot_off + 128 && &head[slot_off..slot_off + 8] == b"NXM21LOC" {
                format_version = Some("2.1".to_string());
                let logical_eof =
                    u64::from_le_bytes(head[slot_off + 88..slot_off + 96].try_into().expect("8"));
                end = end.max(logical_eof);
                for (off_rel, len_rel) in [(24usize, 32usize), (72usize, 80usize)] {
                    let off = u64::from_le_bytes(
                        head[slot_off + off_rel..slot_off + off_rel + 8]
                            .try_into()
                            .expect("8"),
                    );
                    let l = u64::from_le_bytes(
                        head[slot_off + len_rel..slot_off + len_rel + 8]
                            .try_into()
                            .expect("8"),
                    );
                    if off >= PAGE && l > 0 {
                        let padded = l.div_ceil(PAGE).saturating_mul(PAGE).max(PAGE);
                        end = end.max(off.saturating_add(padded));
                    }
                }
            }
        }
        accounted = Some(end);
    }
    if let Some(acc) = accounted {
        if len > acc.saturating_add(PAGE) {
            findings.push(Finding {
                code: "trailing-bytes".into(),
                detail: format!("{} bytes after the end the container declares", len - acc),
            });
            structures.insert("trailing-bytes".into());
        }
    }

    // --- ZIP: end record from the end of the file -------------------------------------
    deadline.check()?;
    let tail_start = len.saturating_sub(zip::EOCD_SEARCH_WINDOW);
    let tail = read_at(r, tail_start, len - tail_start)?;
    let eocd = zip::find_eocd(&tail, len);
    let starts_like_zip = head.starts_with(b"PK\x03\x04");
    if !eocd.is_empty() || starts_like_zip {
        let listing = zip::read_listing(r, len, &eocd, limits.max_archive_entries)?;
        deadline.check()?;
        let mut zip_matched = false;
        for f in registry
            .formats()
            .iter()
            .filter(|f| f.method == Method::ZipCentralDirectory)
        {
            if zip::has_all_markers(&listing.names, &f.markers) {
                push_match(
                    &mut matches,
                    f,
                    format!("ZIP members include {}", f.markers.join(", ")),
                );
                zip_matched = true;
            }
        }
        if !zip_matched {
            findings.push(Finding {
                code: "zip-archive".into(),
                detail: format!(
                    "ZIP archive with {} members, no registry format matched",
                    listing.names.len()
                ),
            });
            structures.insert("zip".into());
        }
        // `UNX-FMT-14`: when the match is the DDUF archive kind, its format
        // rules are checked over the listing and every violation is named -
        // the file is never shown as merely "a zip".
        if matches.iter().any(|m| m.id == "dduf-archive") {
            let report = crate::dduf::validate_rules(&listing);
            for v in &report.violations {
                findings.push(Finding {
                    code: "dduf-rule".into(),
                    detail: v.clone(),
                });
            }
            if !report.components.is_empty() && report.violations.is_empty() {
                findings.push(Finding {
                    code: "dduf-conforms".into(),
                    detail: format!(
                        "DDUF rules hold for {} component(s)",
                        report.components.len()
                    ),
                });
            }
        }
        if !listing.problems.is_empty() {
            inconsistent_archive = true;
            findings.push(Finding {
                code: "inconsistent-archive".into(),
                detail: listing.problems.join("; "),
            });
        }
    }

    // --- tar: ustar magic at offset 257 -----------------------------------------------
    let ustar = tar::USTAR_OFFSET as usize;
    if head.len() >= ustar + 5 && &head[ustar..ustar + 5] == tar::USTAR_MAGIC {
        deadline.check()?;
        let listing = tar::read_listing(r, len, limits.max_archive_entries)?;
        // The registry's tar formats carry `ustar` as their magic too; drop those
        // signature-only matches and keep only the ones whose members match.
        let tar_ids: Vec<&FormatEntry> = registry
            .formats()
            .iter()
            .filter(|f| f.method == Method::TarHeader)
            .collect();
        matches.retain(|m| !tar_ids.iter().any(|f| f.id == m.id));
        let mut tar_matched = false;
        for f in &tar_ids {
            if zip::has_all_markers(&listing.names, &f.markers) {
                push_match(
                    &mut matches,
                    f,
                    format!("tar members include {}", f.markers.join(", ")),
                );
                tar_matched = true;
            }
        }
        if !tar_matched {
            findings.push(Finding {
                code: "tar-archive".into(),
                detail: format!(
                    "tar archive with {} members, no registry format matched",
                    listing.names.len()
                ),
            });
            structures.insert("tar".into());
        }
        if !listing.problems.is_empty() {
            inconsistent_archive = true;
            findings.push(Finding {
                code: "inconsistent-archive".into(),
                detail: listing.problems.join("; "),
            });
        }
    }

    // --- Decide -----------------------------------------------------------------------
    for m in &matches {
        structures.insert(m.id.clone());
    }
    let polyglot = structures.len() >= 2;
    if polyglot {
        findings.push(Finding {
            code: "polyglot".into(),
            detail: format!(
                "valid as more than one structure: {}",
                structures.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        });
    }

    let extension = name
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()));
    let claims: Vec<&FormatEntry> = extension
        .as_deref()
        .map(|e| registry.claimed_by_extension(e))
        .unwrap_or_default();
    let extension_claims: Vec<String> = claims.iter().map(|f| f.id.clone()).collect();

    // Worst case wins: the highest safety class among the byte matches.
    let primary: Option<&FormatEntry> = matches
        .iter()
        .max_by_key(|m| m.safety_class)
        .and_then(|m| registry.get(&m.id));

    let mut extension_mismatch = false;
    let (format, mut trust) = if let Some(p) = primary {
        if !claims.is_empty() && !matches.iter().any(|m| extension_claims.contains(&m.id)) {
            extension_mismatch = true;
        }
        (
            Some(p),
            Some(if polyglot {
                Trust::Guessed
            } else {
                Trust::Derived
            }),
        )
    } else if let Some(c) = claims.iter().find(|c| {
        matches!(
            c.method,
            Method::ExtensionOnlyOpaque | Method::ProtobufBounded | Method::XmlRoot
        ) && (c.id != "onnx" || crate::onnx::could_be_onnx(&head, len))
    }) {
        findings.push(Finding {
            code: "not-byte-verified".into(),
            detail: format!(
                "{} is recognised by its extension only in this version",
                c.id
            ),
        });
        (Some(*c), Some(Trust::Guessed))
    } else {
        if !claims.is_empty() {
            extension_mismatch = true;
        }
        (None, None)
    };
    if extension_mismatch {
        findings.push(Finding {
            code: "extension-mismatch".into(),
            detail: format!(
                "the extension claims {} but the bytes {}",
                extension_claims.join(" or "),
                if matches.is_empty() {
                    "match no known format".to_string()
                } else {
                    format!(
                        "match {}",
                        matches
                            .iter()
                            .map(|m| m.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            ),
        });
    }

    let mut safety_class = format.map(|f| f.safety_class);
    if polyglot || inconsistent_archive {
        // SECURITY: polyglots and inconsistent archives are treated as able to carry code (UNX-SR-02).
        safety_class = Some(SafetyClass::S2);
    }
    let (mut format_id, mut default_action, mut guidance) = (
        format.map(|f| f.id.clone()),
        format.map(|f| f.default_action.clone()),
        format.and_then(|f| f.guidance.clone()),
    );
    if inconsistent_archive {
        // Page 04 section 3: an inconsistent archive gets no format and no tags.
        format_id = None;
        trust = None;
        default_action = Some("refuse-with-guidance".into());
        guidance = Some("The archive's directory and headers disagree or name paths outside it; it is not opened.".into());
    }
    if format_id.is_none() && !inconsistent_archive {
        findings.push(Finding {
            code: "unknown".into(),
            detail: "no registry format matched; listed for review".into(),
        });
    }
    findings.sort_by(|a, b| a.code.cmp(&b.code));
    findings.dedup();

    Ok(SniffReport {
        format_version: format_version.filter(|_| format_id.as_deref() == Some("nxm-v2")),
        format: format_id,
        trust,
        safety_class,
        default_action,
        guidance,
        matches,
        extension,
        extension_claims,
        extension_mismatch,
        polyglot,
        findings,
    })
}

/// NumPy: plain and object arrays share the magic; the header's `descr` decides.
fn refine_numpy<R: Read + Seek>(
    r: &mut R,
    head: &[u8],
    matches: &mut Vec<FormatMatch>,
) -> Result<()> {
    let has = |m: &Vec<FormatMatch>, id: &str| m.iter().any(|x| x.id == id);
    if !(has(matches, "numpy-npy") && has(matches, "numpy-npy-object")) || head.len() < 10 {
        return Ok(());
    }
    let major = head[6];
    let (hlen, start) = if major == 1 {
        (u64::from(u16::from_le_bytes([head[8], head[9]])), 10u64)
    } else if head.len() >= 12 {
        (
            u64::from(u32::from_le_bytes(head[8..12].try_into().expect("4"))),
            12u64,
        )
    } else {
        (0, 10)
    };
    // SECURITY: the NumPy header is a short dict literal; cap it at 64 KiB (CWE-400).
    let header = read_at(r, start, hlen.min(64 * 1024))?;
    let text = String::from_utf8_lossy(&header);
    let object = text.contains("|O") || text.contains("'O'") || text.contains("\"O\"");
    let drop = if object {
        "numpy-npy"
    } else {
        "numpy-npy-object"
    };
    matches.retain(|m| m.id != drop);
    Ok(())
}

/// Raw pickle: the one-byte 0x80 signature needs a protocol byte 2 to 5 after it.
fn refine_pickle(head: &[u8], matches: &mut Vec<FormatMatch>) {
    let ok = head.len() >= 2 && (2..=5).contains(&head[1]);
    if !ok {
        matches.retain(|m| m.id != "pickle-raw-or-joblib");
    }
}

/// `.umf` composite header fields (`.umf` binary specification section 6.1,
/// `docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md`):
/// the registry already matches the 8-byte `NEXUSUMF` magic; this refinement reads
/// the header's own fields (FORMAT_VER at 8, FLAGS at 12, MANIFEST_OFFSET at 24,
/// MANIFEST_LENGTH at 32) so the evidence names the declared version. A zero
/// FORMAT_VER (which the specification never produces) or a manifest offset inside
/// the 64-byte header contradicts the declared rule, so the byte match is dropped
/// and the file is reported honestly as unrecognised (same pattern as
/// [`refine_pickle`]). Read-only, bounded to the first 40 bytes.
fn refine_umf(head: &[u8], matches: &mut Vec<FormatMatch>) {
    if !matches.iter().any(|m| m.id == "umf-composite") {
        return;
    }
    if head.len() < 12 {
        return; // magic-only file; nothing more can be read
    }
    let ver = u32::from_le_bytes(head[8..12].try_into().expect("4 bytes"));
    if ver == 0 {
        matches.retain(|m| m.id != "umf-composite");
        return;
    }
    let mut evidence = format!("signature at offset 0; UMF FORMAT_VER {ver}");
    if head.len() >= 16 {
        let flags = u32::from_le_bytes(head[12..16].try_into().expect("4 bytes"));
        evidence = format!("{evidence} FLAGS {flags:#010x}");
    }
    if head.len() >= 40 {
        let manifest_off = u64::from_le_bytes(head[24..32].try_into().expect("8 bytes"));
        let manifest_len = u64::from_le_bytes(head[32..40].try_into().expect("8 bytes"));
        evidence =
            format!("{evidence} MANIFEST_OFFSET {manifest_off} MANIFEST_LENGTH {manifest_len}");
        if manifest_off > 0 && manifest_off < 64 {
            // 0x40 is the header end per section 6.1; a manifest placed inside the
            // header contradicts the specification.
            matches.retain(|m| m.id != "umf-composite");
            return;
        }
    }
    for m in matches.iter_mut().filter(|m| m.id == "umf-composite") {
        m.evidence = evidence.clone();
    }
}

#[cfg(test)]
mod tests {
    //! Abuse-case fixtures from page 04 section 13, built in memory.

    use super::*;
    use std::io::Cursor;

    fn sniff(bytes: &[u8], name: &str) -> SniffReport {
        sniff_with(bytes, name, FormatRegistry::builtin())
    }
    fn sniff_with(bytes: &[u8], name: &str, reg: &FormatRegistry) -> SniffReport {
        sniff_reader(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            Path::new(name),
            reg,
            &Limits::default(),
        )
        .unwrap()
    }
    fn gguf() -> Vec<u8> {
        let mut v = b"GGUF\x03\x00\x00\x00".to_vec();
        v.resize(4096, 0);
        v
    }
    fn safetensors(nx: bool) -> Vec<u8> {
        let mut header = if nx {
            br#"{"__metadata__":{"format_profile":"SafeTensors-NX-v1"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#.to_vec()
        } else {
            br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#.to_vec()
        };
        if nx {
            header.resize(4096 - 8, b' ');
        }
        let mut v = (header.len() as u64).to_le_bytes().to_vec();
        v.extend_from_slice(&header);
        v.extend_from_slice(&[0, 0, 128, 63]);
        v
    }
    fn has(r: &SniffReport, code: &str) -> bool {
        r.findings.iter().any(|f| f.code == code)
    }

    #[test]
    fn plain_files_are_identified_with_derived_trust() {
        let r = sniff(&gguf(), "m.gguf");
        assert_eq!(r.format.as_deref(), Some("gguf"));
        assert_eq!(r.trust, Some(Trust::Derived));
        assert!(!r.polyglot && !r.extension_mismatch, "{r:?}");
        assert_eq!(r.safety_class, Some(SafetyClass::S0));

        assert_eq!(
            sniff(&safetensors(false), "a.safetensors")
                .format
                .as_deref(),
            Some("safetensors")
        );
        assert_eq!(
            sniff(&safetensors(true), "a.safetensors").format.as_deref(),
            Some("safetensors-nx")
        );
        // Unknown extension: judged by bytes, no mismatch.
        let r = sniff(&gguf(), "download.part");
        assert_eq!(r.format.as_deref(), Some("gguf"));
        assert!(!r.extension_mismatch);
    }

    #[test]
    fn renamed_pickle_is_flagged_and_classed_s2() {
        // SECURITY: page 04 abuse case "a pickle file renamed to look like safetensors" (UNX-SR-02).
        let r = sniff(
            b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00}\x94.",
            "model.safetensors",
        );
        assert_eq!(r.format.as_deref(), Some("pickle-raw-or-joblib"));
        assert!(r.extension_mismatch);
        assert!(has(&r, "extension-mismatch"));
        assert_eq!(r.safety_class, Some(SafetyClass::S2));
        assert_eq!(r.default_action.as_deref(), Some("refuse-with-guidance"));
        // A lone 0x80 without a protocol byte is not taken for pickle.
        assert_eq!(sniff(b"\x80\x00abc", "x.dat").format, None);
    }

    #[test]
    fn pytorch_zip_and_nemo_tar_are_recognised_by_members() {
        let z = zip::build::zip(
            &[
                ("archive/data.pkl", b"\x80\x02."),
                ("archive/version", b"3"),
            ],
            None,
        );
        let r = sniff(&z, "pytorch_model.bin");
        assert_eq!(r.format.as_deref(), Some("pytorch-zip-pickle"));
        assert_eq!(r.safety_class, Some(SafetyClass::S2));
        assert!(!r.extension_mismatch && !r.polyglot, "{r:?}");

        let t = tar::build::tar(&[
            ("./model_config.yaml", b"a: 1"),
            ("./model_weights.ckpt", b"\x80\x02."),
        ]);
        let r = sniff(&t, "asr.nemo");
        assert_eq!(r.format.as_deref(), Some("nemo-archive"), "{r:?}");

        let t = tar::build::tar(&[("readme.txt", b"hi")]);
        let r = sniff(&t, "x.tar");
        assert!(has(&r, "tar-archive"));
    }

    #[test]
    fn litertlm_and_mediapipe_bundles_are_named_not_unknown() {
        // UNX-FMT-14: the two bundle kinds of page 02 section 3.9 carry a tokenizer
        // and weights inside but their internal layout is not read yet, so they are
        // recognised by extension and named - never shown as unknown.
        let r = sniff(&[0u8; 64], "model.litertlm");
        assert_eq!(r.format.as_deref(), Some("litertlm-bundle"), "{r:?}");
        assert_eq!(r.safety_class, Some(SafetyClass::S1));
        assert_eq!(r.trust, Some(Trust::Guessed));
        assert!(has(&r, "not-byte-verified"), "{r:?}");
        assert!(!r.extension_mismatch && !r.polyglot, "{r:?}");

        let r = sniff(&[0u8; 64], "llm.task");
        assert_eq!(r.format.as_deref(), Some("mediapipe-task-bundle"), "{r:?}");
        assert_eq!(r.safety_class, Some(SafetyClass::S1));
        assert_eq!(r.trust, Some(Trust::Guessed));
        assert!(has(&r, "not-byte-verified"), "{r:?}");
    }

    #[test]
    fn dual_format_files_are_polyglots() {
        // GGUF with a ZIP appended: valid as two structures.
        let mut v = gguf();
        v.extend_from_slice(&zip::build::zip(&[("payload.py", b"print(1)")], None));
        let r = sniff(&v, "m.gguf");
        assert!(r.polyglot, "{r:?}");
        assert_eq!(r.safety_class, Some(SafetyClass::S2));
        assert!(has(&r, "polyglot"));
        // The appended ZIP's offsets do not fit the file, so it is also inconsistent
        // and gets no format at all (page 04 section 3).
        assert!(has(&r, "inconsistent-archive"));
        assert_eq!(r.format, None);

        // HDF5 superblock hidden at offset 512 of a GGUF file.
        let mut v = gguf();
        v[512..520].copy_from_slice(&HDF5_MAGIC);
        let r = sniff(&v, "m.gguf");
        assert!(r.matches.iter().any(|m| m.id == "keras-hdf5-or-v3"));
        assert!(r.polyglot);
        assert_eq!(
            r.format.as_deref(),
            Some("keras-hdf5-or-v3"),
            "worst case wins"
        );

        // .nexus header that declares 128 bytes but the file carries three more pages.
        let mut v = b"NEXUS\x00\x01\x00".to_vec();
        v.resize(64, 0);
        v[20..24].copy_from_slice(&64u32.to_le_bytes());
        v[24..32].copy_from_slice(&64u64.to_le_bytes());
        v.resize(128 + 3 * 4096, 0xAB);
        let r = sniff(&v, "m.nexus");
        assert!(has(&r, "trailing-bytes") && r.polyglot, "{r:?}");
    }

    #[test]
    fn dduf_rules_are_reported_by_the_sniffer() {
        // A conforming DDUF: the marker plus one component with its config.
        let members: Vec<(&str, &[u8])> = vec![
            ("model_index.json", b"{}".as_slice()),
            ("vae/config.json", b"{}".as_slice()),
            ("vae/model.safetensors", b"\x00\x00".as_slice()),
        ];
        let bytes = crate::zip::test_zip(&members);
        let report = sniff(&bytes, "pipeline.dduf");
        assert_eq!(
            report.format.as_deref(),
            Some("dduf-archive"),
            "{:?}",
            report.findings
        );
        assert!(
            report.findings.iter().any(|f| f.code == "dduf-conforms"),
            "{:?}",
            report.findings
        );
        // A violating DDUF: a deflated-looking layout is still stored here;
        // use a nested directory to trip the rules.
        let members: Vec<(&str, &[u8])> = vec![
            ("model_index.json", b"{}".as_slice()),
            ("vae/sub/config.json", b"{}".as_slice()),
            ("vae/sub/model.safetensors", b"\x00\x00".as_slice()),
        ];
        let bytes = crate::zip::test_zip(&members);
        let report = sniff(&bytes, "pipeline.dduf");
        assert_eq!(
            report.format.as_deref(),
            Some("dduf-archive"),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "dduf-rule" && f.detail.contains("dduf-nested-directory")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn inconsistent_archives_get_no_format() {
        let z = zip::build::zip(&[("../../outside/data.pkl", b"x")], None);
        let r = sniff(&z, "evil.pt");
        assert_eq!(r.format, None);
        assert!(has(&r, "inconsistent-archive"));
        assert_eq!(r.safety_class, Some(SafetyClass::S2));
        let z = zip::build::zip(&[("archive/data.pkl", b"x")], Some(&["archive/readme"]));
        assert!(has(&sniff(&z, "m.pt"), "inconsistent-archive"));
    }

    #[test]
    fn unknown_and_extension_only_files() {
        let r = sniff(&[0x41u8; 5000], "m.gguf");
        assert_eq!(r.format, None);
        assert!(r.extension_mismatch && has(&r, "unknown"));
        let r = sniff(&[0x08u8, 0x07, 0x12], "m.onnx");
        assert_eq!(r.format.as_deref(), Some("onnx"));
        assert_eq!(r.trust, Some(Trust::Guessed));
        assert!(has(&r, "not-byte-verified"));
        assert!(sniff(b"", "empty.bin").format.is_none());
        // Bytes that cannot be an ONNX model are not called one because of their name.
        for bytes in [
            &[0x41u8; 5000][..],
            &[0u8; 64],
            b"\x3a\xff\xff\xff\xff\x0fxx",
            b"",
        ] {
            let r = sniff(bytes, "m.onnx");
            assert_eq!(r.format, None, "{:?}", &bytes[..bytes.len().min(8)]);
            assert!(r.extension_mismatch && has(&r, "unknown"));
        }
    }

    #[test]
    fn numpy_object_arrays_are_told_apart() {
        let npy = |descr: &str| {
            let h = format!("{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}");
            let mut v = b"\x93NUMPY\x01\x00".to_vec();
            v.extend_from_slice(&(h.len() as u16).to_le_bytes());
            v.extend_from_slice(h.as_bytes());
            v
        };
        let r = sniff(&npy("<f4"), "a.npy");
        assert_eq!(r.format.as_deref(), Some("numpy-npy"));
        assert!(!r.polyglot);
        let r = sniff(&npy("|O"), "a.npy");
        assert_eq!(r.format.as_deref(), Some("numpy-npy-object"));
        assert_eq!(r.safety_class, Some(SafetyClass::S2));
    }

    #[test]
    fn a_format_is_added_by_data_not_code() {
        // UNX-DOC-09 "Done when": a new magic in the registry is detected with no code change.
        let json = r#"{"schema_version":1,"task_id":"UNX-DOC-09","formats":[{"id":"demo-fmt","name":"Demo","kind":"single-file","extensions":[".demo"],"detection":{"method":"magic-bytes","offset":2,"magic_hex":"cafe","rule":"r"},"safety_class":"S1","planned_tier":"T3","default_action":"inspect-only"}]}"#;
        let reg = FormatRegistry::from_json(json).unwrap();
        let r = sniff_with(b"\x00\x00\xca\xfe rest", "x.demo", &reg);
        assert_eq!(r.format.as_deref(), Some("demo-fmt"));
        assert_eq!(r.safety_class, Some(SafetyClass::S1));
    }

    #[test]
    fn huge_declared_header_is_not_allocated() {
        // SECURITY: a header length of several gigabytes is checked before allocation (UNX-SR-03).
        let mut v = (8u64 << 30).to_le_bytes().to_vec();
        v.extend_from_slice(b"{\"a\":1}");
        let r = sniff(&v, "x.safetensors");
        assert_eq!(r.format, None);
        assert!(r.extension_mismatch);
    }

    #[test]
    fn umf_composite_is_detected_from_registry_data() {
        // The `.umf` entry is registry data (page 02 section 3.9); the 8-byte
        // `NEXUSUMF` magic plus a sane header is recognised and the header fields
        // become evidence (UNX-DOC-09 "Done when").
        let mut v = b"NEXUSUMF".to_vec();
        v.extend_from_slice(&1u32.to_le_bytes()); // FORMAT_VER
        v.extend_from_slice(&0x0157u32.to_le_bytes()); // FLAGS
        v.extend_from_slice(&0x0000_0153u64.to_le_bytes()); // CAPABILITY_BITMASK
        v.extend_from_slice(&64u64.to_le_bytes()); // MANIFEST_OFFSET
        v.extend_from_slice(&96u64.to_le_bytes()); // MANIFEST_LENGTH
        v.resize(4096, 0);
        let r = sniff(&v, "composite.umf");
        assert_eq!(r.format.as_deref(), Some("umf-composite"));
        assert_eq!(r.trust, Some(Trust::Derived));
        assert_eq!(r.safety_class, Some(SafetyClass::S0));
        assert_eq!(r.default_action.as_deref(), Some("inspect-only"));
        let ev = &r
            .matches
            .iter()
            .find(|m| m.id == "umf-composite")
            .unwrap()
            .evidence;
        assert!(ev.contains("FORMAT_VER 1"), "{ev}");
        assert!(ev.contains("MANIFEST_OFFSET 64"), "{ev}");
    }

    #[test]
    fn umf_zero_version_and_header_contradiction_are_refused() {
        // FORMAT_VER 0 is never produced by the specification: the match is dropped
        // and the file is honestly reported as unrecognised.
        let mut v = b"NEXUSUMF".to_vec();
        v.extend_from_slice(&0u32.to_le_bytes());
        v.resize(4096, 0);
        let r = sniff(&v, "fake.umf");
        assert_eq!(r.format, None);
        assert!(r.extension_mismatch);

        // A manifest placed inside the 64-byte header also contradicts section 6.1.
        let mut w = b"NEXUSUMF".to_vec();
        w.extend_from_slice(&1u32.to_le_bytes());
        w.extend_from_slice(&0u32.to_le_bytes());
        w.extend_from_slice(&0u64.to_le_bytes());
        w.extend_from_slice(&16u64.to_le_bytes()); // MANIFEST_OFFSET < 64
        w.resize(4096, 0);
        let r2 = sniff(&w, "broken.umf");
        assert_eq!(r2.format, None);
        assert!(r2.extension_mismatch);
    }

    #[test]
    fn nxm_v21_composite_sectors_are_accounted_without_false_polyglot() {
        let mut buf = vec![0u8; 4096 * 12];
        buf[0..8].copy_from_slice(b"NXM\x00\x02\x00\x00\x00");
        for i in 0..8u64 {
            let b = 48 + (i as usize) * 16;
            buf[b..b + 8].copy_from_slice(&((1 + i) * 4096).to_le_bytes());
            buf[b + 8..b + 16].copy_from_slice(&16u64.to_le_bytes());
        }
        // Page 9 = packed payload, Page 10 = directory, Page 11 = signature (Slot A at 512..640).
        buf[512..520].copy_from_slice(b"NXM21LOC");
        buf[512 + 24..512 + 32].copy_from_slice(&(10u64 * 4096).to_le_bytes());
        buf[512 + 32..512 + 40].copy_from_slice(&128u64.to_le_bytes());
        buf[512 + 72..512 + 80].copy_from_slice(&(11u64 * 4096).to_le_bytes());
        buf[512 + 80..512 + 88].copy_from_slice(&64u64.to_le_bytes());
        buf[512 + 88..512 + 96].copy_from_slice(&(12u64 * 4096).to_le_bytes());

        let r = sniff(&buf, "bundle.nxm");
        assert_eq!(r.format.as_deref(), Some("nxm-v2"));
        assert_eq!(r.format_version.as_deref(), Some("2.1"));
        assert_eq!(r.format_label().as_deref(), Some("nxm-v2.1"));
        assert!(!r.polyglot);

        // The same file without the locator is a plain v2 container.
        let mut plain = buf.clone();
        plain[512..640].fill(0);
        let r_plain = sniff(&plain, "bundle.nxm");
        assert_eq!(r_plain.format_version, None);
        assert_eq!(r_plain.format_label().as_deref(), Some("nxm-v2"));

        // Appending two extra pages past the signature sector MUST still trigger polyglot.
        buf.extend_from_slice(&[0xAAu8; 4096 * 2]);
        let r_extra = sniff(&buf, "bundle.nxm");
        assert!(r_extra.polyglot);
        assert!(has(&r_extra, "trailing-bytes"));
    }
}
