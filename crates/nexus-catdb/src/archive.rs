//! File: crates/nexus-catdb/src/archive.rs
//!
//! Purpose: DBA-4 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): sealed `.dbrt` / partition archives
//! with per-extent SHA-256 digests, a hash-chained previous seal (`prev_seal_sha256`), and
//! optional Ed25519 signatures. Implements the Ledger-SQLite archive tier + HistoryTest/SQLite-NX
//! seal-chain pattern so archived category partitions can be moved to cold storage, shared when
//! non-private, verified before re-attaching, and rejected fail-closed on any tampering.
//!
//! Binary layout (`DBAR\0\1\0\0`):
//!   - `0..8`      magic `DBAR\0\x01\0\0`
//!   - `8..16`     little-endian u64 envelope JSON byte length `H` (`<= MAX_ARCHIVE_HEADER`)
//!   - `16..16+H`  UTF-8 JSON `ArchiveEnvelope { body, manifest_sha256, public_key, signature }`, plus
//!     `pq_alg`, `pq_public_key`, `pq_signature` in envelope v2 (NTI-106, see below)
//!   - `align4096` page-aligned extent payloads concatenated in ascending offset order
//!
//! Inputs: untrusted archive files on attach/verify, trusted key list, expected previous seal SHA-256.
//! Outputs: verified `ArchiveManifest` or raw verified extent bytes; atomic sealed `.dbar` files.
//!
//! Security controls:
//! - CWE-20 / CWE-125 / CWE-190 / CWE-400: bounded header length read BEFORE allocating or parsing
//!   JSON; checked extent arithmetic (`offset + nbytes <= file_len`), monotonic non-overlapping
//!   page-aligned extents, strict `deny_unknown_fields`, safe name allow-lists (`CWE-22`).
//! - CWE-345 / CWE-347 / NIST SI-7: Ed25519 signature verified over exact `body` bytes BEFORE
//!   trusting any metadata when signed or when `trusted_keys` is provided; `manifest_sha256` and
//!   every extent's SHA-256 verified before use.
//! - NTI-106 hybrid post-quantum (envelope v2): a signed archive also carries an ML-DSA-65 (FIPS 204)
//!   signature; both signatures cover `nexus_pq_sign::hybrid::message("nexus-catdb-archive", ...)`
//!   (both public keys + body) and both must verify. New signed archives are v2; signed v1 archives
//!   still verify unless the person sets `NEXUS_REQUIRE_PQ=1` (`pq_required`). Unsigned archives are
//!   unchanged (integrity by seal chain only; refused whenever `trusted_keys` is given).
//! - CWE-359 / NIST AC-3: private partitions are refused when sealing with `for_sharing = true`.
//! - CWE-59 / CWE-367 / CWE-732: atomic `create_new` `.tmp` file (mode 0600 on Unix), synced,
//!   renamed; symlinks refused on both write and read.
//! - CWE-209: fixed error codes via `CatDbError`.
//!
//! Dependencies: sha2, hex, serde, serde_json, ring, nexus-pq-sign (ML-DSA-65 + the hybrid envelope).

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use nexus_pq_sign::hybrid::{self, Policy, Presented, Refusal};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lesson_bundle::{load_or_create_key, load_or_create_pq_key};
use crate::{validate_db_name, CatDbError};

/// Binary magic header of a sealed partition archive (`DBA-4`).
pub const DBAR_MAGIC: [u8; 8] = *b"DBAR\x00\x01\x00\x00";
/// Page alignment for extent offsets inside the archive file.
pub const DBAR_ALIGN: u64 = 4096;
/// Current archive format version.
pub const DBAR_FORMAT: u32 = 1;
/// Hybrid signature domain label of sealed archives (inside the signed message; NTI-106).
pub const ARCHIVE_SIG_DOMAIN: &str = "nexus-catdb-archive";
/// Maximum JSON envelope length (4 MiB, CWE-400).
pub const MAX_ARCHIVE_HEADER: u64 = 4 * 1024 * 1024;
/// Maximum number of extents per archive (CWE-400).
pub const MAX_ARCHIVE_EXTENTS: usize = 256;
/// Maximum single archive file size (1 GiB, CWE-400).
pub const MAX_ARCHIVE_BYTES: u64 = 1 << 30;
/// Placeholder length for computing header alignment safely before final offsets are written.
const PLACEHOLDER_U64: u64 = 1_000_000_000_000;

/// One named, SHA-256 verified byte extent inside a sealed archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveExtentEntry {
    pub name: String,
    pub offset: u64,
    pub nbytes: u64,
    pub sha256: String,
}

/// Signed/hashed archive manifest payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBody {
    pub format: u32,
    pub archive_id: String,
    pub created_at: i64,
    pub partition_id: String,
    pub is_private: bool,
    pub prev_seal_sha256: Option<String>,
    pub extents: Vec<ArchiveExtentEntry>,
}

/// Header JSON stored verbatim in bytes `16..16+H`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveEnvelope {
    pub body: String,
    pub manifest_sha256: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    /// Envelope v2 (NTI-106): `ml-dsa-65`; the three pq fields are present together, and only when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// Envelope v2: ML-DSA-65 public key (3,904 lowercase hex characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// Envelope v2: ML-DSA-65 signature over the hybrid message (6,618 lowercase hex characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// Output summary produced by [`seal_archive`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SealReport {
    pub path: String,
    pub seal_sha256: String,
    pub bytes: u64,
    pub extents: usize,
    pub signed: bool,
    pub public_key: Option<String>,
    /// Key id of the ML-DSA-65 key when the archive is hybrid-signed (NTI-106).
    pub pq_key_id: Option<String>,
}

/// Verified archive header returned by [`verify_archive`] / [`verify_and_attach_archive`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VerifiedArchive {
    pub seal_sha256: String,
    pub publisher_key: Option<String>,
    /// Key id of the publisher's ML-DSA-65 key when the archive is hybrid-signed (NTI-106).
    pub pq_key_id: Option<String>,
    pub body: ArchiveBody,
}

/// Named payload slice to pack into a sealed archive.
#[derive(Debug, Clone)]
pub struct ArchiveInputExtent<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

/// Validates an extent identifier inside an archive (allow-listed safe ASCII, no slashes/dots traversal, CWE-22).
fn check_extent_name(name: &str) -> Result<&str, CatDbError> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(CatDbError("bad_name"));
    }
    Ok(name)
}

fn check_sha256_hex(h: &str) -> Result<(), CatDbError> {
    if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CatDbError("bad_archive"));
    }
    Ok(())
}

fn align_up(n: u64, align: u64) -> Result<u64, CatDbError> {
    let rem = n % align;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(align - rem).ok_or(CatDbError("too_large"))
    }
}

/// Seals extents into an atomic `.dbar` archive file with optional Ed25519 signature and
/// hash-chained `prev_seal_sha256`.
///
/// * `out`: target file path (never overwritten if symlink; created atomically via sibling `.tmp`).
/// * `for_sharing`: when `true`, refuses `is_private == true` (`CWE-359` deny sharing private partitions).
/// * `sign_key_dir`: when `Some(dir)`, signs the archive body with `lessons-signing.key` (Ed25519) AND
///   `lessons-signing-mldsa65.pk8` (ML-DSA-65) in `dir`: envelope v2, both signatures required (NTI-106).
pub fn seal_archive(
    out: &Path,
    archive_id: &str,
    partition_id: &str,
    created_at: i64,
    is_private: bool,
    for_sharing: bool,
    prev_seal_sha256: Option<&str>,
    extents: &[ArchiveInputExtent<'_>],
    sign_key_dir: Option<&Path>,
) -> Result<SealReport, CatDbError> {
    if is_private && for_sharing {
        return Err(CatDbError("private_partition"));
    }
    validate_db_name(archive_id)?;
    validate_db_name(partition_id)?;
    if extents.is_empty() || extents.len() > MAX_ARCHIVE_EXTENTS {
        return Err(CatDbError("bad_archive"));
    }
    if let Some(prev) = prev_seal_sha256 {
        check_sha256_hex(prev)?;
    }

    let mut seen_names = std::collections::BTreeSet::new();
    let mut total_payload = 0u64;
    let mut placeholder_extents = Vec::with_capacity(extents.len());
    let mut digests = Vec::with_capacity(extents.len());
    for ext in extents {
        let name = check_extent_name(ext.name)?;
        if !seen_names.insert(name) {
            return Err(CatDbError("bad_archive"));
        }
        let nbytes = ext.data.len() as u64;
        total_payload = total_payload
            .checked_add(align_up(nbytes, DBAR_ALIGN)?)
            .ok_or(CatDbError("too_large"))?;
        if total_payload > MAX_ARCHIVE_BYTES {
            return Err(CatDbError("too_large"));
        }
        let digest = hex::encode(Sha256::digest(ext.data));
        digests.push(digest.clone());
        placeholder_extents.push(ArchiveExtentEntry {
            name: name.to_string(),
            offset: PLACEHOLDER_U64,
            nbytes,
            sha256: digest,
        });
    }

    // Keys are loaded once; the envelope is built twice (placeholder offsets, then the real ones).
    let keys = match sign_key_dir {
        Some(dir) => Some((load_or_create_key(dir)?, load_or_create_pq_key(dir)?)),
        None => None,
    };
    let make_envelope = |entries: Vec<ArchiveExtentEntry>| -> Result<Vec<u8>, CatDbError> {
        let body = ArchiveBody {
            format: DBAR_FORMAT,
            archive_id: archive_id.to_string(),
            created_at,
            partition_id: partition_id.to_string(),
            is_private,
            prev_seal_sha256: prev_seal_sha256.map(str::to_string),
            extents: entries,
        };
        let body_json = serde_json::to_string(&body).map_err(|_| CatDbError("encode"))?;
        let manifest_sha256 = hex::encode(Sha256::digest(body_json.as_bytes()));
        let env = match &keys {
            Some((ed, pq)) => {
                // SECURITY: hybrid v2, Ed25519 + ML-DSA-65 over the same domain-separated bytes (NTI-106).
                let s = hybrid::sign(ARCHIVE_SIG_DOMAIN, ed, Some(pq), body_json.as_bytes())
                    .map_err(|_| CatDbError("bad_key"))?;
                ArchiveEnvelope {
                    body: body_json,
                    manifest_sha256,
                    public_key: Some(s.public_key),
                    signature: Some(s.signature),
                    pq_alg: s.pq_alg,
                    pq_public_key: s.pq_public_key,
                    pq_signature: s.pq_signature,
                }
            }
            None => ArchiveEnvelope {
                body: body_json,
                manifest_sha256,
                public_key: None,
                signature: None,
                pq_alg: None,
                pq_public_key: None,
                pq_signature: None,
            },
        };
        serde_json::to_vec(&env).map_err(|_| CatDbError("encode"))
    };

    let probe_bytes = make_envelope(placeholder_extents)?;
    let probe_end = 16u64
        .checked_add(probe_bytes.len() as u64)
        .ok_or(CatDbError("too_large"))?;
    let mut cursor = align_up(probe_end, DBAR_ALIGN)?;

    let mut final_entries = Vec::with_capacity(extents.len());
    for (i, ext) in extents.iter().enumerate() {
        let nbytes = ext.data.len() as u64;
        final_entries.push(ArchiveExtentEntry {
            name: ext.name.to_string(),
            offset: cursor,
            nbytes,
            sha256: digests[i].clone(),
        });
        cursor = align_up(
            cursor.checked_add(nbytes).ok_or(CatDbError("too_large"))?,
            DBAR_ALIGN,
        )?;
    }

    let env_bytes = make_envelope(final_entries.clone())?;
    let actual_end = 16u64
        .checked_add(env_bytes.len() as u64)
        .ok_or(CatDbError("too_large"))?;
    if actual_end > final_entries[0].offset || env_bytes.len() as u64 > MAX_ARCHIVE_HEADER {
        return Err(CatDbError("too_large"));
    }

    // Parse back envelope hashes cleanly for SealReport
    let parsed_env: ArchiveEnvelope =
        serde_json::from_slice(&env_bytes).map_err(|_| CatDbError("encode"))?;

    // SECURITY: refuse symlink destination and write via exclusive sibling temp file (CWE-59, CWE-732).
    if let Ok(m) = fs::symlink_metadata(out) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(CatDbError("not_a_file"));
        }
    }
    let parent = out.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|_| CatDbError("io"))?;
    let tmp_name = format!(
        ".{}.{}.dbar.tmp",
        out.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive"),
        std::process::id()
    );
    let tmp = parent.join(tmp_name);
    let _ = fs::remove_file(&tmp);

    let write_res: Result<(), CatDbError> = (|| {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|_| CatDbError("io"))?;
        f.write_all(&DBAR_MAGIC).map_err(|_| CatDbError("io"))?;
        f.write_all(&(env_bytes.len() as u64).to_le_bytes())
            .map_err(|_| CatDbError("io"))?;
        f.write_all(&env_bytes).map_err(|_| CatDbError("io"))?;
        let mut written = actual_end;
        let zeros = [0u8; 4096];
        for (i, ext) in extents.iter().enumerate() {
            let target = final_entries[i].offset;
            while written < target {
                let step = ((target - written) as usize).min(zeros.len());
                f.write_all(&zeros[..step]).map_err(|_| CatDbError("io"))?;
                written += step as u64;
            }
            f.write_all(ext.data).map_err(|_| CatDbError("io"))?;
            written += ext.data.len() as u64;
        }
        f.sync_all().map_err(|_| CatDbError("io"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if fs::rename(&tmp, out).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(CatDbError("io"));
    }

    Ok(SealReport {
        path: out.display().to_string(),
        seal_sha256: parsed_env.manifest_sha256,
        bytes: cursor,
        extents: extents.len(),
        signed: parsed_env.signature.is_some(),
        public_key: parsed_env.public_key,
        pq_key_id: parsed_env
            .pq_public_key
            .as_deref()
            .map(nexus_pq_sign::mldsa::key_id_hex),
    })
}

/// Validates and verifies a sealed archive file from disk (`CWE-345`, `CWE-347`, `CWE-354`).
///
/// Refuses symlinks, malformed headers, untrusted or corrupted Ed25519 signatures, broken
/// `prev_seal_sha256` links (when `expected_prev_seal` is provided), overlapping/unaligned extents,
/// and any extent whose SHA-256 fails to match the manifest. The post-quantum policy comes from
/// `NEXUS_REQUIRE_PQ` (see [`verify_and_attach_archive_with`]).
pub fn verify_and_attach_archive(
    path: &Path,
    expected_prev_seal: Option<&str>,
    trusted_keys: &[String],
) -> Result<VerifiedArchive, CatDbError> {
    verify_and_attach_archive_with(path, expected_prev_seal, trusted_keys, Policy::from_env())
}

/// [`verify_and_attach_archive`] with an explicit post-quantum policy (NTI-106): a v2 (hybrid) signature
/// needs both halves; a v1 signature is refused with `pq_required` when `policy.require_pq`.
pub fn verify_and_attach_archive_with(
    path: &Path,
    expected_prev_seal: Option<&str>,
    trusted_keys: &[String],
    policy: Policy,
) -> Result<VerifiedArchive, CatDbError> {
    let bad = CatDbError("bad_archive");
    let meta = fs::symlink_metadata(path).map_err(|_| CatDbError("not_found"))?;
    if !meta.file_type().is_file() {
        return Err(CatDbError("not_a_file"));
    }
    let file_len = meta.len();
    if !(16..=MAX_ARCHIVE_BYTES).contains(&file_len) {
        return Err(bad);
    }

    let mut f = File::open(path).map_err(|_| CatDbError("io"))?;
    let mut prefix = [0u8; 16];
    f.read_exact(&mut prefix).map_err(|_| bad)?;
    if prefix[..8] != DBAR_MAGIC {
        return Err(bad);
    }
    let hlen = u64::from_le_bytes(prefix[8..16].try_into().map_err(|_| bad)?);
    // SECURITY: cap JSON header before allocation (CWE-400).
    if hlen == 0 || hlen > MAX_ARCHIVE_HEADER || hlen.saturating_add(16) > file_len {
        return Err(bad);
    }
    let mut env_buf = vec![0u8; hlen as usize];
    f.read_exact(&mut env_buf).map_err(|_| bad)?;

    let env: ArchiveEnvelope = serde_json::from_slice(&env_buf).map_err(|_| bad)?;
    check_sha256_hex(&env.manifest_sha256)?;
    let actual_manifest_sha = hex::encode(Sha256::digest(env.body.as_bytes()));
    if actual_manifest_sha != env.manifest_sha256 {
        return Err(bad);
    }

    // SECURITY: verify the signature(s) over raw `body` BEFORE parsing body JSON (CWE-347); in v2 the
    // Ed25519 AND the ML-DSA-65 signature must both verify (NTI-106).
    let (publisher_key, pq_key_id) = match (&env.public_key, &env.signature) {
        (Some(pk_hex), Some(sig_hex)) => {
            let checked = hybrid::verify(
                ARCHIVE_SIG_DOMAIN,
                Presented {
                    public_key: pk_hex,
                    signature: sig_hex,
                    pq_alg: env.pq_alg.as_deref(),
                    pq_public_key: env.pq_public_key.as_deref(),
                    pq_signature: env.pq_signature.as_deref(),
                },
                env.body.as_bytes(),
                policy,
            )
            .map_err(|r| match r {
                Refusal::PqRequired => CatDbError("pq_required"),
                Refusal::Malformed | Refusal::BadSignature => bad,
            })?;
            let pk_lc = checked.public_key;
            if !trusted_keys.is_empty()
                && !trusted_keys.iter().any(|k| k.eq_ignore_ascii_case(&pk_lc))
            {
                return Err(CatDbError("untrusted_publisher"));
            }
            (Some(pk_lc), checked.pq_key_id)
        }
        (None, None) => {
            // SECURITY: pq fields without a classical signature are malformed (never "unsigned").
            if env.pq_alg.is_some() || env.pq_public_key.is_some() || env.pq_signature.is_some() {
                return Err(bad);
            }
            if !trusted_keys.is_empty() {
                return Err(CatDbError("untrusted_publisher"));
            }
            (None, None)
        }
        _ => return Err(bad),
    };

    let body: ArchiveBody = serde_json::from_str(&env.body).map_err(|_| bad)?;
    if body.format != DBAR_FORMAT
        || body.extents.is_empty()
        || body.extents.len() > MAX_ARCHIVE_EXTENTS
    {
        return Err(bad);
    }
    validate_db_name(&body.archive_id)?;
    validate_db_name(&body.partition_id)?;
    if let Some(prev) = &body.prev_seal_sha256 {
        check_sha256_hex(prev)?;
    }
    if let Some(exp) = expected_prev_seal {
        check_sha256_hex(exp)?;
        if body.prev_seal_sha256.as_deref() != Some(exp) {
            return Err(CatDbError("seal_chain_mismatch"));
        }
    }

    let data_floor = 16u64.checked_add(hlen).ok_or(bad)?;
    let mut prev_end = data_floor;
    let mut seen_names = std::collections::BTreeSet::new();
    let mut reader = BufReader::new(f);
    let mut chunk = [0u8; 64 * 1024];

    for ext in &body.extents {
        let clean = check_extent_name(&ext.name)?;
        if !seen_names.insert(clean) {
            return Err(bad);
        }
        check_sha256_hex(&ext.sha256)?;
        if ext.offset % DBAR_ALIGN != 0 || ext.offset < prev_end {
            return Err(bad);
        }
        let end = ext.offset.checked_add(ext.nbytes).ok_or(bad)?;
        if end > file_len {
            return Err(bad);
        }
        reader
            .seek(SeekFrom::Start(ext.offset))
            .map_err(|_| CatDbError("io"))?;
        let mut hasher = Sha256::new();
        let mut rem = ext.nbytes;
        while rem > 0 {
            let take = (rem as usize).min(chunk.len());
            reader.read_exact(&mut chunk[..take]).map_err(|_| bad)?;
            hasher.update(&chunk[..take]);
            rem -= take as u64;
        }
        let got = hex::encode(hasher.finalize());
        if got != ext.sha256 {
            return Err(CatDbError("corrupt_extent"));
        }
        prev_end = end;
    }

    Ok(VerifiedArchive {
        seal_sha256: env.manifest_sha256,
        publisher_key,
        pq_key_id,
        body,
    })
}

/// Reads the verified bytes of one named extent from an archive file.
pub fn read_verified_extent(
    path: &Path,
    extent_name: &str,
    expected_prev_seal: Option<&str>,
    trusted_keys: &[String],
) -> Result<(VerifiedArchive, Vec<u8>), CatDbError> {
    let verified = verify_and_attach_archive(path, expected_prev_seal, trusted_keys)?;
    let entry = verified
        .body
        .extents
        .iter()
        .find(|e| e.name == extent_name)
        .ok_or(CatDbError("not_found"))?;
    if entry.nbytes > MAX_ARCHIVE_BYTES {
        return Err(CatDbError("too_large"));
    }
    let mut f = File::open(path).map_err(|_| CatDbError("io"))?;
    f.seek(SeekFrom::Start(entry.offset))
        .map_err(|_| CatDbError("io"))?;
    let mut buf = vec![0u8; entry.nbytes as usize];
    f.read_exact(&mut buf).map_err(|_| CatDbError("io"))?;
    if hex::encode(Sha256::digest(&buf)) != entry.sha256 {
        return Err(CatDbError("corrupt_extent"));
    }
    Ok((verified, buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!("nexus_catdb_arch_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn seal_chain_tamper_fuzz_and_privacy_controls() {
        let dir = temp_dir("chain");
        let a1 = dir.join("arch1.dbar");
        let a2 = dir.join("arch2.dbar");

        // Private partition cannot be sealed for sharing (CWE-359).
        assert_eq!(
            seal_archive(
                &a1,
                "arch_1",
                "part_priv",
                1000,
                true,
                true,
                None,
                &[ArchiveInputExtent {
                    name: "part.sqlite",
                    data: b"secret-private"
                }],
                None,
            )
            .unwrap_err(),
            CatDbError("private_partition")
        );

        let r1 = seal_archive(
            &a1,
            "arch_1",
            "science_space",
            1000,
            false,
            true,
            None,
            &[ArchiveInputExtent {
                name: "part.sqlite",
                data: b"partition-one-payload-bytes",
            }],
            Some(&dir),
        )
        .unwrap();
        assert!(r1.signed);
        let pk = r1.public_key.clone().unwrap();

        let r2 = seal_archive(
            &a2,
            "arch_2",
            "science_space",
            2000,
            false,
            true,
            Some(&r1.seal_sha256),
            &[
                ArchiveInputExtent {
                    name: "part.sqlite",
                    data: b"partition-two-payload",
                },
                ArchiveInputExtent {
                    name: "extents.dbex",
                    data: &[42u8; 5000],
                },
            ],
            Some(&dir),
        )
        .unwrap();

        // Trusted verify succeeds along the seal chain.
        let (v2, payload) = read_verified_extent(
            &a2,
            "extents.dbex",
            Some(&r1.seal_sha256),
            std::slice::from_ref(&pk),
        )
        .unwrap();
        assert_eq!(v2.seal_sha256, r2.seal_sha256);
        assert_eq!(payload, vec![42u8; 5000]);

        // Untrusted key refused.
        assert_eq!(
            verify_and_attach_archive(&a2, Some(&r1.seal_sha256), &["00".repeat(32)]).unwrap_err(),
            CatDbError("untrusted_publisher")
        );
        // Wrong previous seal refused.
        assert_eq!(
            verify_and_attach_archive(&a2, Some(&"ff".repeat(32)), std::slice::from_ref(&pk))
                .unwrap_err(),
            CatDbError("seal_chain_mismatch")
        );

        // Bit-flip inside extent refused fail-closed.
        let mut raw = fs::read(&a2).unwrap();
        let last = raw.len() - 10;
        raw[last] ^= 0x01;
        let bad_payload = dir.join("bad_payload.dbar");
        fs::write(&bad_payload, &raw).unwrap();
        assert_eq!(
            verify_and_attach_archive(&bad_payload, None, std::slice::from_ref(&pk)).unwrap_err(),
            CatDbError("corrupt_extent")
        );

        // Truncated archive refused.
        let trunc = dir.join("trunc.dbar");
        fs::write(&trunc, &raw[..12]).unwrap();
        assert_eq!(
            verify_and_attach_archive(&trunc, None, &[]).unwrap_err(),
            CatDbError("bad_archive")
        );

        // Deterministic fuzz of header bytes: never panics, always refuses cleanly.
        for seed in 1u64..64 {
            let mut fuzzed = vec![0u8; 256];
            fuzzed[..8].copy_from_slice(&DBAR_MAGIC);
            let hlen = (seed * 37) % 240;
            fuzzed[8..16].copy_from_slice(&hlen.to_le_bytes());
            for (idx, b) in fuzzed[16..].iter_mut().enumerate() {
                *b = ((seed.wrapping_mul(131) + idx as u64 * 17) & 0xff) as u8;
            }
            let fp = dir.join(format!("fuzz_{seed}.dbar"));
            fs::write(&fp, &fuzzed).unwrap();
            assert!(verify_and_attach_archive(&fp, None, &[]).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
