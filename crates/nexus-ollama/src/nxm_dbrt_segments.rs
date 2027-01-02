//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-ollama/src/nxm_dbrt_segments.rs
// Purpose: DBA-8 & EMB-14 `.nxm` carrier (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): carries
//          `.dbrt` category/classifier/catalog stores (segment 4) and optional `nexus-embodb-pack-v1`
//          faculty packs (segment 5) inside an `.nxm` v2 8-segment page-aligned container alongside
//          a runnable `.nexus` model core (segment 2), verified by Page 0's `global_merkle_root`.
// Inputs:  untrusted `.nxm` v2 file bytes; verified dense `.nexus` payload + `.dbrt` + optional pack.
// Outputs: atomic `.nxm` v2 carrier file; `NxmDbrtOpened` exposing verified segment byte slices.
// Security controls:
//   - CWE-20 / CWE-125 / CWE-190 / CWE-400: 4096-byte page alignment, non-overlapping segment
//     intervals checked inside EOF, size caps (`MAX_SEGMENT_BYTES`), `deny_unknown_fields` on
//     superblock extension tags.
//   - CWE-345 / CWE-354 / NIST SI-7: Page 0 `global_merkle_root` recomputed with
//     `compute_nxm_segments_root` and per-segment SHA-256 checked before returning `.dbrt` or
//     `embodb` pack bytes.
//   - CWE-59 / CWE-367 / CWE-732 / CWE-436: symlink refusal, `.nxm` extension enforcement,
//     exclusive `.tmp` creation (mode 0600 on Unix), synced rename.
// Dependencies: sha2, hex, serde_json, crate::{error, nexus_format, safetensors_nx, universal}.
// =============================================================================

//! Carry `.dbrt` stores and `embodb` packs inside `.nxm` v2 containers (`DBA-8`, `EMB-14`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{fmt_err, Error, Result};
use crate::safetensors_nx::{NXM_V2_MAGIC, SAFETENSORS_NX_PAGE_ALIGNMENT};
use crate::universal::{compute_nxm_segments_root, UniversalContainer, NXM_COMPILED_MERKLE_SCHEME};

/// Default `.nxm` v2 segment carrying a `.dbrt` store / catalog / partitions bundle (`DBA-8`).
pub const DBRT_SEGMENT_INDEX: usize = 4;
/// Default `.nxm` v2 segment carrying a signed `nexus-embodb-pack-v1` (`EMB-14`).
pub const EMBODB_PACK_SEGMENT_INDEX: usize = 5;
/// Maximum payload accepted in segment 4 or 5 (256 MiB, CWE-400).
pub const MAX_CARRIER_SEGMENT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NxmDbrtSummary {
    pub file_bytes: u64,
    pub merkle_root_hex: String,
    pub core_bytes: u64,
    pub dbrt_segment: usize,
    pub dbrt_bytes: u64,
    pub dbrt_sha256: String,
    pub embodb_segment: Option<usize>,
    pub embodb_bytes: u64,
    pub embodb_sha256: Option<String>,
}

/// Extracted & Merkle-verified carrier slices from an `.nxm` v2 file.
#[derive(Debug, Clone)]
pub struct NxmDbrtSegments {
    pub summary: NxmDbrtSummary,
    pub dbrt_bytes: Vec<u8>,
    pub embodb_pack_bytes: Option<Vec<u8>>,
}

fn align_page(len: u64) -> Result<u64> {
    let p = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
    if len == 0 {
        return Ok(0);
    }
    let rem = len % p;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(p - rem)
            .ok_or_else(|| Error::Format(".nxm segment alignment overflow".into()))
    }
}

/// Packages a core `.nexus` v1 blob (SEG 2), a `.dbrt` blob (SEG 4), and an optional
/// `nexus-embodb-pack-v1` blob (SEG 5) into an `.nxm` v2 8-segment container verifiable by
/// [`UniversalContainer::open`] and [`open_nxm_dbrt_segments`].
pub fn write_nxm_with_dbrt_segments(
    out: &Path,
    core_nexus_v1: &[u8],
    dbrt_bytes: &[u8],
    embodb_pack_bytes: Option<&[u8]>,
) -> Result<NxmDbrtSummary> {
    if out
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("nxm"))
        != Some(true)
    {
        return fmt_err("carrier output path must end in `.nxm`");
    }
    if dbrt_bytes.is_empty() || dbrt_bytes.len() as u64 > MAX_CARRIER_SEGMENT_BYTES {
        return fmt_err("invalid or oversized .dbrt payload for .nxm segment");
    }
    if let Some(pk) = embodb_pack_bytes {
        if pk.is_empty() || pk.len() as u64 > MAX_CARRIER_SEGMENT_BYTES {
            return fmt_err("invalid or oversized embodb pack payload for .nxm segment");
        }
    }

    let dbrt_sha = hex::encode(Sha256::digest(dbrt_bytes));
    let pack_slice = embodb_pack_bytes.unwrap_or(&[]);
    let pack_sha = embodb_pack_bytes.map(|b| hex::encode(Sha256::digest(b)));

    let seg0 = serde_json::to_vec(&serde_json::json!({
        "format": "nxm-v2",
        "merkle_scheme": NXM_COMPILED_MERKLE_SCHEME,
        "dbrt_segment": DBRT_SEGMENT_INDEX,
        "dbrt_sha256": dbrt_sha,
        "embodb_pack_segment": embodb_pack_bytes.map(|_| EMBODB_PACK_SEGMENT_INDEX),
        "embodb_pack_sha256": pack_sha,
    }))
    .map_err(|e| Error::Format(e.to_string()))?;
    let seg1 = serde_json::to_vec(&serde_json::json!({
        "format": "nxm-dag-v1",
        "carrier": "dbrt-segments",
    }))
    .map_err(|e| Error::Format(e.to_string()))?;

    let segs: [&[u8]; 8] = [
        &seg0,
        &seg1,
        core_nexus_v1,
        &[],
        dbrt_bytes,
        pack_slice,
        &[],
        &[],
    ];

    let page = SAFETENSORS_NX_PAGE_ALIGNMENT as u64;
    let mut cursor = page;
    let mut offsets = [0u64; 8];
    let mut lens = [0u64; 8];
    let mut digests = [[0u8; 32]; 8];

    for i in 0..8 {
        digests[i] = Sha256::digest(segs[i]).into();
        lens[i] = segs[i].len() as u64;
        if lens[i] > 0 {
            offsets[i] = cursor;
            cursor = cursor
                .checked_add(align_page(lens[i])?)
                .ok_or_else(|| Error::Format(".nxm total size overflow".into()))?;
        }
    }

    let root = compute_nxm_segments_root(&digests, 0);

    if let Ok(m) = fs::symlink_metadata(out) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return fmt_err("refusing symlink or non-regular output");
        }
    }
    if let Some(p) = out.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = out.with_file_name(format!(
        ".{}.{}.nxm.tmp",
        out.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("carrier"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);

    let res: Result<()> = (|| {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        let mut page0 = Vec::with_capacity(SAFETENSORS_NX_PAGE_ALIGNMENT);
        page0.extend_from_slice(&NXM_V2_MAGIC);
        page0.push(0); // enc_mask
        page0.extend_from_slice(&[0u8; 7]);
        page0.extend_from_slice(&root);
        for i in 0..8 {
            page0.extend_from_slice(&offsets[i].to_le_bytes());
            page0.extend_from_slice(&lens[i].to_le_bytes());
        }
        page0.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0);
        f.write_all(&page0)?;

        let zeros = vec![0u8; SAFETENSORS_NX_PAGE_ALIGNMENT];
        for i in 0..8 {
            if lens[i] > 0 {
                f.write_all(segs[i])?;
                let padded = align_page(lens[i])? as usize;
                let pad = padded - segs[i].len();
                if pad > 0 {
                    f.write_all(&zeros[..pad])?;
                }
            }
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, out).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;

    Ok(NxmDbrtSummary {
        file_bytes: cursor,
        merkle_root_hex: hex::encode(root),
        core_bytes: core_nexus_v1.len() as u64,
        dbrt_segment: DBRT_SEGMENT_INDEX,
        dbrt_bytes: dbrt_bytes.len() as u64,
        dbrt_sha256: dbrt_sha,
        embodb_segment: embodb_pack_bytes.map(|_| EMBODB_PACK_SEGMENT_INDEX),
        embodb_bytes: pack_slice.len() as u64,
        embodb_sha256: pack_sha,
    })
}

/// Opens an `.nxm` v2 carrier via `UniversalContainer::open` (which verifies the global
/// Page 0 Merkle root over all 8 segments) and extracts the verified `.dbrt` and optional
/// `nexus-embodb-pack-v1` slices after re-checking their SHA-256 commitments in SEG 0.
pub fn open_nxm_dbrt_segments(path: &Path) -> Result<NxmDbrtSegments> {
    let uc = UniversalContainer::open(path)?;
    let opened = match uc {
        UniversalContainer::NxmV2(o) => o,
        _ => return fmt_err("expected an .nxm v2 container"),
    };
    let seg0: serde_json::Value = serde_json::from_str(&opened.seg0_superblock_json)
        .map_err(|_| Error::Format("invalid SEG 0 superblock JSON".into()))?;
    let dbrt_idx = seg0["dbrt_segment"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&i| i < 8)
        .ok_or_else(|| Error::Format("missing or invalid dbrt_segment index in SEG 0".into()))?;
    let dbrt_exp_sha = seg0["dbrt_sha256"]
        .as_str()
        .ok_or_else(|| Error::Format("missing dbrt_sha256 in SEG 0".into()))?
        .to_string();

    let (off4, len4) = opened.segment_extents[dbrt_idx];
    if off4 == 0 || len4 == 0 || len4 > MAX_CARRIER_SEGMENT_BYTES {
        return fmt_err("absent or oversized .dbrt segment");
    }

    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(off4))?;
    let mut dbrt_bytes = vec![0u8; len4 as usize];
    f.read_exact(&mut dbrt_bytes)?;
    let dbrt_actual = hex::encode(Sha256::digest(&dbrt_bytes));
    if dbrt_actual != dbrt_exp_sha {
        return Err(Error::Digest {
            what: format!("segment_{dbrt_idx}.dbrt"),
            expected: dbrt_exp_sha,
            actual: dbrt_actual,
        });
    }

    let emb_idx_opt = seg0["embodb_pack_segment"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&i| i < 8);
    let mut emb_bytes_opt = None;
    let mut emb_sha_opt = None;
    let mut emb_len = 0u64;

    if let Some(eidx) = emb_idx_opt {
        let exp = seg0["embodb_pack_sha256"]
            .as_str()
            .ok_or_else(|| Error::Format("missing embodb_pack_sha256 in SEG 0".into()))?
            .to_string();
        let (off_e, len_e) = opened.segment_extents[eidx];
        if off_e == 0 || len_e == 0 || len_e > MAX_CARRIER_SEGMENT_BYTES {
            return fmt_err("absent or oversized embodb pack segment");
        }
        f.seek(SeekFrom::Start(off_e))?;
        let mut buf = vec![0u8; len_e as usize];
        f.read_exact(&mut buf)?;
        let actual = hex::encode(Sha256::digest(&buf));
        if actual != exp {
            return Err(Error::Digest {
                what: format!("segment_{eidx}.embodb_pack"),
                expected: exp,
                actual,
            });
        }
        emb_len = len_e;
        emb_sha_opt = Some(exp);
        emb_bytes_opt = Some(buf);
    }

    Ok(NxmDbrtSegments {
        summary: NxmDbrtSummary {
            file_bytes: opened.file_size_bytes,
            merkle_root_hex: hex::encode(opened.global_merkle_root),
            core_bytes: opened.segment_extents[2].1,
            dbrt_segment: dbrt_idx,
            dbrt_bytes: len4,
            dbrt_sha256: dbrt_exp_sha,
            embodb_segment: emb_idx_opt,
            embodb_bytes: emb_len,
            embodb_sha256: emb_sha_opt,
        },
        dbrt_bytes,
        embodb_pack_bytes: emb_bytes_opt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_synthetic_transformer_gguf;
    use crate::compiler::{compile_gguf, CompileOptions};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!("nexus_nxm_dbrt_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn nxm_v2_carries_core_dbrt_and_embodb_pack_with_merkle_verification() {
        let dir = temp_dir("carry");
        let gguf = dir.join("tiny.gguf");
        let core_nexus = dir.join("core.nexus");
        let carrier = dir.join("bundle.nxm");

        build_synthetic_transformer_gguf(&gguf).unwrap();
        let _ = compile_gguf(&gguf, &core_nexus, &CompileOptions::default()).unwrap();
        let core_bytes = fs::read(&core_nexus).unwrap();

        let fake_dbrt = b"DBRT\x00\x01\x00\x00\x10\x00\x00\x00{\"format\":2,\"tensors\":{}}";
        let fake_pack = b"{\"format\":\"nexus-embodb-pack-v1\",\"body\":\"{}\"}";

        let sum = write_nxm_with_dbrt_segments(&carrier, &core_bytes, fake_dbrt, Some(fake_pack))
            .unwrap();
        assert_eq!(sum.dbrt_segment, 4);
        assert_eq!(sum.embodb_segment, Some(5));

        // UniversalContainer opens and verifies embedded .nexus + Merkle root
        let uc = UniversalContainer::open(&carrier).unwrap();
        assert!(uc.nexus_manifest().is_some());

        // Specialized extractor recovers exact .dbrt + embodb pack slices
        let opened = open_nxm_dbrt_segments(&carrier).unwrap();
        assert_eq!(opened.dbrt_bytes, fake_dbrt);
        assert_eq!(opened.embodb_pack_bytes.as_deref(), Some(&fake_pack[..]));

        // Bit-flip in SEG 4 (.dbrt) fails global Merkle root verification fail-closed!
        let mut tampered = fs::read(&carrier).unwrap();
        let uc_v2 = match UniversalContainer::open(&carrier).unwrap() {
            UniversalContainer::NxmV2(o) => o,
            _ => unreachable!(),
        };
        let off4 = uc_v2.segment_extents[4].0 as usize;
        tampered[off4 + 3] ^= 0xff;
        let bad = dir.join("tampered.nxm");
        fs::write(&bad, &tampered).unwrap();
        assert!(matches!(
            open_nxm_dbrt_segments(&bad),
            Err(Error::Digest { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
