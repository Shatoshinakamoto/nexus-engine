// =============================================================================
// File: crates/nexus-mesh/src/oci.rs
// Purpose: Decentralised, content-addressed distribution of `.nxskill` capsules (encyclopedia
//          CAP-216): the same capsule can be hosted as
//          - an OCI image layout (spec v1.1: `oci-layout`, `index.json`, `blobs/sha256/<hex>`),
//            pushable to any OCI registry with standard tools (oras, skopeo, crane);
//          - IPFS raw blocks: every 4 KiB CAS page is addressed by its CIDv1 (raw codec 0x55,
//            sha2-256 multihash, base32), listed in order in `<name>.cids.json`;
//          - a static folder (cas.rs Registry) that works in any Git repository, S3 bucket or
//            intranet mirror.
//          Every import re-hashes every blob and re-verifies the capsule signature.
// Inputs:  capsule bytes; a layout folder written by anyone (untrusted on import).
// Outputs: layout files; verified capsule bytes on import.
// Security controls: integrity by content address (NIST SI-7, CWE-345/CWE-494): digests are
//          recomputed, never trusted; blob names allow-listed to 64 hex chars (CWE-22); size caps
//          (capsule 50 MiB, JSON 1 MiB, CWE-400); the capsule's own Ed25519 signature is checked.
// Dependencies: sha2 (digests), crate skill.rs / cas.rs.
// =============================================================================

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::skill::Capsule;
use crate::{MeshError, Result};

/// OCI media type of the capsule layer.
pub const CAPSULE_MEDIA: &str = "application/vnd.nexus.nxskill.v1";
/// OCI artifact type.
pub const ARTIFACT_TYPE: &str = "application/vnd.nexus.nxskill.manifest.v1+json";
/// Empty config descriptor media type (OCI 1.1 artifacts guidance).
pub const EMPTY_MEDIA: &str = "application/vnd.oci.empty.v1+json";
const MANIFEST_MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";
const MAX_CAPSULE: u64 = 50 * 1024 * 1024;
const MAX_JSON: u64 = 1024 * 1024;

/// An OCI content descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    /// Media type.
    pub media_type: String,
    /// `sha256:<hex>`.
    pub digest: String,
    /// Size in bytes.
    pub size: u64,
    /// Annotations.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub annotations: std::collections::BTreeMap<String, String>,
    /// Artifact type (index entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: String,
    artifact_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    #[serde(default)]
    media_type: Option<String>,
    manifests: Vec<Descriptor>,
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn put_blob(dir: &Path, b: &[u8]) -> Result<String> {
    let h = sha_hex(b);
    crate::write_atomic(&dir.join("blobs/sha256").join(&h), b)?;
    Ok(h)
}

fn get_blob(dir: &Path, digest: &str, max: u64) -> Result<Vec<u8>> {
    let h = digest
        .strip_prefix("sha256:")
        .ok_or(MeshError("oci_digest"))?;
    // SECURITY: allow-list the blob name (64 lowercase hex) before touching the path (CWE-22).
    if h.len() != 64
        || !h
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(MeshError("oci_digest"));
    }
    let p = dir.join("blobs/sha256").join(h);
    let md = std::fs::metadata(&p).map_err(|_| MeshError("oci_missing_blob"))?;
    if md.len() > max {
        return Err(MeshError("oci_blob_too_large"));
    }
    let b = std::fs::read(&p).map_err(|_| MeshError("oci_missing_blob"))?;
    // SECURITY: integrity: the content must hash to its name (CWE-345).
    if sha_hex(&b) != h {
        return Err(MeshError("oci_digest_mismatch"));
    }
    Ok(b)
}

/// Writes `capsule` as an OCI image layout under `dir` tagged `<name>:<version>`; returns the
/// manifest digest (`sha256:<hex>`).
pub fn export_layout(dir: &Path, capsule: &[u8]) -> Result<String> {
    let c = Capsule::parse(capsule)?;
    std::fs::create_dir_all(dir.join("blobs/sha256")).map_err(|_| MeshError("oci_write"))?;
    crate::write_atomic(
        &dir.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    let cfg = b"{}";
    let cfg_h = put_blob(dir, cfg)?;
    let cap_h = put_blob(dir, capsule)?;
    let mut ann = std::collections::BTreeMap::new();
    ann.insert(
        "org.opencontainers.image.title".to_string(),
        format!("{}-{}.nxskill", c.manifest.name, c.manifest.version),
    );
    let m = Manifest {
        schema_version: 2,
        media_type: MANIFEST_MEDIA.into(),
        artifact_type: ARTIFACT_TYPE.into(),
        config: Descriptor {
            media_type: EMPTY_MEDIA.into(),
            digest: format!("sha256:{cfg_h}"),
            size: cfg.len() as u64,
            annotations: Default::default(),
            artifact_type: None,
        },
        layers: vec![Descriptor {
            media_type: CAPSULE_MEDIA.into(),
            digest: format!("sha256:{cap_h}"),
            size: capsule.len() as u64,
            annotations: ann,
            artifact_type: None,
        }],
    };
    let mb = serde_json::to_vec(&m).map_err(|_| MeshError("encode"))?;
    let mh = put_blob(dir, &mb)?;
    let mut idx: Index = match std::fs::read(dir.join("index.json")) {
        Ok(b) if (b.len() as u64) <= MAX_JSON => {
            serde_json::from_slice(&b).map_err(|_| MeshError("oci_index"))?
        }
        _ => Index {
            schema_version: 2,
            media_type: Some("application/vnd.oci.image.index.v1+json".into()),
            manifests: vec![],
        },
    };
    let tag = format!("{}:{}", c.manifest.name, c.manifest.version);
    idx.manifests
        .retain(|d| d.annotations.get("org.opencontainers.image.ref.name") != Some(&tag));
    let mut ann = std::collections::BTreeMap::new();
    ann.insert("org.opencontainers.image.ref.name".to_string(), tag);
    idx.manifests.push(Descriptor {
        media_type: MANIFEST_MEDIA.into(),
        digest: format!("sha256:{mh}"),
        size: mb.len() as u64,
        annotations: ann,
        artifact_type: Some(ARTIFACT_TYPE.into()),
    });
    crate::write_atomic(
        &dir.join("index.json"),
        &serde_json::to_vec_pretty(&idx).map_err(|_| MeshError("encode"))?,
    )?;
    Ok(format!("sha256:{mh}"))
}

/// Reads `<name>:<version>` from an OCI layout, re-hashing every blob and verifying the capsule.
///
/// Errors: `oci_*`, capsule parse/signature errors, `oci_tag_mismatch`.
pub fn import_layout(dir: &Path, name: &str, version: &str) -> Result<Vec<u8>> {
    let lb = std::fs::read(dir.join("oci-layout")).map_err(|_| MeshError("oci_layout"))?;
    let lv: serde_json::Value = serde_json::from_slice(&lb).map_err(|_| MeshError("oci_layout"))?;
    if lv["imageLayoutVersion"] != "1.0.0" {
        return Err(MeshError("oci_layout"));
    }
    let ib = std::fs::read(dir.join("index.json")).map_err(|_| MeshError("oci_index"))?;
    if ib.len() as u64 > MAX_JSON {
        return Err(MeshError("oci_index"));
    }
    let idx: Index = serde_json::from_slice(&ib).map_err(|_| MeshError("oci_index"))?;
    let tag = format!("{name}:{version}");
    let d = idx
        .manifests
        .iter()
        .find(|d| d.annotations.get("org.opencontainers.image.ref.name") == Some(&tag))
        .ok_or(MeshError("oci_tag_missing"))?;
    let mb = get_blob(dir, &d.digest, MAX_JSON)?;
    let m: Manifest = serde_json::from_slice(&mb).map_err(|_| MeshError("oci_manifest"))?;
    if m.artifact_type != ARTIFACT_TYPE
        || m.layers.len() != 1
        || m.layers[0].media_type != CAPSULE_MEDIA
    {
        return Err(MeshError("oci_manifest"));
    }
    let cap = get_blob(dir, &m.layers[0].digest, MAX_CAPSULE)?;
    if cap.len() as u64 != m.layers[0].size {
        return Err(MeshError("oci_size"));
    }
    let c = Capsule::parse(&cap)?;
    if c.manifest.name != name || c.manifest.version != version {
        return Err(MeshError("oci_tag_mismatch"));
    }
    Ok(cap)
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 base32, lower case, no padding (multibase prefix `b`).
fn base32(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// CIDv1 of a raw IPFS block (codec raw 0x55, multihash sha2-256 0x12 0x20), base32 multibase.
pub fn cid_raw(block: &[u8]) -> String {
    let mut v = vec![0x01, 0x55, 0x12, 0x20];
    v.extend_from_slice(&Sha256::digest(block));
    format!("b{}", base32(&v))
}

/// Writes the capsule's 4 KiB pages as IPFS raw blocks (`<dir>/blocks/<cid>`) plus the ordered
/// CID list `<dir>/<name>-<version>.cids.json`; returns the CIDs.
pub fn export_ipfs_blocks(dir: &Path, capsule: &[u8]) -> Result<Vec<String>> {
    let c = Capsule::parse(capsule)?;
    std::fs::create_dir_all(dir.join("blocks")).map_err(|_| MeshError("ipfs_write"))?;
    let mut cids = Vec::new();
    for page in capsule.chunks(crate::cas::PAGE) {
        let cid = cid_raw(page);
        crate::write_atomic(&dir.join("blocks").join(&cid), page)?;
        cids.push(cid);
    }
    let list = serde_json::json!({"capsule_id": c.capsule_id, "len": capsule.len(), "cids": cids});
    crate::write_atomic(
        &dir.join(format!(
            "{}-{}.cids.json",
            c.manifest.name, c.manifest.version
        )),
        &serde_json::to_vec_pretty(&list).map_err(|_| MeshError("encode"))?,
    )?;
    Ok(cids)
}

/// Re-assembles a capsule from raw blocks by CID list, re-hashing every block.
pub fn import_ipfs_blocks(dir: &Path, cids: &[String]) -> Result<Vec<u8>> {
    if cids.len() as u64 > MAX_CAPSULE / crate::cas::PAGE as u64 + 1 {
        return Err(MeshError("ipfs_too_large"));
    }
    let mut out = Vec::new();
    for cid in cids {
        // SECURITY: CID allow-list (multibase b + base32 alphabet, fixed length) before the path.
        if cid.len() != 59
            || !cid.starts_with('b')
            || !cid.bytes().skip(1).all(|c| B32.contains(&c))
        {
            return Err(MeshError("ipfs_cid"));
        }
        let b = std::fs::read(dir.join("blocks").join(cid))
            .map_err(|_| MeshError("ipfs_missing_block"))?;
        if b.len() > crate::cas::PAGE || cid_raw(&b) != *cid {
            return Err(MeshError("ipfs_block_mismatch"));
        }
        out.extend_from_slice(&b);
    }
    Capsule::parse(&out)?;
    Ok(out)
}
