//! File: crates/nexus-mesh/src/bundle.rs
//!
//! Purpose: signed `.nxbundle` deltas (`CAP-211` air-gapped sneakernet sync, `CAP-238` multi-hop
//! store-and-forward). A bundle carries sealed items of one namespace (rows and claims still
//! encrypted with the namespace key), the CA-signed tombstones the origin knows, and the
//! origin's Ed25519 signature. A bridge node or a USB stick can carry it without being able to
//! read (AEAD) or change (signature) anything; the receiver imports it through the normal
//! quarantine path of [`crate::store::Store::import_items`].
//!
//! File = `NXMF` frame of kind `Bundle`; payload fields: header JSON | items JSONL |
//! tombstones JSON | signature (over SHA-256 of the first three fields).
//!
//! Trust boundary: bundles come from removable media and relays (untrusted).
//!
//! Security controls: origin signature (purpose `nxbundle`, NIST SC-8, SI-7); the origin must be
//! a namespace peer (checked by the store); per-item origin signatures and AEAD; bounded size
//! (64 MiB frame cap, delta row cap) (CWE-400); tombstones re-verified individually and only
//! CA-signed ones accepted from bundles.
//!
//! Dependencies: serde_json; frame, identity, store.

use serde::{Deserialize, Serialize};

use crate::frame::{self, FieldReader, FrameKind};
use crate::identity::{self, Purpose};
use crate::scrubber::GeneralizedRecord;
use crate::store::{ImportReport, Store, Tombstone, WireItem};
use crate::{parse_hex, MeshError, Result};

/// Bundle cap (64 MiB).
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

/// Bundle header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// `nxbundle/1`.
    pub format: String,
    /// Signing node (hex).
    pub origin: String,
    /// Namespace.
    pub namespace: String,
    /// Creation time.
    pub created_ms: u64,
    /// Root the delta starts from (None = full).
    pub since_root: Option<String>,
    /// Origin's root after these items.
    pub root: String,
    /// Item count.
    pub items: u32,
}

/// A verified (signature-checked) bundle.
#[derive(Debug, Clone)]
pub struct Bundle {
    /// Header.
    pub header: Header,
    /// Items (still sealed).
    pub items: Vec<WireItem>,
    /// Tombstones carried.
    pub tombstones: Vec<Tombstone>,
    /// Bundle id (hex SHA-256 of the signed body).
    pub id: String,
}

/// Exports a bundle from `store` for namespace `ns`.
///
/// `since_root`: a root recorded earlier with `snapshot_root` (incremental), or None (full).
/// `for_peer`: the intended receiver (checked against the namespace allow-list) or None.
/// Records a new snapshot root so the next export can start from it.
pub fn export(
    store: &mut Store,
    ns: &str,
    since_root: Option<&str>,
    for_peer: Option<&str>,
) -> Result<Vec<u8>> {
    let items = store.export_items(ns, None, since_root, for_peer)?;
    let root = store.snapshot_root(ns)?;
    let tombstones = store.mesh_tombstones()?;
    let header = Header {
        format: "nxbundle/1".into(),
        origin: store.identity().public_hex(),
        namespace: ns.into(),
        created_ms: crate::now_ms(),
        since_root: since_root.map(String::from),
        root,
        items: items.len() as u32,
    };
    let h = serde_json::to_vec(&header).map_err(|_| MeshError("encode"))?;
    let mut il = Vec::new();
    for i in &items {
        serde_json::to_writer(&mut il, i).map_err(|_| MeshError("encode"))?;
        il.push(b'\n');
    }
    let tb = serde_json::to_vec(&tombstones).map_err(|_| MeshError("encode"))?;
    let body = crate::sha256(&[&h, &il, &tb]);
    let sig = store.identity().sign(Purpose::Bundle, &body);
    let mut payload = Vec::new();
    frame::put_field(&mut payload, &h)?;
    frame::put_field(&mut payload, &il)?;
    frame::put_field(&mut payload, &tb)?;
    frame::put_field(&mut payload, &sig)?;
    if payload.len() > MAX_BUNDLE_BYTES {
        return Err(MeshError("bundle_too_large"));
    }
    let bytes = frame::encode(FrameKind::Bundle, &payload)?;
    store.audit(
        "export_bundle",
        for_peer.unwrap_or(""),
        ns,
        serde_json::json!({"bundle": hex::encode(body), "items": items.len()}),
    )?;
    Ok(bytes)
}

/// Parses and verifies a bundle's frame and origin signature. Needs no keys, so a relay can
/// check a bundle before forwarding it (`CAP-238`) without being able to read it.
pub fn inspect(bytes: &[u8]) -> Result<Bundle> {
    let payload = frame::decode(bytes, FrameKind::Bundle, MAX_BUNDLE_BYTES)?;
    let mut rd = FieldReader::new(payload);
    let (h, il, tb, sig) = (rd.field()?, rd.field()?, rd.field()?, rd.field()?);
    if !rd.done() {
        return Err(MeshError("bundle_fields"));
    }
    let header: Header = serde_json::from_slice(h).map_err(|_| MeshError("bundle_header"))?;
    if header.format != "nxbundle/1" {
        return Err(MeshError("bundle_format"));
    }
    crate::config::validate_namespace_name(&header.namespace)?;
    let origin: [u8; 32] = parse_hex(&header.origin)?;
    let body = crate::sha256(&[h, il, tb]);
    if !identity::verify(&origin, Purpose::Bundle, &body, sig) {
        return Err(MeshError("bundle_sig"));
    }
    let text = std::str::from_utf8(il).map_err(|_| MeshError("bundle_items"))?;
    let mut items = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let it: WireItem = serde_json::from_str(line).map_err(|_| MeshError("bundle_items"))?;
        if it.namespace != header.namespace {
            return Err(MeshError("namespace_mismatch"));
        }
        items.push(it);
    }
    if items.len() != header.items as usize {
        return Err(MeshError("bundle_items"));
    }
    let tombstones: Vec<Tombstone> =
        serde_json::from_slice(tb).map_err(|_| MeshError("bundle_tombstones"))?;
    if tombstones.len() > 10_000 {
        return Err(MeshError("bundle_tombstones"));
    }
    Ok(Bundle {
        header,
        items,
        tombstones,
        id: hex::encode(body),
    })
}

/// Imports a bundle into `store`: CA-signed tombstones first (so revoked origins are refused in
/// the same pass), then the items through the quarantine path. Self-issued tombstones inside a
/// bundle are ignored (they are local-only by design).
pub fn import(
    store: &mut Store,
    bytes: &[u8],
    verify_row: &dyn Fn(&GeneralizedRecord) -> bool,
) -> Result<(ImportReport, u32)> {
    let b = inspect(bytes)?;
    let ca = hex::encode(store.config().ca_pubkey());
    let mut applied = 0u32;
    for t in &b.tombstones {
        if t.issuer == ca && !store.revoked(&t.peer)? && store.apply_tombstone(t).is_ok() {
            applied += 1;
        }
    }
    let rep = store.import_items(&b.header.origin, &b.id, &b.items, verify_row)?;
    crate::telemetry::emit(
        "mesh.sync",
        &b.header.namespace,
        crate::telemetry::Kind::Progress,
        f64::from(rep.accepted + rep.duplicates),
        Some(b.items.len() as f64),
        true,
    );
    Ok((rep, applied))
}
