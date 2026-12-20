// =============================================================================
// File: crates/nexus-mesh/src/threshold.rs
// Purpose: Split-knowledge, threshold-gated sensitive micro-cells (encyclopedia CAP-219): a
//          proprietary `.nxdelta` cell is sealed with a fresh AES-256-GCM key; the key is split
//          t-of-n with Shamir secret sharing and each share is handed to a different mesh peer.
//          A laptop that holds only the sealed cell cannot mount it; it can mount it only while
//          it is authenticated on the mesh and at least t share holders release their shares to
//          it over the Noise channel. Holders release a share only to the cell's registered
//          owner, only if that owner is not revoked.
// Inputs:  cell bytes; share-release requests from verified peers (untrusted).
// Outputs: sealed cell + shares; mounted plaintext (in memory only).
// Security controls: AES-256-GCM via ring (NIST SC-13, FIPS-approved algorithm; random 96-bit
//          nonce from the OS CSPRNG, CWE-329); Shamir over GF(256) from `blahaj` (maintained
//          fork of `sharks` without the GHSA-jp37-5qhw-mffw coefficient bias; no home-made
//          sharing code); shares stored sealed under the holder's namespace key; release is
//          deny-by-default (owner match + not revoked, NIST AC-3) and audited (AU-2); the cell
//          id is bound as AEAD associated data (CWE-345).
// Dependencies: ring =0.17.14, blahaj =0.7.0 (OSV 2026-12-08: no advisories).
// =============================================================================

use blahaj::{Share, Sharks};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::Store;
use crate::{MeshError, Result};

/// Largest cell sealed this way.
pub const MAX_CELL: usize = 64 * 1024 * 1024;

/// A sealed cell (safe to keep on a laptop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedCell {
    /// Cell id (hex SHA-256 of the plaintext).
    pub cell_id: String,
    /// Threshold t.
    pub t: u8,
    /// Shares issued n.
    pub n: u8,
    /// Owner node key (hex) allowed to collect shares.
    pub owner: String,
    /// nonce || ciphertext || tag (hex).
    pub sealed: String,
}

fn aead(key: &[u8]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| MeshError("aead_key"))?,
    ))
}

/// Seals `cell` for `owner` and splits the key into `n` shares, any `t` of which recover it.
/// Returns the sealed cell and the share bytes (index order). Errors: `bad_threshold`,
/// `cell_too_large`, `rng`, `aead`.
pub fn seal(cell: &[u8], owner: &[u8; 32], t: u8, n: u8) -> Result<(SealedCell, Vec<Vec<u8>>)> {
    if t < 2 || n < t {
        return Err(MeshError("bad_threshold"));
    }
    if cell.len() > MAX_CELL {
        return Err(MeshError("cell_too_large"));
    }
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    rng.fill(&mut key).map_err(|_| MeshError("rng"))?;
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce).map_err(|_| MeshError("rng"))?;
    let cell_id = hex::encode(crate::sha256(&[cell]));
    let mut buf = cell.to_vec();
    aead(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(cell_id.as_bytes()),
            &mut buf,
        )
        .map_err(|_| MeshError("aead"))?;
    let shares: Vec<Vec<u8>> = Sharks(t)
        .dealer(&key)
        .take(n as usize)
        .map(|s| Vec::from(&s))
        .collect();
    key.iter_mut().for_each(|b| *b = 0);
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&buf);
    Ok((
        SealedCell {
            cell_id,
            t,
            n,
            owner: hex::encode(owner),
            sealed: hex::encode(sealed),
        },
        shares,
    ))
}

/// Mounts a sealed cell from collected shares. Errors: `threshold_not_met`, `bad_share`,
/// `cell_open` (wrong shares or tampered cell).
pub fn mount(c: &SealedCell, shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    let parsed: Vec<Share> = shares
        .iter()
        .map(|b| Share::try_from(b.as_slice()).map_err(|_| MeshError("bad_share")))
        .collect::<Result<_>>()?;
    let mut idx: Vec<u8> = shares.iter().filter_map(|b| b.first().copied()).collect();
    idx.sort_unstable();
    idx.dedup();
    if idx.len() < c.t as usize {
        return Err(MeshError("threshold_not_met"));
    }
    let key = Sharks(c.t)
        .recover(parsed.iter())
        .map_err(|_| MeshError("threshold_not_met"))?;
    let raw = hex::decode(&c.sealed).map_err(|_| MeshError("cell_open"))?;
    if raw.len() < 12 + 16 {
        return Err(MeshError("cell_open"));
    }
    let (nonce, ct) = raw.split_at(12);
    let mut buf = ct.to_vec();
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| MeshError("cell_open"))?;
    let pt = aead(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(c.cell_id.as_bytes()),
            &mut buf,
        )
        .map_err(|_| MeshError("cell_open"))?;
    if hex::encode(crate::sha256(&[pt])) != c.cell_id {
        return Err(MeshError("cell_open"));
    }
    Ok(pt.to_vec())
}

const CUSTODY: &str =
    "CREATE TABLE IF NOT EXISTS share_custody(cell_id TEXT PRIMARY KEY, owner TEXT NOT NULL,
  namespace TEXT NOT NULL, sealed TEXT NOT NULL)";

impl Store {
    /// Keeps a share for `owner` (sealed under the namespace key).
    pub fn hold_share(&mut self, ns: &str, cell_id: &str, owner: &str, share: &[u8]) -> Result<()> {
        if cell_id.len() != 64 || owner.len() != 64 {
            return Err(MeshError("bad_share"));
        }
        let sealed = hex::encode(self.keys().seal(ns, &format!("share:{cell_id}"), share)?);
        let c = self.conn_mut();
        c.execute_batch(CUSTODY).map_err(|_| MeshError("db"))?;
        c.execute(
            "INSERT OR REPLACE INTO share_custody(cell_id, owner, namespace, sealed) VALUES(?1,?2,?3,?4)",
            params![cell_id, owner, ns, sealed],
        )
        .map_err(|_| MeshError("db"))?;
        Ok(())
    }

    /// Releases the held share to `requester` only if it is the cell's owner and not revoked.
    /// Errors: `no_share`, `not_owner`, `revoked`.
    pub fn release_share(&mut self, cell_id: &str, requester: &str) -> Result<Vec<u8>> {
        self.conn()
            .execute_batch(CUSTODY)
            .map_err(|_| MeshError("db"))?;
        let row: Option<(String, String, String)> = self
            .conn()
            .query_row(
                "SELECT owner, namespace, sealed FROM share_custody WHERE cell_id = ?1",
                params![cell_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| MeshError("db"))?;
        let (owner, ns, sealed) = row.ok_or(MeshError("no_share"))?;
        if owner != requester {
            self.audit(
                "share_release_refused",
                requester,
                &ns,
                serde_json::json!({"cell": cell_id, "reason": "not_owner"}),
            )?;
            return Err(MeshError("not_owner"));
        }
        if self.revoked(requester)? {
            self.audit(
                "share_release_refused",
                requester,
                &ns,
                serde_json::json!({"cell": cell_id, "reason": "revoked"}),
            )?;
            return Err(MeshError("revoked"));
        }
        let share = self.keys().open(
            &ns,
            &format!("share:{cell_id}"),
            &hex::decode(sealed).map_err(|_| MeshError("bad_share"))?,
        )?;
        self.audit(
            "share_released",
            requester,
            &ns,
            serde_json::json!({"cell": cell_id}),
        )?;
        Ok(share)
    }
}
