// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/media.rs
// Purpose: Binary media & vision header indexing inside SQLite (fourth mode CAP-269). An image
//          artifact gets an index row with MIME type, width x height and a 64-bit difference
//          hash (dHash, Krawetz 2013): the image is reduced to 9x8 grey cells (area average) and
//          each bit says whether a cell is brighter than its right neighbour. Visually similar
//          images differ in few bits, so "find near-duplicates" is a Hamming-distance query.
//          PNG is decoded here (all colour types at bit depth 8, non-interlaced, all five row
//          filters) with miniz_oxide's zlib inflate; other formats can be indexed by passing a
//          decoded grey/RGB buffer to `dhash_luma`.
// Inputs:  image bytes (untrusted), artifact ids, tenant.
// Outputs: `MediaInfo` rows, near-duplicate lists.
// Security controls:
//   - CWE-409 / CWE-400 (decompression bomb): width*height <= 40 Mpx, inflate output limited
//     to the exact expected size; chunk lengths checked against the buffer (CWE-125).
//   - CRC of every PNG chunk verified (corrupt input refused, not guessed).
//   - CWE-89: bound parameters only; tenant scoping.
// Dependencies: miniz_oxide 0.9.1 (already in Cargo.lock), rusqlite.
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::params;
use serde::{Deserialize, Serialize};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_media (
    tenant TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    mime TEXT NOT NULL,
    width INTEGER NOT NULL CHECK (width > 0),
    height INTEGER NOT NULL CHECK (height > 0),
    dhash INTEGER NOT NULL,
    PRIMARY KEY (tenant, artifact_id)
);
CREATE INDEX IF NOT EXISTS nx_media_dims ON nx_media(tenant, mime, width, height);
"#;

const MAX_PIXELS: u64 = 40_000_000;

/// A decoded image in 8-bit luma.
#[derive(Debug, Clone, PartialEq)]
pub struct Luma {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Index row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaInfo {
    pub artifact_id: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub dhash: u64,
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Decodes a PNG to luma (ITU-R BT.601 weights; alpha ignored).
pub fn decode_png_luma(bytes: &[u8]) -> Result<Luma, StoreError> {
    let bad = |m: &str| StoreError::Validation(format!("unsupported or corrupt PNG: {m}"));
    if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(bad("signature"));
    }
    let mut p = 8;
    let (mut w, mut h, mut ct) = (0u32, 0u32, 0u8);
    let mut idat = Vec::new();
    while p + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as usize;
        let end = p
            .checked_add(12)
            .and_then(|x| x.checked_add(len))
            .ok_or_else(|| bad("length"))?;
        if end > bytes.len() {
            return Err(bad("truncated chunk"));
        }
        let ty = &bytes[p + 4..p + 8];
        let data = &bytes[p + 8..p + 8 + len];
        let crc = u32::from_be_bytes([
            bytes[end - 4],
            bytes[end - 3],
            bytes[end - 2],
            bytes[end - 1],
        ]);
        if crc32(&bytes[p + 4..p + 8 + len]) != crc {
            return Err(bad("chunk CRC"));
        }
        match ty {
            b"IHDR" => {
                if len != 13 {
                    return Err(bad("IHDR"));
                }
                w = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                h = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                if data[8] != 8 || data[12] != 0 {
                    return Err(bad("only 8-bit non-interlaced"));
                }
                ct = data[9];
            }
            b"IDAT" => {
                if idat.len() + len > 256 << 20 {
                    return Err(bad("too much IDAT"));
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
        p = end;
    }
    let ch = match ct {
        0 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Err(bad("colour type (palette not supported)")),
    };
    if w == 0 || h == 0 || (w as u64) * (h as u64) > MAX_PIXELS {
        return Err(bad("dimensions"));
    }
    let stride = w as usize * ch;
    let expect = (stride + 1) * h as usize;
    // SECURITY: inflate limited to the exact expected size (decompression bomb, CWE-409).
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&idat, expect)
        .map_err(|_| bad("inflate"))?;
    if raw.len() != expect {
        return Err(bad("pixel data size"));
    }
    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut out = Vec::with_capacity(w as usize * h as usize);
    for y in 0..h as usize {
        let line = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let f = line[0];
        for x in 0..stride {
            let a = if x >= ch { cur[x - ch] as i32 } else { 0 };
            let b = prev[x] as i32;
            let c = if x >= ch { prev[x - ch] as i32 } else { 0 };
            let pred = match f {
                0 => 0,
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => {
                    let pp = a + b - c;
                    let (pa, pb, pc) = ((pp - a).abs(), (pp - b).abs(), (pp - c).abs());
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => return Err(bad("filter type")),
            };
            cur[x] = (line[1 + x] as i32 + pred) as u8;
        }
        for px in cur.chunks_exact(ch) {
            let l = match ch {
                1 | 2 => px[0] as u32,
                _ => (299 * px[0] as u32 + 587 * px[1] as u32 + 114 * px[2] as u32) / 1000,
            };
            out.push(l as u8);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Ok(Luma {
        width: w,
        height: h,
        pixels: out,
    })
}

/// 64-bit dHash of a luma image (9x8 area-averaged cells, left > right bits, row-major).
pub fn dhash_luma(img: &Luma) -> u64 {
    let (w, h) = (img.width as usize, img.height as usize);
    let mut cells = [[0f64; 9]; 8];
    for (cy, row) in cells.iter_mut().enumerate() {
        let (y0, y1) = (cy * h / 8, ((cy + 1) * h / 8).max(cy * h / 8 + 1).min(h));
        for (cx, cell) in row.iter_mut().enumerate() {
            let (x0, x1) = (cx * w / 9, ((cx + 1) * w / 9).max(cx * w / 9 + 1).min(w));
            let mut s = 0u64;
            for y in y0..y1 {
                for x in x0..x1 {
                    s += img.pixels[y * w + x] as u64;
                }
            }
            *cell = s as f64 / ((y1 - y0) * (x1 - x0)).max(1) as f64;
        }
    }
    let mut hash = 0u64;
    for (y, row) in cells.iter().enumerate() {
        for x in 0..8 {
            if row[x] > row[x + 1] {
                hash |= 1 << (y * 8 + x);
            }
        }
    }
    hash
}

impl SqliteNx {
    /// Indexes a PNG artifact: MIME, dimensions, dHash.
    pub fn media_index_png(
        &self,
        tenant: &str,
        artifact_id: &str,
        png: &[u8],
    ) -> Result<MediaInfo, StoreError> {
        let img = decode_png_luma(png)?;
        let info = MediaInfo {
            artifact_id: artifact_id.into(),
            mime: "image/png".into(),
            width: img.width,
            height: img.height,
            dhash: dhash_luma(&img),
        };
        self.media_put(tenant, &info)?;
        Ok(info)
    }

    /// Stores an index row (for images decoded elsewhere).
    pub fn media_put(&self, tenant: &str, m: &MediaInfo) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        super::validate_text("artifact_id", &m.artifact_id, 128)?;
        super::validate_text("mime", &m.mime, 64)?;
        self.lock().execute(
            "INSERT INTO nx_media(tenant, artifact_id, mime, width, height, dhash) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(tenant, artifact_id) DO UPDATE SET mime=excluded.mime, width=excluded.width,
                 height=excluded.height, dhash=excluded.dhash",
            params![tenant, m.artifact_id, m.mime, m.width, m.height, m.dhash as i64],
        )?;
        Ok(())
    }

    /// Images with exactly `width` x `height` (any MIME when `mime` is None).
    pub fn media_by_dims(
        &self,
        tenant: &str,
        mime: Option<&str>,
        width: u32,
        height: u32,
    ) -> Result<Vec<String>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT artifact_id FROM nx_media WHERE tenant = ?1 AND (?2 IS NULL OR mime = ?2) AND width = ?3 AND height = ?4 ORDER BY artifact_id",
        )?;
        let v = st
            .query_map(params![tenant, mime, width, height], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// Near-duplicates of `hash`: (artifact_id, hamming distance) with distance <= `max_dist`,
    /// nearest first.
    pub fn media_near(
        &self,
        tenant: &str,
        hash: u64,
        max_dist: u32,
    ) -> Result<Vec<(String, u32)>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT artifact_id, dhash FROM nx_media WHERE tenant = ?1 LIMIT 1000000")?;
        let mut v: Vec<(String, u32)> = st
            .query_map(params![tenant], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .filter_map(|r| r.ok())
            .map(|(a, h)| (a, ((h as u64) ^ hash).count_ones()))
            .filter(|x| x.1 <= max_dist)
            .collect();
        v.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        Ok(v)
    }
}
