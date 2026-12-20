//! OGEC-13: the efferent profile record, the numbers measured for one
//! generator component (an SD-Turbo U-Net, a codec, ...) that the output side
//! may use as safe defaults.
//!
//! Where it fits: decision `OGEC-D1` keeps generator weights out of `.nxn`;
//! instead a numbers-only record (plan section 6) rides in a signed `.nxn`
//! file as section kind 7 (`nxn::KIND_EFFERENT`), bound to the component's
//! SHA-256 through the `.nxn` header. `nxn.rs` (Neuro-Synaptic thread) owns
//! the container; this module owns the record's bytes and their meaning.
//!
//! Inputs: record bytes from a `.nxn` file that already passed the container's
//! size, digest, signature, trusted-key and base checks; still validated here
//! field by field, because a trusted signer can still make a mistake.
//! Outputs: an `EfferentProfile` of plain numbers, or a fixed refusal.
//!
//! Security controls:
//! * CWE-20 / NIST SI-10: exact length, version, every reserved byte zero,
//!   every field range-checked; `encode` refuses what `decode` would refuse.
//! * CWE-502 / CWE-94: plain numbers only, read with explicit little-endian
//!   helpers; no names, paths or code in the record.
//! * A profile only suggests: nothing in the runtime applies it by itself.
//!
//! Dependencies: serde (already in the crate) for JSON output.

/// Size of the record in bytes.
pub const RECORD_LEN: usize = 32;
/// Record version.
pub const VERSION: u32 = 1;

/// How the image decoder should run (`OGEC-1`, `OGEC-1b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DecodeMode {
    /// Not an image component, or no preference.
    None,
    /// candle's whole-image decode.
    Full,
    /// NEXUS banded decode (identical pixels, less memory).
    Banded,
    /// Overlapping tiles (`decode_tile`, `decode_overlap`), lowest memory, lossy.
    Tiled,
}

impl DecodeMode {
    fn to_u8(self) -> u8 {
        match self {
            DecodeMode::None => 0,
            DecodeMode::Full => 1,
            DecodeMode::Banded => 2,
            DecodeMode::Tiled => 3,
        }
    }
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => DecodeMode::None,
            1 => DecodeMode::Full,
            2 => DecodeMode::Banded,
            3 => DecodeMode::Tiled,
            _ => return None,
        })
    }
}

/// The measured numbers for one component. Zero means "not applicable" where noted.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct EfferentProfile {
    /// Safe default step count (1..=8; 0 = not a step sampler).
    pub steps_default: u8,
    /// First step at which patch freezing may apply (1..=8; 0 = never).
    pub freeze_from_step: u8,
    /// Patch-freeze threshold on the relative per-patch update (0.0..=10.0; 0 = off).
    pub tau_vis: f32,
    /// Preferred image decode.
    pub decode_mode: DecodeMode,
    /// Tiled-decode tile in latent cells (8..=256; 0 = no tiling).
    pub decode_tile: u16,
    /// Tiled-decode overlap in latent cells (below tile / 2; 0 when no tiling).
    pub decode_overlap: u16,
    /// Video loop: warped-patch error (0..255 scale) above which a patch is refined (0.0..=255.0; 0 = not video).
    pub tau_vid: f32,
    /// Video loop: smallest refine box in pixels (multiple of 64, 64..=2048; 0 = not video).
    pub video_min_box: u16,
    /// Codec frames per streamed audio chunk (1..=250; 0 = not audio).
    pub audio_chunk_frames: u16,
}

/// Why a record was refused (fixed codes, never echo content: CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    Length,
    Version,
    Reserved,
    Range(&'static str),
}

impl RecordError {
    /// The machine-readable code.
    pub fn code(self) -> String {
        match self {
            RecordError::Length => "efferent-length".into(),
            RecordError::Version => "efferent-version".into(),
            RecordError::Reserved => "efferent-reserved-not-zero".into(),
            RecordError::Range(f) => format!("efferent-range:{f}"),
        }
    }
}

impl EfferentProfile {
    /// The values measured for SD-Turbo on 2026-12-01..05 (plan sections 9.1, 9.2, 9.10, 9.12):
    /// 1 step is the route default; patch freezing saves nothing on a U-Net (`OGEC-2`), so it is off;
    /// the banded decode is exact with 55-59% less memory, tiles 32/8 are the low-memory fallback;
    /// the video loop used error 12 and a 256 px minimum box at 512 px.
    pub fn sd_turbo_measured() -> Self {
        EfferentProfile {
            steps_default: 1,
            freeze_from_step: 0,
            tau_vis: 0.0,
            decode_mode: DecodeMode::Banded,
            decode_tile: 32,
            decode_overlap: 8,
            tau_vid: 12.0,
            video_min_box: 256,
            audio_chunk_frames: 0,
        }
    }

    /// Checks every field (CWE-20).
    pub fn validate(&self) -> Result<(), RecordError> {
        if self.steps_default > 8 {
            return Err(RecordError::Range("steps_default"));
        }
        if self.freeze_from_step > 8 {
            return Err(RecordError::Range("freeze_from_step"));
        }
        if !self.tau_vis.is_finite() || !(0.0..=10.0).contains(&self.tau_vis) {
            return Err(RecordError::Range("tau_vis"));
        }
        let tiling_ok = if self.decode_tile == 0 {
            self.decode_overlap == 0 && self.decode_mode != DecodeMode::Tiled
        } else {
            // SECURITY: widen before doubling. In u16, an overlap of 32768+ wrapped to a small value in release
            // builds and passed (CWE-190); fuzz_nxn found it as a debug-assertion overflow panic (2026-12-20).
            (8..=256).contains(&self.decode_tile)
                && u32::from(self.decode_overlap) * 2 < u32::from(self.decode_tile)
        };
        if !tiling_ok {
            return Err(RecordError::Range("decode_tile"));
        }
        if !self.tau_vid.is_finite() || !(0.0..=255.0).contains(&self.tau_vid) {
            return Err(RecordError::Range("tau_vid"));
        }
        let b = self.video_min_box;
        if b != 0 && (!(64..=2048).contains(&b) || !b.is_multiple_of(64)) {
            return Err(RecordError::Range("video_min_box"));
        }
        if self.audio_chunk_frames > 250 {
            return Err(RecordError::Range("audio_chunk_frames"));
        }
        Ok(())
    }

    /// The 32-byte record (little endian):
    /// `0 u32 version | 4 u8 steps_default | 5 u8 freeze_from_step | 6 u8 decode_mode | 7 u8 0 |
    ///  8 f32 tau_vis | 12 u16 decode_tile | 14 u16 decode_overlap | 16 f32 tau_vid |
    ///  20 u16 video_min_box | 22 u16 audio_chunk_frames | 24..32 zero`.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        self.validate()?;
        let mut b = vec![0u8; RECORD_LEN];
        b[0..4].copy_from_slice(&VERSION.to_le_bytes());
        b[4] = self.steps_default;
        b[5] = self.freeze_from_step;
        b[6] = self.decode_mode.to_u8();
        b[8..12].copy_from_slice(&self.tau_vis.to_le_bytes());
        b[12..14].copy_from_slice(&self.decode_tile.to_le_bytes());
        b[14..16].copy_from_slice(&self.decode_overlap.to_le_bytes());
        b[16..20].copy_from_slice(&self.tau_vid.to_le_bytes());
        b[20..22].copy_from_slice(&self.video_min_box.to_le_bytes());
        b[22..24].copy_from_slice(&self.audio_chunk_frames.to_le_bytes());
        Ok(b)
    }

    /// Parses and validates a record (exact length, version, reserved bytes, ranges).
    pub fn decode(b: &[u8]) -> Result<Self, RecordError> {
        if b.len() != RECORD_LEN {
            return Err(RecordError::Length);
        }
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        if u32_at(0) != VERSION {
            return Err(RecordError::Version);
        }
        // SECURITY: reserved bytes must be zero so nothing unvalidated rides along (CWE-20).
        if b[7] != 0 || b[24..].iter().any(|&x| x != 0) {
            return Err(RecordError::Reserved);
        }
        let p = EfferentProfile {
            steps_default: b[4],
            freeze_from_step: b[5],
            decode_mode: DecodeMode::from_u8(b[6]).ok_or(RecordError::Range("decode_mode"))?,
            tau_vis: f32::from_bits(u32_at(8)),
            decode_tile: u16_at(12),
            decode_overlap: u16_at(14),
            tau_vid: f32::from_bits(u32_at(16)),
            video_min_box: u16_at(20),
            audio_chunk_frames: u16_at(22),
        };
        p.validate()?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_overlap_is_refused_not_wrapped() {
        // Regression (fuzz_nxn crash 2026-12-20): overlap * 2 overflowed u16. 32800 * 2 wraps to 64 in release,
        // which is below a 128 tile, so the record used to pass; it must be a range refusal and never a panic.
        for overlap in [128u16, 32768, 32800, u16::MAX] {
            let p = EfferentProfile {
                decode_tile: 128,
                decode_overlap: overlap,
                ..EfferentProfile::sd_turbo_measured()
            };
            assert_eq!(
                p.validate(),
                Err(RecordError::Range("decode_tile")),
                "{overlap}"
            );
        }
        let ok = EfferentProfile {
            decode_tile: 128,
            decode_overlap: 63,
            ..EfferentProfile::sd_turbo_measured()
        };
        assert_eq!(ok.validate(), Ok(()));
    }

    #[test]
    fn round_trip_and_every_refusal() {
        let p = EfferentProfile::sd_turbo_measured();
        let b = p.encode().unwrap();
        assert_eq!(b.len(), RECORD_LEN);
        assert_eq!(EfferentProfile::decode(&b).unwrap(), p);
        assert_eq!(EfferentProfile::decode(&b[..31]), Err(RecordError::Length));
        let mut v = b.clone();
        v[0] = 2;
        assert_eq!(EfferentProfile::decode(&v), Err(RecordError::Version));
        let mut r = b.clone();
        r[30] = 1;
        assert_eq!(EfferentProfile::decode(&r), Err(RecordError::Reserved));
        let mut m = b.clone();
        m[6] = 9;
        assert_eq!(
            EfferentProfile::decode(&m),
            Err(RecordError::Range("decode_mode"))
        );
        let mut n = b.clone();
        n[8..12].copy_from_slice(&f32::NAN.to_le_bytes());
        assert_eq!(
            EfferentProfile::decode(&n),
            Err(RecordError::Range("tau_vis"))
        );
        for bad in [
            EfferentProfile {
                steps_default: 9,
                ..p
            },
            EfferentProfile {
                decode_overlap: 16,
                ..p
            },
            EfferentProfile {
                decode_tile: 0,
                decode_overlap: 0,
                decode_mode: DecodeMode::Tiled,
                ..p
            },
            EfferentProfile {
                video_min_box: 100,
                ..p
            },
            EfferentProfile {
                audio_chunk_frames: 251,
                ..p
            },
            EfferentProfile {
                tau_vid: 300.0,
                ..p
            },
        ] {
            assert!(bad.encode().is_err(), "{bad:?}");
        }
    }
}
