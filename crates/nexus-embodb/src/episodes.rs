//! File: crates/nexus-embodb/src/episodes.rs
//!
//! Purpose: EMB-6 visual episodes and EMB-8 sound event memory (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md
//! sec 5.7). Perception memory for an embodied agent: "have I seen this before, and what happened then?" and
//! "what is that sound?".
//!
//! - **Visual keyframes (EMB-6).** A grayscale frame becomes a 64-bit difference hash (shared with the screen
//!   atlas). A frame is kept only when it is *surprising*: farther than `surprise_bits` from the last kept frame
//!   of the same stream (the fourth-mode CAP-468 idea), so a static screen costs one row, not thousands. Each
//!   keyframe can carry links (atlas state, task id) and a short note of what happened. `recall` finds the
//!   nearest earlier keyframes by Hamming distance.
//! - **Sound events (EMB-8).** A clip becomes a fingerprint: per 64 ms frame, the 3 strongest of 32 log-spaced
//!   bands (100 Hz..7 kHz) from a Hann-windowed FFT, stored as a 32-bit mask. A person labels a sound once
//!   ("build finished chime"); later clips are matched by the best time alignment of mask overlap.
//!
//! Inputs and trust boundaries: frames, clips, labels and notes come from an agent or a sensor (untrusted).
//!
//! Security controls:
//! - Privacy (CWE-359): no pixels and no audio are stored, only 64-bit hashes and band masks; notes <= 512 B.
//! - Bounds (CWE-400, CWE-770): frame <= 16 MiB; clip <= 30 s; <= 100,000 keyframes per stream (oldest dropped);
//!   <= 10,000 labelled sounds; reference fingerprints <= 10 s.
//! - Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, crate::{atlas (dhash), store}.

use std::path::Path;

use rusqlite::{params, Connection};
use serde::Serialize;

use crate::atlas::dhash;
use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of an episode file.
pub const KIND: &str = "nexus-embodb-episodes-v1";
/// Default surprise threshold (bits of 64) for keeping a keyframe.
pub const DEFAULT_SURPRISE_BITS: u32 = 10;
/// Most keyframes per stream.
pub const MAX_KEYFRAMES_PER_STREAM: i64 = 100_000;
/// Most labelled sounds.
pub const MAX_SOUNDS: i64 = 10_000;
/// Longest clip analysed (seconds).
pub const MAX_CLIP_SECONDS: usize = 30;
/// Longest stored reference fingerprint (frames, ~10 s at 64 ms).
pub const MAX_REF_FRAMES: usize = 160;
const FFT_N: usize = 1024;
const BANDS: usize = 32;

const SCHEMA: &str = "
CREATE TABLE keyframes(id INTEGER PRIMARY KEY, stream TEXT NOT NULL, at_ms INTEGER NOT NULL, dhash INTEGER NOT NULL,
  atlas_state TEXT, task INTEGER, note TEXT);
CREATE INDEX keyframes_stream ON keyframes(stream, id);
CREATE TABLE sounds(label TEXT PRIMARY KEY, masks BLOB NOT NULL, frames INTEGER NOT NULL, created_ms INTEGER NOT NULL);
";

/// A stored keyframe.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Keyframe {
    pub id: i64,
    pub stream: String,
    pub at_ms: i64,
    pub dhash: String,
    pub atlas_state: Option<String>,
    pub task: Option<i64>,
    pub note: Option<String>,
    /// Distance to the query (recall only).
    pub distance: Option<u32>,
}

/// What `see` did with a frame.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SeeResult {
    /// The frame was surprising and was kept.
    pub kept: bool,
    pub id: Option<i64>,
    /// Bits changed since the last kept frame of the stream (64 for the first).
    pub surprise: u32,
}

/// A sound match.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SoundMatch {
    pub label: String,
    /// Mean overlap of the strongest bands at the best alignment, 0..1.
    pub score: f64,
}

/// Visual keyframes and sound events.
pub struct Episodes {
    con: Connection,
    /// Bits a frame must differ from the last kept one to be kept.
    pub surprise_bits: u32,
}

fn check_stream(s: &str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_stream"))
    }
}

impl Episodes {
    /// Opens or creates an episode file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Episodes {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            surprise_bits: DEFAULT_SURPRISE_BITS,
        })
    }

    /// In-memory episodes.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Episodes {
            con: open_memory(KIND, SCHEMA)?,
            surprise_bits: DEFAULT_SURPRISE_BITS,
        })
    }

    /// Offers a frame of `stream`; keeps it only if it is surprising. `atlas_state`, `task` and `note` link
    /// the keyframe to what the agent was doing.
    #[allow(clippy::too_many_arguments)]
    pub fn see(
        &self,
        stream: &str,
        gray: &[u8],
        width: usize,
        height: usize,
        atlas_state: Option<&str>,
        task: Option<i64>,
        note: Option<&str>,
    ) -> Result<SeeResult, EmbError> {
        check_stream(stream)?;
        if note.is_some_and(|n| !printable(n, 512))
            || atlas_state
                .is_some_and(|s| s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(EmbError("bad_note"));
        }
        let h = dhash(gray, width, height)?;
        let last: Option<i64> = self
            .con
            .query_row(
                "SELECT dhash FROM keyframes WHERE stream=?1 ORDER BY id DESC LIMIT 1",
                [stream],
                |r| r.get(0),
            )
            .ok();
        let surprise = last.map_or(64, |l| ((l as u64) ^ h).count_ones());
        if last.is_some() && surprise < self.surprise_bits {
            return Ok(SeeResult {
                kept: false,
                id: None,
                surprise,
            });
        }
        self.con
            .execute(
                "INSERT INTO keyframes(stream, at_ms, dhash, atlas_state, task, note) VALUES(?1,?2,?3,?4,?5,?6)",
                params![stream, now_ms(), h as i64, atlas_state, task, note],
            )
            .map_err(sq)?;
        let id = self.con.last_insert_rowid();
        // Bounded history per stream: drop the oldest beyond the cap (CWE-770).
        self.con
            .execute(
                "DELETE FROM keyframes WHERE stream=?1 AND id <= (SELECT id FROM keyframes WHERE stream=?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                params![stream, MAX_KEYFRAMES_PER_STREAM],
            )
            .map_err(sq)?;
        Ok(SeeResult {
            kept: true,
            id: Some(id),
            surprise,
        })
    }

    /// Earlier keyframes (any stream) within `radius` bits of the frame, nearest first, at most `limit`.
    pub fn recall(
        &self,
        gray: &[u8],
        width: usize,
        height: usize,
        radius: u32,
        limit: usize,
    ) -> Result<Vec<Keyframe>, EmbError> {
        let h = dhash(gray, width, height)?;
        let mut st = self
            .con
            .prepare("SELECT id, stream, at_ms, dhash, atlas_state, task, note FROM keyframes")
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, stream, at_ms, d, atlas_state, task, note) = row.map_err(sq)?;
            let dist = ((d as u64) ^ h).count_ones();
            if dist <= radius {
                out.push(Keyframe {
                    id,
                    stream,
                    at_ms,
                    dhash: format!("{:016x}", d as u64),
                    atlas_state,
                    task,
                    note,
                    distance: Some(dist),
                });
            }
        }
        out.sort_by_key(|k| (k.distance, -k.id));
        out.truncate(limit.min(100));
        Ok(out)
    }

    /// Number of keyframes kept for `stream`.
    pub fn count(&self, stream: &str) -> Result<i64, EmbError> {
        self.con
            .query_row(
                "SELECT COUNT(*) FROM keyframes WHERE stream=?1",
                [stream],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Labels a sound from a clip (the first 10 s are kept as band masks; the audio is not stored).
    ///
    /// Errors: `bad_label`, `too_many_sounds`, `silent`, `bad_rate`, `too_long`.
    pub fn learn_sound(
        &self,
        label: &str,
        pcm: &[i16],
        sample_rate: u32,
    ) -> Result<usize, EmbError> {
        if !printable(label, 128) {
            return Err(EmbError("bad_label"));
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM sounds", [], |r| r.get(0))
            .map_err(sq)?;
        if n >= MAX_SOUNDS {
            return Err(EmbError("too_many_sounds"));
        }
        let mut masks = fingerprint(pcm, sample_rate)?;
        masks.truncate(MAX_REF_FRAMES);
        if masks.iter().all(|m| *m == 0) {
            return Err(EmbError("silent"));
        }
        let blob: Vec<u8> = masks.iter().flat_map(|m| m.to_le_bytes()).collect();
        self.con
            .execute(
                "INSERT INTO sounds(label, masks, frames, created_ms) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(label) DO UPDATE SET masks=excluded.masks, frames=excluded.frames",
                params![label, blob, masks.len() as i64, now_ms()],
            )
            .map_err(sq)?;
        Ok(masks.len())
    }

    /// Best-matching labelled sounds for a clip with score >= `min_score` (0..1), best first.
    pub fn hear(
        &self,
        pcm: &[i16],
        sample_rate: u32,
        min_score: f64,
    ) -> Result<Vec<SoundMatch>, EmbError> {
        let q = fingerprint(pcm, sample_rate)?;
        let mut st = self
            .con
            .prepare("SELECT label, masks FROM sounds")
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (label, blob) = row.map_err(sq)?;
            let refm: Vec<u32> = blob
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let score = align_score(&q, &refm);
            if score >= min_score {
                out.push(SoundMatch { label, score });
            }
        }
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(out)
    }

    /// Forgets a labelled sound. Errors: `unknown_sound`.
    pub fn forget_sound(&self, label: &str) -> Result<(), EmbError> {
        if self
            .con
            .execute("DELETE FROM sounds WHERE label=?1", [label])
            .map_err(sq)?
            == 0
        {
            return Err(EmbError("unknown_sound"));
        }
        Ok(())
    }
}

/// Best alignment of the shorter fingerprint inside the longer: mean of |a & b| / 3 over voiced frames.
fn align_score(a: &[u32], b: &[u32]) -> f64 {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if short.is_empty() {
        return 0.0;
    }
    let mut best = 0.0f64;
    for off in 0..=(long.len() - short.len()) {
        let mut sum = 0.0;
        let mut n = 0usize;
        for (k, m) in short.iter().enumerate() {
            let o = long[off + k];
            if *m == 0 && o == 0 {
                continue;
            }
            n += 1;
            sum += (m & o).count_ones() as f64 / 3.0;
        }
        if n > 0 {
            best = best.max(sum / n as f64);
        }
    }
    best
}

/// In-place radix-2 FFT (real and imaginary parts), `n` a power of two.
fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let mut j = 0;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * std::f64::consts::PI / len as f64;
        for start in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (wr, wi) = ((ang * k as f64).cos(), (ang * k as f64).sin());
                let (a, b) = (start + k, start + k + len / 2);
                let (xr, xi) = (re[b] * wr - im[b] * wi, re[b] * wi + im[b] * wr);
                re[b] = re[a] - xr;
                im[b] = im[a] - xi;
                re[a] += xr;
                im[a] += xi;
            }
        }
        len <<= 1;
    }
}

/// Band-peak fingerprint: per frame (1024-sample Hann window, hop = 64 ms), a 32-bit mask of the 3 strongest of
/// 32 log-spaced bands between 100 Hz and min(7 kHz, Nyquist). Quiet frames give mask 0.
///
/// Errors: `bad_rate` (8..48 kHz), `too_long` (> 30 s).
pub fn fingerprint(pcm: &[i16], sample_rate: u32) -> Result<Vec<u32>, EmbError> {
    if !(8_000..=48_000).contains(&sample_rate) {
        return Err(EmbError("bad_rate"));
    }
    if pcm.len() > MAX_CLIP_SECONDS * sample_rate as usize {
        return Err(EmbError("too_long"));
    }
    let sr = sample_rate as f64;
    let hop = (sr * 0.064) as usize;
    let hi = 7000f64.min(sr / 2.0 - 50.0);
    let edges: Vec<usize> = (0..=BANDS)
        .map(|b| {
            let f = 100.0 * (hi / 100.0).powf(b as f64 / BANDS as f64);
            ((f * FFT_N as f64 / sr).round() as usize).clamp(1, FFT_N / 2)
        })
        .collect();
    let window: Vec<f64> = (0..FFT_N)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f64::consts::PI * i as f64 / FFT_N as f64).cos())
        .collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start + FFT_N <= pcm.len() {
        let mut re: Vec<f64> = (0..FFT_N)
            .map(|i| pcm[start + i] as f64 / 32768.0 * window[i])
            .collect();
        let mut im = vec![0f64; FFT_N];
        let energy: f64 = re.iter().map(|v| v * v).sum::<f64>() / FFT_N as f64;
        if energy < 1e-6 {
            out.push(0);
            start += hop;
            continue;
        }
        fft(&mut re, &mut im);
        let mut bands: Vec<(f64, usize)> = (0..BANDS)
            .map(|b| {
                let (lo, hi) = (edges[b], edges[b + 1].max(edges[b] + 1));
                let e: f64 =
                    (lo..hi).map(|k| re[k] * re[k] + im[k] * im[k]).sum::<f64>() / (hi - lo) as f64;
                (e, b)
            })
            .collect();
        bands.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        out.push(bands.iter().take(3).fold(0u32, |m, (_, b)| m | (1 << b)));
        start += hop;
    }
    Ok(out)
}
