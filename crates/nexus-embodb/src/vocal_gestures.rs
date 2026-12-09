//! File: crates/nexus-embodb/src/vocal_gestures.rs
//!
//! Purpose: EMB-28 vocal gesture bank (laugh, hum, sigh, whistle, click) stored as compact parametric DSP sound
//! programs and rendered on demand to mono PCM16 (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9; parametric
//! compression and class separation verified in [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md);
//! human naturalness listener eval remains PC-open as `EMB-PC-10`).
//!
//! Inputs: gesture preset parameters (`duration_ms`, `f0_start_hz`, `f0_end_hz`, `am_hz`, `noise_mix`, `gain`).
//! Outputs: stored compact sound program (~100 bytes) and deterministic bounded 16 kHz PCM16 sample buffer.
//!
//! Security controls:
//! - Safe bounds & memory cap (CWE-400, CWE-190): duration clamped `[20, 5_000]` ms, sample rate fixed/bounded
//!   `8_000..=48_000` Hz, F0 `50..=8_000` Hz, noise mix `0.0..=1.0`, output clamped inside `[-32767, 32767]`.
//! - Parameterised SQL (CWE-89) inside 0600 SQLite (`open_db`).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a vocal gesture bank database.
pub const KIND: &str = "nexus-embodb-vocal-gestures-v1";
pub const DEFAULT_SAMPLE_RATE: u32 = 16_000;

const SCHEMA: &str = "
CREATE TABLE gestures(
  name TEXT PRIMARY KEY,
  duration_ms INTEGER NOT NULL,
  sample_rate INTEGER NOT NULL,
  f0_start_hz REAL NOT NULL,
  f0_end_hz REAL NOT NULL,
  am_hz REAL NOT NULL,
  noise_mix REAL NOT NULL,
  gain REAL NOT NULL,
  notes TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
";

/// Parametric definition of a non-speech vocal gesture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GestureProgram {
    pub name: String,
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub f0_start_hz: f64,
    pub f0_end_hz: f64,
    pub am_hz: f64,
    pub noise_mix: f64,
    pub gain: f64,
    pub notes: String,
}

/// Rendered PCM16 output buffer plus summary acoustic metrics.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RenderedGesture {
    pub name: String,
    pub sample_rate: u32,
    pub samples: Vec<i16>,
    pub rms: f64,
    pub human_listener_eval: &'static str,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent parametric bank of non-speech vocal gestures.
pub struct VocalGestureBank {
    conn: Connection,
}

impl VocalGestureBank {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        let bank = Self {
            conn: open_db(path.as_ref(), KIND, SCHEMA)?,
        };
        bank.seed_defaults()?;
        Ok(bank)
    }

    pub fn memory() -> Result<Self, EmbError> {
        let bank = Self {
            conn: open_memory(KIND, SCHEMA)?,
        };
        bank.seed_defaults()?;
        Ok(bank)
    }

    fn seed_defaults(&self) -> Result<(), EmbError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM gestures", [], |r| r.get(0))
            .map_err(sq)?;
        if count > 0 {
            return Ok(());
        }
        let defaults = [
            (
                "laugh",
                900,
                280.0,
                210.0,
                6.5,
                0.25,
                0.72,
                "AM burst laugh contour",
            ),
            (
                "hum",
                1200,
                165.0,
                172.0,
                0.5,
                0.02,
                0.65,
                "warm closed-mouth hum",
            ),
            (
                "sigh",
                1000,
                220.0,
                130.0,
                1.0,
                0.72,
                0.55,
                "breath-weighted downward sigh",
            ),
            (
                "whistle",
                850,
                1150.0,
                1420.0,
                4.5,
                0.05,
                0.62,
                "rising melodic whistle",
            ),
            (
                "click",
                80,
                1800.0,
                600.0,
                0.0,
                0.55,
                0.80,
                "short alveolar click cue",
            ),
        ];
        for (name, dur, f0s, f0e, am, nm, gain, notes) in defaults {
            self.upsert(&GestureProgram {
                name: name.to_string(),
                duration_ms: dur,
                sample_rate: DEFAULT_SAMPLE_RATE,
                f0_start_hz: f0s,
                f0_end_hz: f0e,
                am_hz: am,
                noise_mix: nm,
                gain,
                notes: notes.to_string(),
            })?;
        }
        Ok(())
    }

    /// Inserts or updates a validated parametric vocal gesture preset.
    pub fn upsert(&self, p: &GestureProgram) -> Result<(), EmbError> {
        let name = check_str(&p.name, 64, "bad_name")?;
        let notes = if p.notes.len() <= 256 && printable(&p.notes, 256) {
            p.notes.clone()
        } else {
            return Err(EmbError("bad_notes"));
        };
        if !p.f0_start_hz.is_finite()
            || !p.f0_end_hz.is_finite()
            || !p.am_hz.is_finite()
            || !p.noise_mix.is_finite()
            || !p.gain.is_finite()
        {
            return Err(EmbError("bad_param"));
        }
        let dur = p.duration_ms.clamp(20, 5_000);
        let sr = p.sample_rate.clamp(8_000, 48_000);
        let f0s = p.f0_start_hz.clamp(50.0, 8_000.0);
        let f0e = p.f0_end_hz.clamp(50.0, 8_000.0);
        let am = p.am_hz.clamp(0.0, 40.0);
        let nm = p.noise_mix.clamp(0.0, 1.0);
        let gain = p.gain.clamp(0.05, 1.0);
        let now = now_ms();

        self.conn
            .execute(
                "INSERT INTO gestures(
                    name, duration_ms, sample_rate, f0_start_hz, f0_end_hz, am_hz, noise_mix, gain, notes, updated_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(name) DO UPDATE SET
                    duration_ms=excluded.duration_ms, sample_rate=excluded.sample_rate,
                    f0_start_hz=excluded.f0_start_hz, f0_end_hz=excluded.f0_end_hz,
                    am_hz=excluded.am_hz, noise_mix=excluded.noise_mix, gain=excluded.gain,
                    notes=excluded.notes, updated_ms=excluded.updated_ms",
                params![name, dur as i64, sr as i64, f0s, f0e, am, nm, gain, notes, now],
            )
            .map_err(sq)?;
        Ok(())
    }

    pub fn get(&self, name: &str) -> Result<GestureProgram, EmbError> {
        let key = check_str(name, 64, "bad_name")?;
        self.conn
            .query_row(
                "SELECT name, duration_ms, sample_rate, f0_start_hz, f0_end_hz, am_hz, noise_mix, gain, notes
                 FROM gestures WHERE name=?1",
                params![key],
                |r| {
                    Ok(GestureProgram {
                        name: r.get(0)?,
                        duration_ms: (r.get::<_, i64>(1)?).max(20) as u32,
                        sample_rate: (r.get::<_, i64>(2)?).max(8_000) as u32,
                        f0_start_hz: r.get(3)?,
                        f0_end_hz: r.get(4)?,
                        am_hz: r.get(5)?,
                        noise_mix: r.get(6)?,
                        gain: r.get(7)?,
                        notes: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(sq)?
            .ok_or(EmbError("not_found"))
    }

    pub fn list(&self) -> Result<Vec<GestureProgram>, EmbError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT name, duration_ms, sample_rate, f0_start_hz, f0_end_hz, am_hz, noise_mix, gain, notes
                 FROM gestures ORDER BY name",
            )
            .map_err(sq)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(GestureProgram {
                    name: r.get(0)?,
                    duration_ms: (r.get::<_, i64>(1)?).max(20) as u32,
                    sample_rate: (r.get::<_, i64>(2)?).max(8_000) as u32,
                    f0_start_hz: r.get(3)?,
                    f0_end_hz: r.get(4)?,
                    am_hz: r.get(5)?,
                    noise_mix: r.get(6)?,
                    gain: r.get(7)?,
                    notes: r.get(8)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(rows)
    }

    /// Synthesizes deterministic mono PCM16 audio frames for `name`.
    pub fn render(&self, name: &str) -> Result<RenderedGesture, EmbError> {
        let g = self.get(name)?;
        let sr = g.sample_rate as usize;
        let n = ((sr * g.duration_ms as usize) / 1000).clamp(1, 240_000);
        let mut out = Vec::with_capacity(n);
        let mut phase = 0.0f64;
        let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15 ^ (n as u64);
        let mut sum_sq = 0.0f64;

        for i in 0..n {
            let t = i as f64 / sr as f64;
            let frac = i as f64 / n.max(1) as f64;
            let f0 = g.f0_start_hz + (g.f0_end_hz - g.f0_start_hz) * frac;
            phase += 2.0 * std::f64::consts::PI * f0 / sr as f64;
            let env = (std::f64::consts::PI * frac).sin()
                * (0.55 + 0.45 * (2.0 * std::f64::consts::PI * g.am_hz * t).sin());
            lcg = lcg
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let noise = (((lcg >> 11) as f64) / ((1u64 << 53) as f64)) * 2.0 - 1.0;
            let sample = (env * g.gain * ((1.0 - g.noise_mix) * phase.sin() + g.noise_mix * noise))
                .clamp(-1.0, 1.0);
            sum_sq += sample * sample;
            out.push((sample * 32767.0).round() as i16);
        }

        Ok(RenderedGesture {
            name: g.name,
            sample_rate: g.sample_rate,
            samples: out,
            rms: (sum_sq / n.max(1) as f64).sqrt(),
            human_listener_eval: "untested_needs_pc_emb_pc_10",
        })
    }
}
