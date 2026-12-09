//! File: crates/nexus-embodb/src/body_schema.rs
//!
//! Purpose: EMB-29 body schema (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Stores what this machine physically has: screens (dimensions, DPI scale, primary), input devices, audio/video
//! sensors, GPU display-safety capability (no compute kernel stalls on display GPUs), and measured click accuracy +
//! app latency. Enables plans/coordinates/waits recorded on one machine profile (e.g. 4K 2x desktop) to adapt cleanly
//! to another (e.g. 1366x768 1x laptop).
//!
//! Inputs: hardware profile descriptors and measured `(app, click_error_px, settle_ms)` samples.
//! Outputs: active profile snapshot and adapted screen coordinates + wait budgets.
//!
//! Security controls:
//! - Safe numeric bounds (CWE-20, CWE-190): pixel dimensions bounded `160..=16384`, DPI `0.5..=8.0`, clamped
//!   coordinate transforms guaranteed to stay inside destination screen bounds `[0, width-1] x [0, height-1]`.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a body schema database.
pub const KIND: &str = "nexus-embodb-body-v1";

const SCHEMA: &str = "
CREATE TABLE profiles(
  name TEXT PRIMARY KEY,
  profile_json TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE TABLE app_metrics(
  profile TEXT NOT NULL,
  app TEXT NOT NULL,
  samples INTEGER NOT NULL DEFAULT 0,
  mean_click_err_px REAL NOT NULL DEFAULT 0.0,
  p95_latency_ms INTEGER NOT NULL DEFAULT 0,
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY(profile, app)
);
";

/// Display monitor descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayInfo {
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub dpi_scale: f64,
    pub primary: bool,
}

/// Machine hardware & sensor description.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareProfile {
    pub name: String,
    pub displays: Vec<DisplayInfo>,
    pub has_keyboard: bool,
    pub has_mouse: bool,
    pub has_touch: bool,
    pub has_mic: bool,
    pub has_camera: bool,
    pub has_speakers: bool,
    pub gpu_name: Option<String>,
    pub gpu_display_safe: bool,
}

/// Adapted point + recommended target slack from [`BodySchema::adapt_point`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdaptedPoint {
    pub x: u32,
    pub y: u32,
    pub display_id: String,
    pub recommended_radius_px: u32,
}

fn check_id(s: &str, code: &'static str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError(code))
    }
}

fn validate_profile(p: &HardwareProfile) -> Result<(), EmbError> {
    check_id(&p.name, "bad_profile")?;
    if p.displays.is_empty() || p.displays.len() > 16 {
        return Err(EmbError("bad_profile"));
    }
    for d in &p.displays {
        check_id(&d.id, "bad_profile")?;
        if !(160..=16_384).contains(&d.width)
            || !(160..=16_384).contains(&d.height)
            || !d.dpi_scale.is_finite()
            || !(0.5..=8.0).contains(&d.dpi_scale)
        {
            return Err(EmbError("bad_profile"));
        }
    }
    if p.gpu_name.as_deref().is_some_and(|g| !printable(g, 128)) {
        return Err(EmbError("bad_profile"));
    }
    Ok(())
}

fn primary_display(p: &HardwareProfile) -> &DisplayInfo {
    p.displays
        .iter()
        .find(|d| d.primary)
        .unwrap_or(&p.displays[0])
}

/// Persistent body schema database for hardware/sensor awareness and cross-device adaptation.
pub struct BodySchema {
    con: Connection,
}

impl BodySchema {
    /// Opens or creates a body schema database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory body schema.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Registers or updates a hardware profile.
    pub fn upsert_profile(&self, profile: &HardwareProfile) -> Result<(), EmbError> {
        validate_profile(profile)?;
        let json = serde_json::to_string(profile).map_err(|_| EmbError("store"))?;
        self.con
            .execute(
                "INSERT OR REPLACE INTO profiles(name, profile_json, updated_ms) VALUES(?1,?2,?3)",
                params![profile.name, json, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Fetches a profile by name.
    pub fn get_profile(&self, name: &str) -> Result<Option<HardwareProfile>, EmbError> {
        check_id(name, "bad_profile")?;
        let raw: Option<String> = self
            .con
            .query_row(
                "SELECT profile_json FROM profiles WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        raw.map(|s| serde_json::from_str(&s).map_err(|_| EmbError("store")))
            .transpose()
    }

    /// Records measured click error (logical pixels) and latency for `(profile, app)`.
    pub fn record_metric(
        &self,
        profile: &str,
        app: &str,
        click_error_px: f64,
        latency_ms: u32,
    ) -> Result<(), EmbError> {
        check_id(profile, "bad_profile")?;
        check_id(app, "bad_app")?;
        if !click_error_px.is_finite() || !(0.0..=500.0).contains(&click_error_px) {
            return Err(EmbError("bad_metric"));
        }
        let existing: Option<(i64, f64, i64)> = self
            .con
            .query_row(
                "SELECT samples, mean_click_err_px, p95_latency_ms FROM app_metrics WHERE profile=?1 AND app=?2",
                params![profile, app],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        let (samples, mean_err, p95_lat) = match existing {
            Some((n, old_err, old_lat)) => {
                let next_n = n + 1;
                let next_err = (old_err * n as f64 + click_error_px) / next_n as f64;
                let next_lat = old_lat.max(latency_ms as i64);
                (next_n, next_err, next_lat)
            }
            None => (1, click_error_px, latency_ms as i64),
        };
        self.con
            .execute(
                "INSERT OR REPLACE INTO app_metrics(profile, app, samples, mean_click_err_px, p95_latency_ms, updated_ms)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![profile, app, samples, mean_err, p95_lat, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Adapts a normalized or pixel coordinate `(x, y)` from `from_profile` onto `to_profile`'s primary
    /// display, preserving fractional position `(x / src_w, y / src_h)` clamped within bounds, and accounts
    /// for measured click inaccuracy on the target machine.
    pub fn adapt_point(
        &self,
        from_profile: &str,
        to_profile: &str,
        app: &str,
        x: u32,
        y: u32,
    ) -> Result<AdaptedPoint, EmbError> {
        check_id(app, "bad_app")?;
        let src = self
            .get_profile(from_profile)?
            .ok_or(EmbError("unknown_profile"))?;
        let dst = self
            .get_profile(to_profile)?
            .ok_or(EmbError("unknown_profile"))?;
        let sd = primary_display(&src);
        let dd = primary_display(&dst);
        let nx = (x as f64 / sd.width as f64).clamp(0.0, 1.0);
        let ny = (y as f64 / sd.height as f64).clamp(0.0, 1.0);
        let ax = ((nx * dd.width as f64).round() as u32).min(dd.width - 1);
        let ay = ((ny * dd.height as f64).round() as u32).min(dd.height - 1);
        let target_err: f64 = self
            .con
            .query_row(
                "SELECT mean_click_err_px FROM app_metrics WHERE profile=?1 AND app=?2",
                params![to_profile, app],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or(2.0);
        let rad = ((target_err * dd.dpi_scale).ceil() as u32).clamp(2, 64);
        Ok(AdaptedPoint {
            x: ax,
            y: ay,
            display_id: dd.id.clone(),
            recommended_radius_px: rad,
        })
    }

    /// Adapts a base wait budget (`base_ms`) to the target profile's measured latency for `app`.
    pub fn adapt_wait_ms(&self, profile: &str, app: &str, base_ms: u32) -> Result<i64, EmbError> {
        check_id(profile, "bad_profile")?;
        check_id(app, "bad_app")?;
        let measured: Option<i64> = self
            .con
            .query_row(
                "SELECT p95_latency_ms FROM app_metrics WHERE profile=?1 AND app=?2",
                params![profile, app],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        let m = measured.unwrap_or(base_ms as i64);
        Ok((base_ms as i64).max(m).clamp(10, 120_000))
    }
}
