// =============================================================================
// File: crates/nexus-runtime/src/energy_task.rs
// Purpose: Continuous energy-per-solved-task telemetry (fourth mode CAP-427, Domain XI,
//          2026-12-08). Reads the CPU package energy counters (Linux powercap / Intel RAPL:
//          `/sys/class/powercap/intel-rapl:N/energy_uj`, wrap-around via `max_energy_range_uj`),
//          meters each task from start to finish, and keeps a ledger of joules per VERIFIED
//          outcome per route, so the router can prefer the route that solves tasks with the least
//          energy rather than the one with the most tokens per second.
//
// Inputs:  sysfs counter files (read-only; a fixed root, test roots allowed); task ids and verdicts
//          from the caller.
// Outputs: `EnergyReading`, `TaskEnergy`, per-route `RouteEfficiency`, `best_route`, telemetry
//          event `energy.task` (joules, verified flag).
// Security controls:
//   - CWE-22: only fixed file names under the given root; zone directory names must match
//     `intel-rapl:<digits>` (no sub-zones, no traversal).
//   - CWE-400: each file read capped at 64 bytes; at most 16 zones; ledger capped at 256 routes.
//   - CWE-20 / CWE-190: counters parsed strictly; wrap-around handled with the declared range;
//     a counter that goes backwards without a range is refused rather than producing a huge value.
//   - CWE-200: telemetry carries numbers and a sanitized route id only.
// Honest limits: GPU (NVML) and Apple SMC counters are not read (GPU rule: no GPU probing without
//   the owner's yes); on hosts without RAPL `available()` is false and callers record no energy.
// Dependencies: std, serde.
// =============================================================================

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("energy: {m}"))
}

/// One package energy counter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Zone {
    pub dir: PathBuf,
    pub max_range_uj: Option<u64>,
}

/// Reads RAPL package counters under `root` (normally `/sys/class/powercap`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RaplMeter {
    pub zones: Vec<Zone>,
}

fn read_u64(p: &Path) -> Option<u64> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut buf = [0u8; 64];
    // SECURITY: bounded read (CWE-400).
    let n = f.read(&mut buf).ok()?;
    std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok()
}

impl RaplMeter {
    /// Finds `intel-rapl:<n>` package zones under `root`.
    pub fn from_root(root: &Path) -> Self {
        let mut zones = Vec::new();
        if let Ok(rd) = std::fs::read_dir(root) {
            let mut names: Vec<String> = rd
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                // SECURITY: package zones only, exact name pattern (CWE-22).
                let ok = name.strip_prefix("intel-rapl:").is_some_and(|d| {
                    !d.is_empty() && d.len() <= 3 && d.bytes().all(|b| b.is_ascii_digit())
                });
                if !ok || zones.len() >= 16 {
                    continue;
                }
                let dir = root.join(&name);
                if read_u64(&dir.join("energy_uj")).is_some() {
                    zones.push(Zone {
                        max_range_uj: read_u64(&dir.join("max_energy_range_uj")),
                        dir,
                    });
                }
            }
        }
        Self { zones }
    }

    /// The live machine (`/sys/class/powercap`).
    pub fn live() -> Self {
        Self::from_root(Path::new("/sys/class/powercap"))
    }

    pub fn available(&self) -> bool {
        !self.zones.is_empty()
    }

    /// Current counter of every zone (µJ).
    pub fn read(&self) -> Result<Vec<u64>> {
        self.zones
            .iter()
            .map(|z| read_u64(&z.dir.join("energy_uj")).ok_or_else(|| bad("counter unreadable")))
            .collect()
    }

    /// Joules between two readings, with wrap-around.
    pub fn joules_between(&self, a: &[u64], b: &[u64]) -> Result<f64> {
        if a.len() != self.zones.len() || b.len() != self.zones.len() {
            return Err(bad("reading shape"));
        }
        let mut uj: u128 = 0;
        for ((x, y), z) in a.iter().zip(b).zip(&self.zones) {
            let d = if y >= x {
                y - x
            } else {
                // SECURITY: wrap only with a declared range; otherwise refuse (CWE-190).
                let r = z
                    .max_range_uj
                    .ok_or_else(|| bad("counter went backwards without a declared range"))?;
                if *x > r {
                    return Err(bad("counter above its declared range"));
                }
                r - x + y + 1
            };
            uj += u128::from(d);
        }
        Ok(uj as f64 / 1e6)
    }
}

/// One metered task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskEnergy {
    pub route: String,
    pub joules: f64,
    pub verified: bool,
}

/// Per-route efficiency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteEfficiency {
    pub tasks: u64,
    pub verified: u64,
    pub joules: f64,
}

impl RouteEfficiency {
    /// Joules per verified outcome (infinite with no verified task).
    pub fn joules_per_verified(&self) -> f64 {
        if self.verified == 0 {
            f64::INFINITY
        } else {
            self.joules / self.verified as f64
        }
    }

    /// Watt-hours per verified outcome.
    pub fn wh_per_verified(&self) -> f64 {
        self.joules_per_verified() / 3600.0
    }
}

/// Ledger of energy per route.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EnergyLedger {
    pub routes: BTreeMap<String, RouteEfficiency>,
}

impl EnergyLedger {
    /// Records a finished task. Route ids `[a-z0-9_.:-]{1,64}`; joules finite, >= 0.
    pub fn record(&mut self, t: &TaskEnergy) -> Result<()> {
        if !crate::telemetry_bus::valid_name(&t.route) {
            return Err(bad("route id must match [a-z0-9_.:-]{1,64}"));
        }
        if !t.joules.is_finite() || t.joules < 0.0 {
            return Err(bad("joules must be finite and >= 0"));
        }
        if !self.routes.contains_key(&t.route) && self.routes.len() >= 256 {
            return Err(bad("at most 256 routes"));
        }
        let r = self
            .routes
            .entry(t.route.clone())
            .or_insert(RouteEfficiency {
                tasks: 0,
                verified: 0,
                joules: 0.0,
            });
        r.tasks += 1;
        r.verified += u64::from(t.verified);
        r.joules += t.joules;
        crate::telemetry_bus::publish(
            "energy.task",
            &t.route,
            crate::telemetry_bus::TelemetryKind::Progress,
            t.joules,
            None,
            t.verified,
        );
        Ok(())
    }

    /// The route with the lowest joules per verified outcome among routes with at least
    /// `min_verified` verified tasks (ties: name order).
    pub fn best_route(&self, min_verified: u64) -> Option<&str> {
        self.routes
            .iter()
            .filter(|(_, r)| r.verified >= min_verified.max(1))
            .min_by(|a, b| {
                a.1.joules_per_verified()
                    .total_cmp(&b.1.joules_per_verified())
                    .then(a.0.cmp(b.0))
            })
            .map(|(k, _)| k.as_str())
    }
}

/// Meters one task: reads the counters, runs `f`, reads again; `f` returns whether the outcome
/// was verified. Without RAPL the energy is `None`.
pub fn meter_task<F: FnOnce() -> bool>(
    meter: &RaplMeter,
    route: &str,
    f: F,
) -> Result<(TaskEnergy, Option<f64>)> {
    let a = if meter.available() {
        Some(meter.read()?)
    } else {
        None
    };
    let verified = f();
    let joules = match a {
        Some(a) => Some(meter.joules_between(&a, &meter.read()?)?),
        None => None,
    };
    Ok((
        TaskEnergy {
            route: route.to_string(),
            joules: joules.unwrap_or(0.0),
            verified,
        },
        joules,
    ))
}
