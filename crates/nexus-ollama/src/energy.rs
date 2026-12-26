//! @security NIST SP 800-53 SI-11 / AC-6, CWE-200, CWE-250, CWE-400, CWE-703.
//! File: crates/nexus-ollama/src/energy.rs
//!
//! Purpose: DIAG-2 (CPU package energy sensor) and DIAG-3 (energy per benchmark), see
//! docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md. Reads the CPU's own energy counter so a benchmark can report joules,
//! average watts and joules per token next to its speed.
//!
//! How: Linux exposes Intel and recent AMD package energy through RAPL in powercap
//! (`/sys/class/powercap/intel-rapl:N/energy_uj`, one top-level zone per CPU package; sub-zones are part of their
//! package and are not added again). The counter wraps at `max_energy_range_uj`; [`EnergyMeter::sample`] adds the
//! wrapped difference, so callers must sample more often than one wrap (minutes at full load) — the CLI samples every
//! second. Windows and macOS offer no user-mode CPU energy counter NEXUS reads yet: they report `not_available`, and a
//! wall-meter reading can be typed into the benchmark archive instead.
//!
//! Inputs: sysfs files (trusted kernel interface, still parsed defensively). Outputs: [`EnergyReport`] (numbers only).
//!
//! Security:
//!  - CWE-250 / NIST AC-6: never asks for elevated rights. Since Linux 5.10 `energy_uj` is root-only by default
//!    (the PLATYPUS power side channel, CVE-2020-8694); a refused read is reported as `not_permitted` with the reason
//!    and nothing tries to work around it. Do not tell people to loosen the file's permissions: that re-opens the
//!    side channel for every program on the machine.
//!  - Opt-in (DIAG-2 rule): nothing here runs unless a caller asks (the `energy-measure` CLI or a benchmark flag).
//!  - CWE-400: a bounded number of zones (64) and bytes read per file (64); no background thread unless the caller
//!    samples in its own loop.
//!  - CWE-703: malformed numbers or a vanished zone end the measurement as `not_available`, never a panic.
//!
//! Dependencies: std, serde (already used by the crate), `drive_health::Missing` for the shared "why missing" shape.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use crate::drive_health::Missing;

/// Default powercap root on Linux.
pub const POWERCAP_ROOT: &str = "/sys/class/powercap";
/// Most zones read (two-socket servers have 2; the cap only bounds a strange sysfs).
const MAX_ZONES: usize = 64;

/// One RAPL package zone being followed.
#[derive(Debug, Clone)]
struct Zone {
    energy_file: PathBuf,
    name: String,
    /// Counter range in µJ (wrap point); 0 = unknown (then a backwards step ends the measurement).
    max_range_uj: u64,
    last_uj: u64,
}

/// Follows the CPU package energy counters from the moment it was started.
#[derive(Debug, Clone)]
pub struct EnergyMeter {
    zones: Vec<Zone>,
    total_uj: u128,
    started: std::time::Instant,
    /// Set when a later read failed; the total so far is kept but marked incomplete.
    broken: Option<Missing>,
}

/// What one measurement found (numbers and zone names only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnergyReport {
    /// `linux-rapl` or `none`.
    pub sensor: String,
    /// Zone names summed (e.g. `package-0`).
    pub zones: Vec<String>,
    /// Joules used by the CPU packages, or why there is no number.
    pub energy_j: crate::drive_health::Reading<f64>,
    /// Seconds measured.
    pub wall_s: f64,
    /// Average CPU package power in watts (energy / time) when energy is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_power_w: Option<f64>,
}

fn read_small(p: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..n]).trim().to_string())
}

fn read_u64(p: &Path) -> Result<u64, Missing> {
    match read_small(p) {
        Ok(s) => s
            .parse::<u64>()
            .map_err(|_| Missing::NotAvailable("the energy counter did not hold a number".into())),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(Missing::NotPermitted(
            "Linux lets only administrators read the CPU energy counter (RAPL, since kernel 5.10); NEXUS does not \
             ask for more rights"
                .into(),
        )),
        Err(_) => Err(Missing::NotAvailable("the energy counter could not be read".into())),
    }
}

impl EnergyMeter {
    /// Starts following every top-level RAPL package zone under `root` (normally [`POWERCAP_ROOT`]).
    ///
    /// Errors: `NotAvailable` when there is no RAPL zone (not Linux, a VM, an unsupported CPU), `NotPermitted` when the
    /// counter is root-only.
    pub fn start_at(root: &Path) -> Result<Self, Missing> {
        let entries = std::fs::read_dir(root).map_err(|_| {
            Missing::NotAvailable("this system offers no CPU energy counter (no powercap)".into())
        })?;
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                // Top-level package zones only: `intel-rapl:0`, not `intel-rapl:0:1` (part of its package).
                n.strip_prefix("intel-rapl:").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                })
            })
            .map(|e| e.path())
            .take(MAX_ZONES)
            .collect();
        dirs.sort();
        if dirs.is_empty() {
            return Err(Missing::NotAvailable(
                "this system offers no CPU energy counter (no RAPL zone)".into(),
            ));
        }
        let mut zones = Vec::with_capacity(dirs.len());
        for d in dirs {
            let energy_file = d.join("energy_uj");
            let last_uj = read_u64(&energy_file)?;
            let max_range_uj = read_u64(&d.join("max_energy_range_uj")).unwrap_or(0);
            let name = read_small(&d.join("name"))
                .ok()
                .filter(|n| {
                    n.len() <= 32
                        && n.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
                .unwrap_or_else(|| "package".into());
            zones.push(Zone {
                energy_file,
                name,
                max_range_uj,
                last_uj,
            });
        }
        Ok(Self {
            zones,
            total_uj: 0,
            started: std::time::Instant::now(),
            broken: None,
        })
    }

    /// [`Self::start_at`] on the real powercap root.
    pub fn start() -> Result<Self, Missing> {
        Self::start_at(Path::new(POWERCAP_ROOT))
    }

    /// Reads every zone once and adds what was used since the last read (wrap-aware).
    pub fn sample(&mut self) {
        if self.broken.is_some() {
            return;
        }
        for z in &mut self.zones {
            let now = match read_u64(&z.energy_file) {
                Ok(v) => v,
                Err(m) => {
                    self.broken = Some(m);
                    return;
                }
            };
            let delta = if now >= z.last_uj {
                now - z.last_uj
            } else if z.max_range_uj > 0 && z.last_uj <= z.max_range_uj {
                // The counter wrapped once since the last read.
                (z.max_range_uj - z.last_uj).saturating_add(now)
            } else {
                self.broken = Some(Missing::NotAvailable(
                    "the energy counter went backwards with no known range".into(),
                ));
                return;
            };
            z.last_uj = now;
            self.total_uj = self.total_uj.saturating_add(u128::from(delta));
        }
    }

    /// Samples once more and returns the report.
    pub fn finish(mut self) -> EnergyReport {
        self.sample();
        let wall_s = self.started.elapsed().as_secs_f64();
        let zones = self.zones.iter().map(|z| z.name.clone()).collect();
        match self.broken {
            Some(m) => EnergyReport {
                sensor: "linux-rapl".into(),
                zones,
                energy_j: crate::drive_health::Reading::Missing(m),
                wall_s,
                avg_power_w: None,
            },
            None => {
                let j = self.total_uj as f64 / 1e6;
                EnergyReport {
                    sensor: "linux-rapl".into(),
                    zones,
                    energy_j: crate::drive_health::Reading::Value(j),
                    wall_s,
                    avg_power_w: (wall_s > 0.0).then(|| j / wall_s),
                }
            }
        }
    }
}

/// A report for a system without a readable sensor.
pub fn unavailable(m: Missing, wall_s: f64) -> EnergyReport {
    EnergyReport {
        sensor: "none".into(),
        zones: Vec::new(),
        energy_j: crate::drive_health::Reading::Missing(m),
        wall_s,
        avg_power_w: None,
    }
}

/// Joules per token when both are known and `tokens > 0`.
pub fn joules_per_token(r: &EnergyReport, tokens: u64) -> Option<f64> {
    match (&r.energy_j, tokens) {
        (crate::drive_health::Reading::Value(j), t) if t > 0 => Some(*j / t as f64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    fn zone(root: &Path, n: &str, name: &str, uj: u64, max: u64) {
        // SECURITY: Convert sysfs-style paths with colons to valid Windows paths (CWE-73).
        // Linux uses colons in device names (e.g., intel-rapl:0), which are invalid on Windows.
        // Replace colons with underscores for cross-platform test compatibility.
        #[cfg(windows)]
        let dir_name = n.replace(':', "_");
        #[cfg(not(windows))]
        let dir_name = n.to_string();

        let d = root.join(&dir_name);
        std::fs::create_dir_all(&d)
            .unwrap_or_else(|_| panic!("Failed to create test zone dir: {}", d.display()));
        std::fs::write(d.join("name"), format!("{name}\n"))
            .unwrap_or_else(|_| panic!("Failed to write zone name file in {}", d.display()));
        std::fs::write(d.join("energy_uj"), format!("{uj}\n"))
            .unwrap_or_else(|_| panic!("Failed to write zone energy_uj file in {}", d.display()));
        std::fs::write(d.join("max_energy_range_uj"), format!("{max}\n")).unwrap_or_else(|_| {
            panic!(
                "Failed to write zone max_energy_range_uj file in {}",
                d.display()
            )
        });
    }

    #[cfg(target_os = "linux")]
    fn tmp(tag: &str) -> PathBuf {
        // SECURITY: Use secure temp directory handling (CWE-377) with fallback for invalid paths
        let base_temp = std::env::temp_dir();
        // Ensure temp directory exists before attempting to create subdirectories
        let _ = std::fs::create_dir_all(&base_temp);
        let d = base_temp.join(format!("nexus_energy_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        // Use error handling instead of unwrap to prevent test panic on environment issues
        if let Err(e) = std::fs::create_dir_all(&d) {
            // Fallback to a simpler temp path if the full path fails
            eprintln!(
                "Warning: Could not create test temp dir {}: {}. Trying fallback.",
                d.display(),
                e
            );
            let fallback = base_temp.join(format!("nexus_energy_{tag}"));
            let _ = std::fs::remove_dir_all(&fallback);
            std::fs::create_dir_all(&fallback).expect("Could not create fallback temp dir");
            return fallback;
        }
        d
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sums_packages_skips_subzones_and_handles_wrap() {
        let root = tmp("sum");
        zone(&root, "intel-rapl:0", "package-0", 1_000_000, 10_000_000);
        zone(&root, "intel-rapl:1", "package-1", 5_000_000, 10_000_000);
        // A sub-zone (core) is part of package 0 and must not be added again.
        zone(&root, "intel-rapl:0:0", "core", 0, 10_000_000);
        let mut m = EnergyMeter::start_at(&root).unwrap();
        // Package 0 uses 2 J; package 1 wraps: 5 J -> 10 J (range) -> 1 J = 6 J.
        // SECURITY: Convert sysfs paths to Windows-compatible names (CWE-73) to match zone() conversion
        #[cfg(windows)]
        {
            std::fs::write(root.join("intel_rapl_0/energy_uj"), "3000000").unwrap();
            std::fs::write(root.join("intel_rapl_1/energy_uj"), "1000000").unwrap();
            std::fs::write(root.join("intel_rapl_0_0/energy_uj"), "9999999").unwrap();
        }
        #[cfg(not(windows))]
        {
            std::fs::write(root.join("intel-rapl:0/energy_uj"), "3000000").unwrap();
            std::fs::write(root.join("intel-rapl:1/energy_uj"), "1000000").unwrap();
            std::fs::write(root.join("intel-rapl:0:0/energy_uj"), "9999999").unwrap();
        }
        m.sample();
        let r = m.finish();
        assert_eq!(r.zones, vec!["package-0", "package-1"]);
        assert_eq!(r.energy_j, crate::drive_health::Reading::Value(8.0));
        assert_eq!(joules_per_token(&r, 4), Some(2.0));
        assert_eq!(joules_per_token(&r, 0), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn missing_or_bad_counters_say_why() {
        let root = tmp("missing");
        assert!(matches!(
            EnergyMeter::start_at(&root),
            Err(Missing::NotAvailable(_))
        ));
        assert!(matches!(
            EnergyMeter::start_at(&root.join("nope")),
            Err(Missing::NotAvailable(_))
        ));
        zone(&root, "intel-rapl:0", "pkg<script>", 10, 0);
        let mut m = EnergyMeter::start_at(&root).unwrap();
        // Hostile zone names are replaced.
        // Backwards with no known range: incomplete, not a wrong number.
        // SECURITY: Convert sysfs paths to Windows-compatible names (CWE-73) to match zone() conversion
        #[cfg(windows)]
        std::fs::write(root.join("intel_rapl_0/energy_uj"), "5").unwrap();
        #[cfg(not(windows))]
        std::fs::write(root.join("intel-rapl:0/energy_uj"), "5").unwrap();
        m.sample();
        let r = m.finish();
        assert_eq!(r.zones, vec!["package"]);
        assert!(matches!(
            r.energy_j,
            crate::drive_health::Reading::Missing(Missing::NotAvailable(_))
        ));
        #[cfg(windows)]
        std::fs::write(root.join("intel_rapl_0/energy_uj"), "not a number").unwrap();
        #[cfg(not(windows))]
        std::fs::write(root.join("intel-rapl:0/energy_uj"), "not a number").unwrap();
        assert!(matches!(
            EnergyMeter::start_at(&root),
            Err(Missing::NotAvailable(_))
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn root_only_counter_is_not_permitted() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp("perm");
        zone(&root, "intel-rapl:0", "package-0", 10, 100);
        let f = root.join("intel-rapl:0/energy_uj");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root can read anyway (the cloud container runs as root); only check the non-root case.
        if std::fs::File::open(&f).is_err() {
            assert!(matches!(
                EnergyMeter::start_at(&root),
                Err(Missing::NotPermitted(_))
            ));
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn report_serializes_with_missing_reason() {
        let r = unavailable(Missing::NotAvailable("no sensor".into()), 1.5);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["energy_j"]["status"], "not_available");
        assert_eq!(v["sensor"], "none");
        assert!(v.get("avg_power_w").is_none());
    }
}
