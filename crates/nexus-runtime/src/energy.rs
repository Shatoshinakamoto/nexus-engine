// =============================================================================
// energy.rs — read-only CPU energy counters and the "Eco" thread choice (RTM-14)
// =============================================================================
//
// Purpose: CPU decode is memory-bandwidth bound, so threads beyond the bandwidth "knee"
//          (fewest threads reaching 90 % of peak read bandwidth, see mem_bandwidth.rs) add
//          heat and power draw, not speed. This module
//            1. reads package energy counters where the OS exposes them read-only
//               (Linux powercap / RAPL: /sys/class/powercap/<zone>/energy_uj), so `bench`
//               can report joules per token, and
//            2. gives `NEXUS_ECO=1`: matvec threads default to the measured knee.
//
// Inputs:  sysfs files (trusted OS, still size-capped and parsed strictly); env NEXUS_ECO.
// Outputs: `EnergyReading` snapshots and `joules_between`; `eco_threads()`.
//
// Platforms: Linux powercap only. Windows has no unprivileged, documented package energy
//            counter (the Energy Meter Interface needs a device IOCTL; left for later);
//            macOS exposes none without root. Everywhere else the counter is `None` and
//            reports say "not measured" — never an estimate (RTM-D1).
//
// Security controls:
//   - CWE-400: every file read capped at 4 KiB; at most 64 zones.
//   - CWE-20: counters parsed as u64 decimal only; wrap-around handled with the zone's
//     max_energy_range_uj, a reading that goes backwards without a valid range is dropped.
//   - Read-only: never writes powercap limits (that would change the machine's behaviour).
//   - NIST SI-10: NEXUS_ECO allow-list ("1"/"true"/"on").
//   - Note: on many Linux systems energy_uj is root-only (since the 2020 PLATYPUS side
//     channel, CVE-2020-8694); we do not ask for privileges and report `None` instead.
//
// Dependencies: std only. Removal: delete this file, its `pub mod` line in lib.rs, the
//               `eco` branch in `matvec_threads` and the energy fields in `bench`.
// =============================================================================

use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 4096;
const MAX_ZONES: usize = 64;

/// One snapshot of every readable package-level energy zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyReading {
    /// `(zone path, energy_uj, max_energy_range_uj)` per readable package zone.
    zones: Vec<(PathBuf, u64, Option<u64>)>,
}

fn read_small(p: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    // SECURITY: bounded read (CWE-400).
    f.take(MAX_FILE).read_to_string(&mut s).ok()?;
    Some(s)
}

fn read_u64(p: &Path) -> Option<u64> {
    read_small(p)?.trim().parse().ok()
}

/// Reads package energy zones under `root` (normally `/sys/class/powercap`).
///
/// Only top-level zones whose `name` starts with `package` are summed (sub-zones such as
/// `core` or `dram` are inside the package total or measured separately). Returns `None`
/// when no zone is readable (no RAPL, VM, or root-only counters).
pub fn read_from(root: &Path) -> Option<EnergyReading> {
    let rd = std::fs::read_dir(root).ok()?;
    let mut zones = Vec::new();
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for z in entries.into_iter().take(MAX_ZONES) {
        let fname = z.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Top-level zones look like `intel-rapl:0` (one colon); sub-zones `intel-rapl:0:0`.
        if fname.matches(':').count() != 1 {
            continue;
        }
        let name = read_small(&z.join("name")).unwrap_or_default();
        if !name.trim().starts_with("package") {
            continue;
        }
        if let Some(uj) = read_u64(&z.join("energy_uj")) {
            zones.push((z.clone(), uj, read_u64(&z.join("max_energy_range_uj"))));
        }
    }
    (!zones.is_empty()).then_some(EnergyReading { zones })
}

/// Snapshot of this machine's package energy, if readable.
pub fn read() -> Option<EnergyReading> {
    if cfg!(target_os = "linux") {
        read_from(Path::new("/sys/class/powercap"))
    } else {
        None
    }
}

/// Joules used between two snapshots of the same zones. Handles one counter wrap per
/// zone; returns `None` if the zone sets differ or a counter went backwards without a
/// known range.
pub fn joules_between(a: &EnergyReading, b: &EnergyReading) -> Option<f64> {
    if a.zones.len() != b.zones.len() {
        return None;
    }
    let mut uj: u128 = 0;
    for ((pa, ea, ra), (pb, eb, _)) in a.zones.iter().zip(&b.zones) {
        if pa != pb {
            return None;
        }
        let d = if eb >= ea {
            (eb - ea) as u128
        } else {
            // Counter wrapped: range - a + b.
            let r = (*ra)?;
            if *ea > r {
                return None;
            }
            (r - ea) as u128 + *eb as u128
        };
        uj += d;
    }
    Some(uj as f64 / 1e6)
}

/// Whether `NEXUS_ECO` asks for the bandwidth-knee thread count.
pub fn eco_enabled() -> bool {
    // SECURITY: allow-list parse (NIST SI-10).
    matches!(
        std::env::var("NEXUS_ECO").ok().as_deref().map(str::trim),
        Some("1") | Some("true") | Some("on")
    )
}

/// Eco thread count: the measured bandwidth knee (cached sweep, about a second once per
/// process), never more than the logical CPUs.
pub fn eco_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    crate::mem_bandwidth::cached().knee_threads.clamp(1, cpus)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;

    #[cfg(unix)]
    struct Scratch(PathBuf);
    #[cfg(unix)]
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("nexus-energy-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn zone(root: &Path, dir: &str, name: &str, uj: u64, range: Option<u64>) {
        let z = root.join(dir);
        fs::create_dir_all(&z).unwrap();
        fs::write(z.join("name"), format!("{name}\n")).unwrap();
        fs::write(z.join("energy_uj"), format!("{uj}\n")).unwrap();
        if let Some(r) = range {
            fs::write(z.join("max_energy_range_uj"), format!("{r}\n")).unwrap();
        }
    }

    #[test]
    // Unix-only: RAPL zone folders are named "intel-rapl:0" and ":" is illegal in Windows paths (os error 267);
    // RAPL itself is Linux sysfs. The assertions are unchanged.
    #[cfg(unix)]
    fn sums_package_zones_and_skips_subzones() {
        let s = Scratch::new("a");
        zone(
            &s.0,
            "intel-rapl:0",
            "package-0",
            1_000_000,
            Some(10_000_000),
        );
        zone(
            &s.0,
            "intel-rapl:1",
            "package-1",
            2_000_000,
            Some(10_000_000),
        );
        zone(&s.0, "intel-rapl:0:0", "core", 5, None);
        zone(&s.0, "intel-rapl:2", "psys", 7, None);
        let a = read_from(&s.0).unwrap();
        assert_eq!(a.zones.len(), 2);
        zone(
            &s.0,
            "intel-rapl:0",
            "package-0",
            3_500_000,
            Some(10_000_000),
        );
        // Zone 1 wrapped: 10_000_000 - 2_000_000 + 500_000 = 8_500_000 uJ.
        zone(&s.0, "intel-rapl:1", "package-1", 500_000, Some(10_000_000));
        let b = read_from(&s.0).unwrap();
        let j = joules_between(&a, &b).unwrap();
        assert!((j - 11.0).abs() < 1e-9, "{j}");
    }

    #[test]
    // Unix-only: RAPL zone folders are named "intel-rapl:0" and ":" is illegal in Windows paths (os error 267);
    // RAPL itself is Linux sysfs. The assertions are unchanged.
    #[cfg(unix)]
    fn unreadable_or_hostile_counters_give_none() {
        let s = Scratch::new("b");
        assert!(read_from(&s.0).is_none());
        zone(&s.0, "intel-rapl:0", "package-0", 0, None);
        fs::write(s.0.join("intel-rapl:0/energy_uj"), "not-a-number").unwrap();
        assert!(read_from(&s.0).is_none());
        // Backwards without a range is refused, not guessed.
        zone(&s.0, "intel-rapl:0", "package-0", 100, None);
        let a = read_from(&s.0).unwrap();
        zone(&s.0, "intel-rapl:0", "package-0", 50, None);
        let b = read_from(&s.0).unwrap();
        assert_eq!(joules_between(&a, &b), None);
        assert!(read_from(Path::new("/definitely/not/here")).is_none());
    }

    #[test]
    fn eco_threads_is_bounded() {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let t = eco_threads();
        assert!(t >= 1 && t <= cpus);
    }
}
