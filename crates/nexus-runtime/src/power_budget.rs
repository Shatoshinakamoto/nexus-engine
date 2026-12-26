// =============================================================================
// Security references in this file: CWE-400, CWE-20, CWE-22, NIST CM-7 (cited in the comments below).
//
// File: crates/nexus-runtime/src/power_budget.rs
// Purpose: Adaptive hardware proprioception and power-budget scaling, the shared fourth mode
//          "power" profile quality (2026-12-08). Reads live RAM, thermal and battery headroom and
//          turns it into a width factor (how much of a slice / batch / branch set to run) and a
//          concurrency cap, so work shrinks before the machine swaps, throttles or drains.
//
// Readings on Linux (read-only sysfs/procfs, nothing is written):
//   - RAM: /proc/meminfo MemAvailable and MemTotal.
//   - Thermal: /sys/class/thermal/thermal_zone*/temp (millidegrees C) and the zone's lowest
//     "passive" or "hot" trip point, falling back to "critical" minus 15 C, else DEFAULT_LIMIT_C.
//   - Battery: /sys/class/power_supply/*/type == Battery, status, capacity.
// Readings on Windows (two read-only kernel32 calls, nothing is written):
//   - RAM: GlobalMemoryStatusEx. Battery: GetSystemPowerStatus. No temperature is read there.
// Other platforms read nothing and say so (`measured: false`, factor 1.0): never an estimate.
//
// Policy (documented constants, not measured optima; change them here):
//   - RAM free fraction  < 0.10 -> 0.25, < 0.20 -> 0.50, < 0.35 -> 0.75, else 1.0
//   - hottest zone       >= limit -> 0.25, >= limit - 5 C -> 0.50, else 1.0
//   - on battery and     <= 10 % -> 0.25, <= 20 % -> 0.50, else 1.0 (charging/AC: 1.0)
//   - width factor = min of the three; concurrency = max(1, floor(cores * factor)).
//
// Inputs:  sysfs/procfs text (trusted OS, still size-capped and strictly parsed) or the two
//          Windows structures, or a root directory for tests (`read_headroom_from`).
// Outputs: `Headroom`, `PowerScale`.
// Security controls:
//   - CWE-400: each file read capped at 4 KiB; at most 64 thermal zones and 16 supplies.
//   - CWE-20: numbers parsed strictly; out-of-range readings (e.g. 1000 C) are ignored.
//   - CWE-22: paths are fixed names under the given root; no input-derived path components
//     other than directory entries the OS lists.
//   - Read-only: never writes cooling or power limits (that would change machine behaviour).
// Dependencies: std and `serde`; on Windows also the system library kernel32, declared here with
//          `extern "system"`, so no crate is added.
// =============================================================================

use std::path::Path;

use serde::{Deserialize, Serialize};

const MAX_FILE: u64 = 4096;
const MAX_ZONES: usize = 64;
const MAX_SUPPLIES: usize = 16;
/// Thermal limit used when a zone reports no usable trip point.
pub const DEFAULT_LIMIT_C: f32 = 90.0;

/// Live headroom snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Headroom {
    /// True when at least the RAM reading came from the OS.
    pub measured: bool,
    pub ram_available_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    /// Hottest zone temperature and that zone's limit.
    pub hottest_c: Option<f32>,
    pub limit_c: Option<f32>,
    /// Some(true) when running on battery (discharging).
    pub on_battery: Option<bool>,
    pub battery_pct: Option<u8>,
}

/// What to run under the current headroom.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerScale {
    /// 0.25 ..= 1.0; multiply slice width / batch size / branch count by this.
    pub width_factor: f32,
    /// 1 ..= cores.
    pub max_concurrency: usize,
    /// Human-readable reasons for every factor below 1.0.
    pub reasons: Vec<String>,
}

impl PowerScale {
    /// Scales a requested amount (slices, branches, batch) down by the width factor, at least 1.
    pub fn allowed(&self, requested: usize) -> usize {
        if requested == 0 {
            return 0;
        }
        ((requested as f64 * self.width_factor as f64).floor() as usize).clamp(1, requested)
    }
}

fn read_capped(p: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    // SECURITY: bounded read (CWE-400).
    f.take(MAX_FILE).read_to_string(&mut s).ok()?;
    Some(s)
}

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key) && l[key.len()..].starts_with(':'))
        .and_then(|l| {
            l[key.len() + 1..]
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .ok()
        })
}

fn milli_c(s: &str) -> Option<f32> {
    let v: i64 = s.trim().parse().ok()?;
    let c = v as f32 / 1000.0;
    // SECURITY: ignore absurd readings rather than act on them (CWE-20).
    (-40.0..=150.0).contains(&c).then_some(c)
}

/// Reads headroom from the live OS (Linux sysfs/procfs or Windows Win32 `GlobalMemoryStatusEx`
/// + `GetSystemPowerStatus`, `FM-PC-XI-10`); elsewhere returns an unmeasured snapshot.
pub fn read_headroom() -> Headroom {
    #[cfg(target_os = "linux")]
    {
        read_headroom_from(Path::new("/"))
    }
    #[cfg(target_os = "windows")]
    {
        read_headroom_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Headroom {
            measured: false,
            ram_available_mb: None,
            ram_total_mb: None,
            hottest_c: None,
            limit_c: None,
            on_battery: None,
            battery_pct: None,
        }
    }
}

/// Windows live headroom reader using read-only `kernel32.dll` `GlobalMemoryStatusEx` and
/// `GetSystemPowerStatus` (`FM-PC-XI-10`).
///
/// # Security
/// - Read-only OS queries; zero registry/power-plan writes (NIST CM-7).
/// - Validates struct `dw_length` before calling `GlobalMemoryStatusEx` and ignores sentinel
///   values (`255` = unknown battery percentage, CWE-20).
#[cfg(target_os = "windows")]
fn read_headroom_windows() -> Headroom {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
    }

    let mut mem = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let (ram_available_mb, ram_total_mb) = unsafe {
        if GlobalMemoryStatusEx(&mut mem) != 0 && mem.ull_total_phys > 0 {
            (
                Some(mem.ull_avail_phys / (1024 * 1024)),
                Some(mem.ull_total_phys / (1024 * 1024)),
            )
        } else {
            (None, None)
        }
    };

    let mut pwr = SystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: u32::MAX,
        battery_full_life_time: u32::MAX,
    };
    let (on_battery, battery_pct) = unsafe {
        if GetSystemPowerStatus(&mut pwr) != 0 {
            // ac_line_status: 0 = offline (battery), 1 = online (AC), 255 = unknown
            let batt = match pwr.ac_line_status {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            };
            // battery_life_percent: 0..=100 valid; 255 = unknown/no battery
            let pct = (pwr.battery_life_percent <= 100).then_some(pwr.battery_life_percent);
            (batt, pct)
        } else {
            (None, None)
        }
    };

    Headroom {
        measured: ram_available_mb.is_some() && ram_total_mb.is_some(),
        ram_available_mb,
        ram_total_mb,
        hottest_c: None,
        limit_c: None,
        on_battery,
        battery_pct,
    }
}

/// Reads headroom from `root` laid out like `/` (`proc/meminfo`, `sys/class/...`). For tests.
pub fn read_headroom_from(root: &Path) -> Headroom {
    let mem = read_capped(&root.join("proc/meminfo"));
    let avail = mem
        .as_deref()
        .and_then(|m| meminfo_kb(m, "MemAvailable"))
        .map(|k| k / 1024);
    let total = mem
        .as_deref()
        .and_then(|m| meminfo_kb(m, "MemTotal"))
        .map(|k| k / 1024);

    let mut hottest: Option<(f32, f32)> = None;
    if let Ok(rd) = std::fs::read_dir(root.join("sys/class/thermal")) {
        let mut zones: Vec<_> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
            .collect();
        zones.sort_by_key(|e| e.file_name());
        for z in zones.into_iter().take(MAX_ZONES) {
            let p = z.path();
            let Some(t) = read_capped(&p.join("temp")).and_then(|s| milli_c(&s)) else {
                continue;
            };
            let mut limit: Option<f32> = None;
            let mut critical: Option<f32> = None;
            for i in 0..16 {
                let Some(kind) = read_capped(&p.join(format!("trip_point_{i}_type"))) else {
                    break;
                };
                let Some(tc) =
                    read_capped(&p.join(format!("trip_point_{i}_temp"))).and_then(|s| milli_c(&s))
                else {
                    continue;
                };
                match kind.trim() {
                    "passive" | "hot" => limit = Some(limit.map_or(tc, |l: f32| l.min(tc))),
                    "critical" => critical = Some(tc),
                    _ => {}
                }
            }
            let lim = limit
                .or(critical.map(|c| c - 15.0))
                .unwrap_or(DEFAULT_LIMIT_C);
            // Track the zone with the least headroom.
            if hottest.is_none_or(|(ht, hl)| t - lim > ht - hl) {
                hottest = Some((t, lim));
            }
        }
    }

    let mut on_battery = None;
    let mut pct = None;
    if let Ok(rd) = std::fs::read_dir(root.join("sys/class/power_supply")) {
        let mut sups: Vec<_> = rd.flatten().collect();
        sups.sort_by_key(|e| e.file_name());
        for s in sups.into_iter().take(MAX_SUPPLIES) {
            let p = s.path();
            if read_capped(&p.join("type")).as_deref().map(str::trim) != Some("Battery") {
                continue;
            }
            let status = read_capped(&p.join("status")).unwrap_or_default();
            on_battery = Some(status.trim() == "Discharging");
            pct = read_capped(&p.join("capacity"))
                .and_then(|c| c.trim().parse::<u8>().ok())
                .filter(|c| *c <= 100);
            break;
        }
    }
    Headroom {
        measured: avail.is_some() && total.is_some(),
        ram_available_mb: avail,
        ram_total_mb: total,
        hottest_c: hottest.map(|h| h.0),
        limit_c: hottest.map(|h| h.1),
        on_battery,
        battery_pct: pct,
    }
}

/// Turns headroom into a width factor and a concurrency cap for `cores` cores (policy in header).
pub fn scale(h: &Headroom, cores: usize) -> PowerScale {
    let cores = cores.max(1);
    let mut f = 1.0f32;
    let mut reasons = Vec::new();
    if let (Some(a), Some(t)) = (h.ram_available_mb, h.ram_total_mb) {
        if t > 0 {
            let frac = a as f32 / t as f32;
            let r = if frac < 0.10 {
                0.25
            } else if frac < 0.20 {
                0.5
            } else if frac < 0.35 {
                0.75
            } else {
                1.0
            };
            if r < 1.0 {
                reasons.push(format!("RAM: {:.0}% free -> x{r}", frac * 100.0));
            }
            f = f.min(r);
        }
    }
    if let (Some(c), Some(l)) = (h.hottest_c, h.limit_c) {
        let r = if c >= l {
            0.25
        } else if c >= l - 5.0 {
            0.5
        } else {
            1.0
        };
        if r < 1.0 {
            reasons.push(format!("thermal: {c:.0} C vs limit {l:.0} C -> x{r}"));
        }
        f = f.min(r);
    }
    if h.on_battery == Some(true) {
        if let Some(p) = h.battery_pct {
            let r = if p <= 10 {
                0.25
            } else if p <= 20 {
                0.5
            } else {
                1.0
            };
            if r < 1.0 {
                reasons.push(format!("battery: {p}% discharging -> x{r}"));
            }
            f = f.min(r);
        }
    }
    let conc = ((cores as f32 * f).floor() as usize).clamp(1, cores);
    PowerScale {
        width_factor: f,
        max_concurrency: conc,
        reasons,
    }
}

/// Live scale for this machine's available parallelism.
pub fn current_scale() -> PowerScale {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    scale(&read_headroom(), cores)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_parse() {
        let m = "MemTotal:       16000000 kB\nMemFree: 1 kB\nMemAvailable:    4000000 kB\n";
        assert_eq!(meminfo_kb(m, "MemAvailable"), Some(4_000_000));
        assert_eq!(meminfo_kb(m, "MemTotal"), Some(16_000_000));
        assert_eq!(meminfo_kb(m, "Mem"), None);
    }

    #[test]
    fn absurd_temperature_ignored() {
        assert_eq!(milli_c("999999"), None);
        assert_eq!(milli_c("45000"), Some(45.0));
    }

    #[test]
    fn battery_below_20_drops_width_factor() {
        let h = Headroom {
            measured: true,
            ram_available_mb: Some(32_000),
            ram_total_mb: Some(64_000),
            hottest_c: None,
            limit_c: None,
            on_battery: Some(true),
            battery_pct: Some(15),
        };
        let s = scale(&h, 16);
        assert_eq!(s.width_factor, 0.5);
        assert_eq!(s.max_concurrency, 8);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_live_headroom_measures_ram() {
        let h = read_headroom();
        assert!(
            h.measured,
            "Windows GlobalMemoryStatusEx must report measured=true"
        );
        assert!(h.ram_total_mb.unwrap_or(0) > 1024);
        assert!(h.ram_available_mb.unwrap_or(0) > 0);
    }
}
