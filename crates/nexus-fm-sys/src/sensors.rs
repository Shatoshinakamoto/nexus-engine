// =============================================================================
// File: crates/nexus-fm-sys/src/sensors.rs
// @security NIST SP 800-53 SI-4 / SI-10 / SC-5, CWE-20 / CWE-400 / CWE-703
// Purpose: Hardware proprioception inputs for the duty-cycle governor (CAP-035), thermal / power slice
//          throttling (grid columns "Thermal-Junction & Battery-Wattage Adaptive Slice Throttling" and
//          "Adaptive Hardware Proprioception & Power-Budget Scaling") and the SSD wear guard (CAP-036).
//   - Linux: reads the kernel's own sysfs formats: thermal_zone*/temp (millidegrees C),
//     power_supply/*/{type,status,online,capacity,power_now,current_now,voltage_now} (micro-units),
//     powercap/intel-rapl:*/energy_uj, and /proc/self/io for this process's storage writes.
//     The sysfs root is a parameter so tests can point it at a fixture tree in the same format; the
//     production root is `/sys`.
//   - Windows: GetSystemPowerStatus (AC line, battery percent). Windows exposes no unprivileged thermal
//     zone API, so `max_temp_c` stays `None` there (the governor then uses power and load only); the PC
//     pass records what this PC reports.
// Trust: sensor files are untrusted text: each read is capped at 4 KB, at most 64 entries per class are
//        scanned, and values outside physical ranges are discarded (CWE-20, CWE-400).
// =============================================================================

use std::path::Path;

/// One reading of the machine's thermal and power state. `None` = sensor absent or unreadable.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SensorSnapshot {
    /// Hottest thermal zone in degrees C.
    pub max_temp_c: Option<f32>,
    /// True when running on battery (no AC line online and a battery discharging).
    pub on_battery: Option<bool>,
    /// Battery discharge power in watts.
    pub discharge_w: Option<f32>,
    /// Battery charge percent.
    pub battery_pct: Option<f32>,
    /// Cumulative package energy (RAPL) in microjoules.
    pub rapl_energy_uj: Option<u64>,
}

fn read_small(p: &Path) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    // SECURITY: never read more than 4 KB from a sensor file (CWE-400).
    f.by_ref().take(4096).read_to_string(&mut s).ok()?;
    Some(s.trim().to_string())
}

fn read_num(p: &Path) -> Option<f64> {
    read_small(p)?.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn entries(dir: &Path, prefix: &str) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(prefix))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.truncate(64);
    v
}

/// Reads the Linux sysfs sensor tree rooted at `sys_root` (normally `/sys`).
pub fn read_linux(sys_root: &Path) -> SensorSnapshot {
    let mut s = SensorSnapshot::default();
    for z in entries(&sys_root.join("class/thermal"), "thermal_zone") {
        if let Some(m) = read_num(&z.join("temp")) {
            let c = (m / 1000.0) as f32;
            // Discard impossible readings (disconnected sensors report -273 or huge values).
            if (-40.0..=150.0).contains(&c) {
                s.max_temp_c = Some(s.max_temp_c.map_or(c, |x| x.max(c)));
            }
        }
    }
    let mut ac_online = false;
    let mut discharging = false;
    for p in entries(&sys_root.join("class/power_supply"), "") {
        let ty = read_small(&p.join("type")).unwrap_or_default();
        if ty == "Mains" || ty == "USB" {
            ac_online |= read_num(&p.join("online")) == Some(1.0);
        } else if ty == "Battery" {
            discharging |= read_small(&p.join("status")).as_deref() == Some("Discharging");
            if let Some(c) = read_num(&p.join("capacity")).filter(|c| (0.0..=100.0).contains(c)) {
                s.battery_pct = Some(c as f32);
            }
            let w = read_num(&p.join("power_now"))
                .map(|uw| uw / 1e6)
                .or_else(|| {
                    Some(
                        read_num(&p.join("current_now"))? * read_num(&p.join("voltage_now"))?
                            / 1e12,
                    )
                });
            if let Some(w) = w.filter(|w| (0.0..=1000.0).contains(w)) {
                s.discharge_w = Some(w as f32);
            }
            s.on_battery = Some(false);
        }
    }
    if s.on_battery.is_some() {
        s.on_battery = Some(discharging && !ac_online);
    }
    if let Some(r) = entries(&sys_root.join("class/powercap"), "intel-rapl:").first() {
        s.rapl_energy_uj = read_num(&r.join("energy_uj")).map(|v| v as u64);
    }
    s
}

/// Reads this machine's sensors.
pub fn read_system() -> SensorSnapshot {
    #[cfg(target_os = "linux")]
    {
        read_linux(Path::new("/sys"))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        // SAFETY: zeroed POD out-parameter.
        let mut st: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: valid out-pointer.
        if unsafe { GetSystemPowerStatus(&mut st) } == 0 {
            return SensorSnapshot::default();
        }
        SensorSnapshot {
            on_battery: match st.ACLineStatus {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            },
            battery_pct: (st.BatteryLifePercent <= 100).then_some(st.BatteryLifePercent as f32),
            ..Default::default()
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        SensorSnapshot::default()
    }
}

/// Storage I/O this process caused (Linux /proc/self/io). `write_bytes` counts bytes sent to the
/// block layer, which is what wears an SSD.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoCounters {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Parses `/proc/self/io` (Linux). `None` elsewhere or when the file is unavailable.
pub fn process_io() -> Option<IoCounters> {
    io_counters(Path::new("/proc/self/io"))
}

/// Storage I/O caused by the calling thread only (Linux `/proc/thread-self/io`). Use it to measure one
/// operation while other threads of the process may be writing (a test binary runs tests in parallel,
/// so whole-process counters pick up their writes). `None` elsewhere or when the file is unavailable.
pub fn thread_io() -> Option<IoCounters> {
    io_counters(Path::new("/proc/thread-self/io"))
}

/// Reads the `read_bytes:` / `write_bytes:` lines of a `/proc/.../io` file (bounded read).
fn io_counters(path: &Path) -> Option<IoCounters> {
    let s = read_small(path)?;
    let get = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(k)?.trim().parse::<u64>().ok())
    };
    Some(IoCounters {
        read_bytes: get("read_bytes:")?,
        write_bytes: get("write_bytes:")?,
    })
}

/// Available memory in bytes from `/proc/meminfo` (`MemAvailable`).
pub fn mem_available(proc_root: &Path) -> Option<u64> {
    let s = read_small(&proc_root.join("meminfo"))?;
    s.lines()
        .find_map(|l| {
            l.strip_prefix("MemAvailable:")?
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map(|kb| kb * 1024)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    fn w(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }
    // Windows forbids ':' in file names (os error 267), and the sysfs layout only exists on Linux anyway.
    #[cfg(unix)]
    #[test]
    fn parses_kernel_sysfs_formats() {
        let r = std::env::temp_dir().join(format!("nexus_fm_sys_sensors_{}", std::process::id()));
        w(&r.join("class/thermal/thermal_zone0/temp"), "45000\n");
        w(&r.join("class/thermal/thermal_zone1/temp"), "81500\n");
        w(&r.join("class/thermal/thermal_zone2/temp"), "-273000\n");
        w(&r.join("class/power_supply/AC/type"), "Mains\n");
        w(&r.join("class/power_supply/AC/online"), "0\n");
        w(&r.join("class/power_supply/BAT0/type"), "Battery\n");
        w(&r.join("class/power_supply/BAT0/status"), "Discharging\n");
        w(&r.join("class/power_supply/BAT0/capacity"), "57\n");
        w(&r.join("class/power_supply/BAT0/current_now"), "1500000\n");
        w(&r.join("class/power_supply/BAT0/voltage_now"), "12000000\n");
        w(
            &r.join("class/powercap/intel-rapl:0/energy_uj"),
            "123456789\n",
        );
        let s = read_linux(&r);
        assert_eq!(s.max_temp_c, Some(81.5));
        assert_eq!(s.on_battery, Some(true));
        assert_eq!(s.battery_pct, Some(57.0));
        assert!((s.discharge_w.unwrap() - 18.0).abs() < 1e-4);
        assert_eq!(s.rapl_energy_uj, Some(123_456_789));
        w(&r.join("class/power_supply/AC/online"), "1\n");
        assert_eq!(read_linux(&r).on_battery, Some(false));
        assert_eq!(
            read_linux(Path::new("/nonexistent")),
            SensorSnapshot::default()
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn proc_counters_read() {
        assert!(process_io().is_some());
        assert!(mem_available(Path::new("/proc")).unwrap() > 0);
    }
}
