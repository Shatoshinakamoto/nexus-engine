//! File: claude-rust/core/src/sysstats.rs
//!
//! Purpose: the live RAM / CPU readout in NEXUS Desktop's status bar (plan NTI-36, LM Studio's "System resources
//! usage" in its bottom bar): total and available memory and CPU use since the previous reading. GPU memory is not
//! read here: reading it would mean opening a GPU device, which the owner's GPU rule (2026-12-01,
//! docs/security/gpu-safety-rules.md) treats as GPU work; the status bar shows the runtime's own figure instead
//! when it reports one.
//! Inputs: the operating system's counters (`/proc/meminfo`, `/proc/stat` on Linux; GlobalMemoryStatusEx and
//! GetSystemTimes on Windows; sysctl on macOS, memory only).
//! Outputs: `{memTotal, memAvailable, cpuPercent|null, cores}`.
//! Security: reads OS counters only; no paths, names or process lists leave this module (CWE-200). No new crates.
//!
//! Dependencies: crate::agent_auto::memory (already used by `nexus --auto`), libc / windows-sys (already pinned).

use std::sync::Mutex;

use serde_json::{json, Value};

/// (busy, total) CPU ticks of the previous reading.
static LAST: Mutex<Option<(u64, u64)>> = Mutex::new(None);

/// Busy and total CPU time counters, in the OS's own unit.
fn cpu_ticks() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        let line = text.lines().find(|l| l.starts_with("cpu "))?;
        let n: Vec<u64> = line.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        if n.len() < 5 {
            return None;
        }
        let idle = n[3] + n.get(4).copied().unwrap_or(0);
        let total: u64 = n.iter().take(8).sum();
        return Some((total.saturating_sub(idle), total));
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetSystemTimes;
        let mut idle: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
        let mut user: FILETIME = unsafe { std::mem::zeroed() };
        // SAFETY: three valid, zeroed out-parameters of the right type.
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return None;
        }
        let ft = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
        // Kernel time includes idle time.
        let total = ft(kernel) + ft(user);
        return Some((total.saturating_sub(ft(idle)), total));
    }
    #[allow(unreachable_code)]
    None
}

/// CPU use between two readings, percent.
pub fn cpu_percent(prev: (u64, u64), now: (u64, u64)) -> Option<f64> {
    let busy = now.0.checked_sub(prev.0)?;
    let total = now.1.checked_sub(prev.1)?;
    (total > 0).then(|| (busy as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

/// One reading for the status bar. The first call has no CPU figure (it needs two readings).
pub fn read() -> Value {
    let mem = crate::agent_auto::memory();
    let now = cpu_ticks();
    let cpu = {
        let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
        let pct = match (*last, now) {
            (Some(p), Some(n)) => cpu_percent(p, n),
            _ => None,
        };
        if now.is_some() {
            *last = now;
        }
        pct
    };
    json!({
        "memTotal": mem.map(|m| m.total),
        "memAvailable": mem.map(|m| m.available),
        "cpuPercent": cpu.map(|c| (c * 10.0).round() / 10.0),
        "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_math() {
        assert_eq!(cpu_percent((100, 1000), (150, 1100)), Some(50.0));
        assert_eq!(cpu_percent((100, 1000), (100, 1000)), None);
        assert_eq!(
            cpu_percent((100, 1000), (50, 900)),
            None,
            "counters that went back are ignored"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reads_real_counters() {
        let a = read();
        assert!(a["memTotal"].as_u64().unwrap() > 0);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let b = read();
        let c = b["cpuPercent"].as_f64();
        assert!(c.is_none_or(|c| (0.0..=100.0).contains(&c)));
    }
}
