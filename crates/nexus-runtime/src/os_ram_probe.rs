// =============================================================================
// os_ram_probe.rs — FLM-05: OS free physical RAM probe, anti-repeat benchmark
//                   hygiene validator, and Windows+NVIDIA Ollama mmap hint.
//
// Grounded in Apache-2.0 `rohitrppatil9188/ferrous-llm` v0.4.1 (`src/profiler.rs`,
// `BENCHMARKS_V2.md`, Video 33 `i29N3HB_o4Q`), parity with `nexus-router` NXR-21
// and `nexus-p2p-network` `internal/hwtier/spill.go`.
//
// Security controls:
//   - Zero new external crates (`GlobalMemoryStatusEx` via `kernel32` on Windows,
//     bounded `/proc/meminfo` read <= 64 KiB on Linux, `CWE-400`).
//   - Prompt hygiene hashes via `sha2` (never stores/logs raw prompt text).
//   - Read-only telemetry only; strictly honors `CCR-1` / `CCR-5`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Minimum recommended free physical OS RAM (MiB) before warning / throttling
/// spillover model loads (`CCR-1` / `CCR-5`, parity with `NXR-21`).
pub const MIN_FREE_OS_RAM_MIB_FLOOR: u64 = 1024;

/// Maximum bytes read from `/proc/meminfo` on Linux (`CWE-400`).
#[cfg(target_os = "linux")]
const MAX_MEMINFO_BYTES: usize = 64 * 1024;

/// Live physical OS memory snapshot in MiB (`1 MiB = 1,048,576 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsMemorySnapshot {
    pub total_phys_mib: u64,
    pub available_phys_mib: u64,
    pub below_safety_floor: bool,
}

/// Probe current host free physical RAM (returns `None` on unsupported platforms).
pub fn probe_os_memory() -> Option<OsMemorySnapshot> {
    platform_probe_os_memory()
}

/// Parse Linux `/proc/meminfo` text safely (handles `MemTotal` + `MemAvailable`).
pub fn parse_proc_meminfo(text: &str) -> Option<OsMemorySnapshot> {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_kib_field(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = parse_kib_field(rest);
        }
        if total_kib.is_some() && avail_kib.is_some() {
            break;
        }
    }
    let total_phys_mib = total_kib? / 1024;
    let available_phys_mib = avail_kib? / 1024;
    Some(OsMemorySnapshot {
        total_phys_mib,
        available_phys_mib,
        below_safety_floor: available_phys_mib < MIN_FREE_OS_RAM_MIB_FLOOR,
    })
}

fn parse_kib_field(raw: &str) -> Option<u64> {
    raw.split_whitespace().next()?.parse::<u64>().ok()
}

#[cfg(windows)]
fn platform_probe_os_memory() -> Option<OsMemorySnapshot> {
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

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MemoryStatusEx {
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
    // SAFETY: `status` is initialized, properly aligned, and `dw_length` matches its exact size.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        return None;
    }
    const MIB: u64 = 1024 * 1024;
    let total_phys_mib = status.ull_total_phys / MIB;
    let available_phys_mib = status.ull_avail_phys / MIB;
    Some(OsMemorySnapshot {
        total_phys_mib,
        available_phys_mib,
        below_safety_floor: available_phys_mib < MIN_FREE_OS_RAM_MIB_FLOOR,
    })
}

#[cfg(target_os = "linux")]
fn platform_probe_os_memory() -> Option<OsMemorySnapshot> {
    use std::io::Read;
    let file = std::fs::File::open("/proc/meminfo").ok()?;
    let mut buf = String::new();
    file.take(MAX_MEMINFO_BYTES as u64)
        .read_to_string(&mut buf)
        .ok()?;
    parse_proc_meminfo(&buf)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_probe_os_memory() -> Option<OsMemorySnapshot> {
    None
}

/// Four mandatory workloads in the FLM-05 anti-repeat benchmark protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchWorkloadKind {
    ColdStart,
    DiverseZeroRepeat,
    MultiTurn,
    RivalTuned,
}

/// Result of checking a benchmark prompt suite for repeated-prompt cache inflation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchHygieneReport {
    pub workload: BenchWorkloadKind,
    pub total_prompts: usize,
    pub unique_prompts: usize,
    pub duplicate_count: usize,
    pub cache_inflation_risk: bool,
    pub reason: &'static str,
}

/// Validate a prompt list without retaining raw prompt text (SHA-256 digests only).
pub fn evaluate_diverse_bench_hygiene(
    workload: BenchWorkloadKind,
    prompts: &[&str],
) -> BenchHygieneReport {
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    for p in prompts {
        let mut h = Sha256::new();
        h.update(p.trim().as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        seen.insert(digest);
    }
    let total_prompts = prompts.len();
    let unique_prompts = seen.len();
    let duplicate_count = total_prompts.saturating_sub(unique_prompts);
    let cache_inflation_risk =
        matches!(workload, BenchWorkloadKind::DiverseZeroRepeat) && duplicate_count > 0;
    let reason = if total_prompts == 0 {
        "empty prompt set"
    } else if cache_inflation_risk {
        "duplicate prompts inflate MoE hot-cache throughput (e.g. 24->63 tok/s); use unique topics"
    } else if duplicate_count > 0 {
        "duplicates allowed outside diverse_zero_repeat workload; report cold and warm separately"
    } else {
        "prompt set passes anti-repeat hygiene"
    };
    BenchHygieneReport {
        workload,
        total_prompts,
        unique_prompts,
        duplicate_count,
        cache_inflation_risk,
        reason,
    }
}

/// Opt-in troubleshooting hint for Windows+NVIDIA Ollama `use_mmap=false` crashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OllamaMmapHint {
    pub suggest_use_mmap: bool,
    pub bypass_page_cache_recommended: bool,
    pub reason: &'static str,
}

/// Advise `use_mmap=true` only when a spilling model runs on Windows+NVIDIA Ollama.
pub fn recommend_ollama_windows_mmap(
    os_name: &str,
    gpu_vendor: &str,
    model_size_gb: f64,
    vram_gb: f64,
) -> Result<OllamaMmapHint, &'static str> {
    if !model_size_gb.is_finite() || model_size_gb <= 0.0 || !vram_gb.is_finite() || vram_gb < 0.0 {
        return Err("model_size_gb must be finite > 0 and vram_gb must be finite >= 0");
    }
    let is_win = os_name.trim().to_ascii_lowercase().starts_with("win");
    let is_nvidia = gpu_vendor.to_ascii_lowercase().contains("nvidia");
    let spills = model_size_gb > vram_gb;
    if is_win && is_nvidia && spills {
        return Ok(OllamaMmapHint {
            suggest_use_mmap: true,
            bypass_page_cache_recommended: true,
            reason: "Windows+NVIDIA spilling model: enable use_mmap=true to avoid Ollama load crash (load fix, not decode speedup).",
        });
    }
    let reason = if spills {
        "Model exceeds VRAM; prefer O_DIRECT / direct SSD bypass where supported to protect min free OS RAM."
    } else {
        "Model fits in VRAM; default memory mapping is sufficient."
    };
    Ok(OllamaMmapHint {
        suggest_use_mmap: false,
        bypass_page_cache_recommended: spills,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_meminfo_and_flags_floor() {
        let sample = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    5242880 kB\n";
        let snap = parse_proc_meminfo(sample).unwrap();
        assert_eq!(snap.total_phys_mib, 16000);
        assert_eq!(snap.available_phys_mib, 5120);
        assert!(!snap.below_safety_floor);

        let tight = "MemTotal: 16384000 kB\nMemAvailable: 524288 kB\n";
        assert!(parse_proc_meminfo(tight).unwrap().below_safety_floor);
        assert!(parse_proc_meminfo("MemTotal: 1024 kB\n").is_none());
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn live_os_memory_probe_returns_positive_total() {
        let snap = probe_os_memory().expect("live OS memory probe");
        assert!(snap.total_phys_mib > 0);
        assert!(snap.available_phys_mib <= snap.total_phys_mib);
    }

    #[test]
    fn bench_hygiene_flags_repeated_diverse_prompts() {
        let bad = evaluate_diverse_bench_hygiene(
            BenchWorkloadKind::DiverseZeroRepeat,
            &["Explain TLBs", "  Explain TLBs  ", "Rust borrow checker"],
        );
        assert!(bad.cache_inflation_risk);
        assert_eq!(bad.duplicate_count, 1);

        let ok = evaluate_diverse_bench_hygiene(
            BenchWorkloadKind::DiverseZeroRepeat,
            &[
                "Explain TLBs",
                "Rust borrow checker",
                "Treaty of Westphalia",
            ],
        );
        assert!(!ok.cache_inflation_risk);
        assert_eq!(ok.unique_prompts, 3);
    }

    #[test]
    fn ollama_windows_mmap_hint_matches_nxr21() {
        let win = recommend_ollama_windows_mmap("windows", "NVIDIA RTX 3050", 25.0, 4.0).unwrap();
        assert!(win.suggest_use_mmap);
        assert!(win.bypass_page_cache_recommended);

        let lin = recommend_ollama_windows_mmap("linux", "NVIDIA RTX 4070", 25.0, 8.0).unwrap();
        assert!(!lin.suggest_use_mmap);
        assert!(lin.bypass_page_cache_recommended);

        assert!(recommend_ollama_windows_mmap("windows", "nvidia", 0.0, 4.0).is_err());
    }
}
