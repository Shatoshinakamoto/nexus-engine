// =============================================================================
// File: crates/nexus-runtime/src/cpu_topology.rs
// Purpose: MDC-1 CPU topology probe (sockets, NUMA nodes, physical vs logical
//          cores, hybrid P/E cores, cache sizes, RAM per NUMA node) and RTM-1
//          memory-bandwidth facts, attached to `HardwareProfile` as optional
//          fields so old JSON still parses.
// Inputs/Outputs: Reads Linux sysfs (`/sys/devices/system/{cpu,node}`,
//          `/sys/devices/cpu_core|cpu_atom/cpus`), Windows
//          `GetLogicalProcessorInformationEx`, or macOS `sysctl -n hw.*`;
//          returns a `CpuTopology` value.
// Trust Boundaries: OS-provided files and API results only; no user input.
//          The sysfs root is a parameter so tests can feed recorded fixtures.
// Security Controls:
//   - CWE-20 / CWE-400: every parsed number is bounded (CPU ids < 4096, at most
//     4096 CPUs and 1024 nodes walked, file reads capped at 64 KiB), so a
//     malformed or hostile fixture cannot cause huge allocations or loops.
//   - CWE-78: the macOS probe runs `sysctl` with fixed arguments, no shell.
//   - CWE-755: every probe failure falls back to `None` fields, never a panic.
//   - NIST SP 800-53 SI-10 (input validation), SC-6 (resource availability).
// Dependencies: std only (+ `windows-sys` 0.61.2 on Windows, already pinned in
//          this crate for job objects; `Win32_System_SystemInformation` feature).
// Removable: delete this file, its `mod` line in lib.rs and the
//          `cpu_topology` field in hardware.rs.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Highest CPU id accepted from any source (bounds loops and sets, CWE-400).
const MAX_CPU_ID: usize = 4096;
/// Highest NUMA node id accepted.
const MAX_NODE_ID: usize = 1024;
/// Largest sysfs file read.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// CPU and memory layout of the host. Every field is optional where the OS may not report it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTopology {
    /// Physical CPU packages (sockets).
    pub sockets: usize,
    /// Physical cores (one per distinct (package, core) pair).
    pub physical_cores: usize,
    /// Logical CPUs (hardware threads) that are online.
    pub logical_cpus: usize,
    /// Performance cores on hybrid CPUs (Intel P-cores, Apple performance level 0), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance_cores: Option<usize>,
    /// Efficiency cores on hybrid CPUs (Intel E-cores, Apple level 1), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efficiency_cores: Option<usize>,
    /// L1 data cache per core in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l1d_kib: Option<u64>,
    /// L2 cache per core (or per cluster) in KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2_kib: Option<u64>,
    /// Total L3 cache in KiB (sum over distinct L3 instances).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l3_total_kib: Option<u64>,
    /// NUMA nodes with their logical CPU count and RAM, in node order (empty when not reported).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numa_nodes: Vec<NumaNode>,
    /// Where the numbers came from (`linux-sysfs`, `windows-glpi`, `macos-sysctl`, `fallback`).
    pub source: String,
}

/// One NUMA node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumaNode {
    /// Node id as the OS numbers it.
    pub id: usize,
    /// Logical CPUs on this node.
    pub logical_cpus: usize,
    /// RAM attached to this node in bytes (0 when not reported).
    pub ram_bytes: u64,
}

impl CpuTopology {
    /// Probes the running host. Never fails: unknown values fall back to the logical CPU count
    /// from the standard library and `source = "fallback"`.
    pub fn probe() -> Self {
        #[cfg(target_os = "linux")]
        if let Some(t) = Self::from_linux_sysfs(Path::new("/sys/devices")) {
            return t;
        }
        #[cfg(windows)]
        if let Some(t) = windows::probe() {
            return t;
        }
        #[cfg(target_os = "macos")]
        if let Some(t) = macos::probe() {
            return t;
        }
        Self::fallback()
    }

    /// Logical CPUs only, everything else unknown.
    pub fn fallback() -> Self {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self {
            sockets: 1,
            physical_cores: n,
            logical_cpus: n,
            source: "fallback".into(),
            ..Self::default()
        }
    }

    /// Threads to use for memory-bound work by default (MDC-2): physical cores, minus one when
    /// there are more than 4 so the desktop stays responsive, at least 1.
    pub fn default_compute_threads(&self) -> usize {
        let p = self.physical_cores.max(1);
        if p > 4 {
            p - 1
        } else {
            p
        }
    }

    /// Parses a Linux sysfs tree rooted at `devices` (normally `/sys/devices`). Returns `None`
    /// when the CPU directory is missing or lists no online CPU.
    ///
    /// # Security
    /// Bounded reads and ids (see the module header); a malformed file is skipped, not trusted.
    pub fn from_linux_sysfs(devices: &Path) -> Option<Self> {
        let cpu_dir = devices.join("system/cpu");
        let online = read_small(&cpu_dir.join("online")).and_then(|s| parse_cpu_list(&s))?;
        if online.is_empty() {
            return None;
        }
        let mut packages = BTreeSet::new();
        let mut cores = BTreeSet::new();
        let mut l1d = None;
        let mut l2 = None;
        let mut l3_instances: BTreeMap<String, u64> = BTreeMap::new();
        for &cpu in &online {
            let base = cpu_dir.join(format!("cpu{cpu}"));
            let pkg = read_small(&base.join("topology/physical_package_id"))
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            // core_cpus_list names the hardware threads of this core; its first id is a stable
            // core key across packages (core_id alone repeats between sockets).
            let core_key = read_small(&base.join("topology/core_cpus_list"))
                .and_then(|s| parse_cpu_list(&s))
                .and_then(|v| v.first().copied())
                .unwrap_or(cpu);
            packages.insert(pkg);
            cores.insert(core_key);
            for idx in 0..8 {
                let c = base.join(format!("cache/index{idx}"));
                let Some(level) = read_small(&c.join("level")) else {
                    break;
                };
                let ty = read_small(&c.join("type")).unwrap_or_default();
                let size = read_small(&c.join("size")).and_then(|s| parse_size_kib(&s));
                let shared = read_small(&c.join("shared_cpu_list")).unwrap_or_default();
                match (level.trim(), ty.trim()) {
                    ("1", "Data") if l1d.is_none() => l1d = size,
                    ("2", _) if l2.is_none() => l2 = size,
                    ("3", _) => {
                        if let Some(sz) = size {
                            l3_instances.insert(shared.trim().to_string(), sz);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Intel hybrid parts expose the two core types as separate PMU devices.
        let count_cpus = |p: &str| {
            read_small(&devices.join(p))
                .and_then(|s| parse_cpu_list(&s))
                .map(|v| v.iter().filter(|c| online.contains(c)).count())
        };
        let p_threads = count_cpus("cpu_core/cpus");
        let e_threads = count_cpus("cpu_atom/cpus");
        // P-cores have 2 threads with SMT, E-cores 1: count physical cores of each kind.
        let (performance_cores, efficiency_cores) = match (p_threads, e_threads) {
            (Some(p), Some(e)) if p + e > 0 => {
                let e_cores = e;
                let p_cores = cores.len().saturating_sub(e_cores);
                (Some(p_cores.min(p)), Some(e_cores))
            }
            _ => (None, None),
        };
        let mut numa_nodes = Vec::new();
        let node_dir = devices.join("system/node");
        if let Some(list) = read_small(&node_dir.join("online")).and_then(|s| parse_cpu_list(&s)) {
            for id in list.into_iter().filter(|&i| i < MAX_NODE_ID) {
                let nd = node_dir.join(format!("node{id}"));
                let cpus = read_small(&nd.join("cpulist"))
                    .and_then(|s| parse_cpu_list(&s))
                    .map_or(0, |v| v.len());
                let ram_bytes = read_small(&nd.join("meminfo"))
                    .and_then(|s| parse_node_memtotal(&s))
                    .unwrap_or(0);
                numa_nodes.push(NumaNode {
                    id,
                    logical_cpus: cpus,
                    ram_bytes,
                });
            }
        }
        let l3_total_kib = (!l3_instances.is_empty()).then(|| l3_instances.values().sum());
        Some(Self {
            sockets: packages.len().max(1),
            physical_cores: cores.len().max(1),
            logical_cpus: online.len(),
            performance_cores,
            efficiency_cores,
            l1d_kib: l1d,
            l2_kib: l2,
            l3_total_kib,
            numa_nodes,
            source: "linux-sysfs".into(),
        })
    }
}

/// Reads a small text file (at most [`MAX_FILE_BYTES`]); `None` when missing or too large.
fn read_small(p: &Path) -> Option<String> {
    let meta = std::fs::metadata(p).ok()?;
    // SECURITY: refuse oversized files instead of reading them whole (CWE-400).
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

/// Parses a Linux CPU list such as `0-3,8,10-11`. Ids at or above [`MAX_CPU_ID`] and inverted
/// ranges make the whole list invalid (`None`).
pub fn parse_cpu_list(s: &str) -> Option<Vec<usize>> {
    let mut out = BTreeSet::new();
    for part in s.trim().split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (
                a.trim().parse::<usize>().ok()?,
                b.trim().parse::<usize>().ok()?,
            ),
            None => {
                let v = part.parse::<usize>().ok()?;
                (v, v)
            }
        };
        // SECURITY: bounded ids and well-formed ranges only (CWE-20, CWE-400).
        if a > b || b >= MAX_CPU_ID {
            return None;
        }
        out.extend(a..=b);
    }
    Some(out.into_iter().collect())
}

/// Parses a sysfs cache size such as `48K`, `2048K`, `32M` into KiB.
pub fn parse_size_kib(s: &str) -> Option<u64> {
    let t = s.trim();
    let (num, mul) = match t.chars().last()? {
        'K' | 'k' => (&t[..t.len() - 1], 1u64),
        'M' | 'm' => (&t[..t.len() - 1], 1024),
        'G' | 'g' => (&t[..t.len() - 1], 1024 * 1024),
        _ => (t, 1),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mul)
}

/// Reads `MemTotal` from a node `meminfo` file (`Node 0 MemTotal:  16473404 kB`) in bytes.
fn parse_node_memtotal(s: &str) -> Option<u64> {
    let line = s.lines().find(|l| l.contains("MemTotal:"))?;
    let kb = line.split_whitespace().rev().nth(1)?.parse::<u64>().ok()?;
    kb.checked_mul(1024)
}

#[cfg(target_os = "macos")]
mod macos {
    use super::CpuTopology;
    use std::process::Command;

    fn sysctl(key: &str) -> Option<u64> {
        // SECURITY: fixed program and argument, no shell (CWE-78).
        let out = Command::new("/usr/sbin/sysctl")
            .arg("-n")
            .arg(key)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()?.trim().parse().ok()
    }

    pub(super) fn probe() -> Option<CpuTopology> {
        let logical = sysctl("hw.logicalcpu")? as usize;
        let physical = sysctl("hw.physicalcpu").unwrap_or(logical as u64) as usize;
        Some(CpuTopology {
            sockets: sysctl("hw.packages").unwrap_or(1).max(1) as usize,
            physical_cores: physical.max(1),
            logical_cpus: logical.max(1),
            performance_cores: sysctl("hw.perflevel0.physicalcpu").map(|v| v as usize),
            efficiency_cores: sysctl("hw.perflevel1.physicalcpu").map(|v| v as usize),
            l1d_kib: sysctl("hw.l1dcachesize").map(|b| b / 1024),
            l2_kib: sysctl("hw.l2cachesize").map(|b| b / 1024),
            l3_total_kib: sysctl("hw.l3cachesize").map(|b| b / 1024),
            numa_nodes: Vec::new(),
            source: "macos-sysctl".into(),
        })
    }
}

#[cfg(windows)]
mod windows {
    use super::{CpuTopology, NumaNode};
    use windows_sys::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationAll, RelationCache, RelationNumaNode,
        RelationProcessorCore, RelationProcessorPackage, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };

    /// Set bits in the first group mask of a processor relationship. A core always lives in
    /// one processor group, so the first mask is the whole core.
    fn mask_bits(
        rel: &windows_sys::Win32::System::SystemInformation::PROCESSOR_RELATIONSHIP,
    ) -> usize {
        rel.GroupMask[0].Mask.count_ones() as usize
    }

    pub(super) fn probe() -> Option<CpuTopology> {
        let mut len: u32 = 0;
        // First call asks for the buffer size.
        unsafe { GetLogicalProcessorInformationEx(RelationAll, std::ptr::null_mut(), &mut len) };
        // SECURITY: bounded buffer (16 MiB is far above any real machine), CWE-400.
        if len == 0 || len > 16 << 20 {
            return None;
        }
        // u64 storage keeps the buffer 8-byte aligned for the OS call.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RelationAll,
                buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
                &mut len,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: plain bytes view of the buffer the OS filled; `len` is clamped to it below.
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
        let mut t = CpuTopology {
            source: "windows-glpi".into(),
            ..CpuTopology::default()
        };
        let mut classes: Vec<u8> = Vec::new();
        let mut off = 0usize;
        let end = (len as usize).min(bytes.len());
        let hdr = std::mem::size_of::<u32>() * 2;
        let full = std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
        while off + hdr <= end {
            // SECURITY: the header is read with explicit little-endian decoding, and the record
            // body is copied into a zeroed, aligned local only after checking its declared size
            // fits in the bytes the OS filled (CWE-125, no unaligned or out-of-bounds reads).
            let relationship = i32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
            let size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().ok()?) as usize;
            if size < hdr || off + size > end {
                break;
            }
            let mut rec: SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX = unsafe { std::mem::zeroed() };
            let n = size.min(full);
            // SAFETY: copies n <= size_of::<rec>() bytes from inside `bytes` into `rec`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(off),
                    &mut rec as *mut _ as *mut u8,
                    n,
                )
            };
            match relationship {
                r if r == RelationProcessorPackage => t.sockets += 1,
                r if r == RelationProcessorCore => {
                    let p = unsafe { &rec.Anonymous.Processor };
                    t.physical_cores += 1;
                    t.logical_cpus += mask_bits(p);
                    classes.push(p.EfficiencyClass);
                }
                r if r == RelationNumaNode => {
                    let n = unsafe { &rec.Anonymous.NumaNode };
                    // First group mask only (a node spanning several groups is undercounted).
                    let cpus = unsafe { n.Anonymous.GroupMask.Mask.count_ones() as usize };
                    t.numa_nodes.push(NumaNode {
                        id: n.NodeNumber as usize,
                        logical_cpus: cpus,
                        ram_bytes: 0,
                    });
                }
                r if r == RelationCache => {
                    let c = unsafe { &rec.Anonymous.Cache };
                    let kib = c.CacheSize as u64 / 1024;
                    match (c.Level, c.Type) {
                        // CacheData = 2 in PROCESSOR_CACHE_TYPE.
                        (1, 2) if t.l1d_kib.is_none() => t.l1d_kib = Some(kib),
                        (2, _) if t.l2_kib.is_none() => t.l2_kib = Some(kib),
                        (3, _) => *t.l3_total_kib.get_or_insert(0) += kib,
                        _ => {}
                    }
                }
                _ => {}
            }
            off += size;
        }
        // Hybrid: more than one efficiency class; the highest class is the performance cores.
        if let (Some(&max), Some(&min)) = (classes.iter().max(), classes.iter().min()) {
            if max != min {
                t.performance_cores = Some(classes.iter().filter(|&&c| c == max).count());
                t.efficiency_cores = Some(classes.len() - t.performance_cores.unwrap_or(0));
            }
        }
        t.sockets = t.sockets.max(1);
        (t.physical_cores > 0).then_some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Scratch directory removed on drop (std only; avoids a tempfile dev-dependency).
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "nexus-cpu-topo-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn w(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    /// Recorded layout: 2 sockets x 2 cores x 2 threads, 2 NUMA nodes, per-socket L3.
    fn two_socket_fixture(root: &Path) {
        w(root, "system/cpu/online", "0-7\n");
        for cpu in 0..8usize {
            let pkg = cpu / 4;
            let core_first = (cpu / 2) * 2;
            let b = format!("system/cpu/cpu{cpu}");
            w(
                root,
                &format!("{b}/topology/physical_package_id"),
                &format!("{pkg}\n"),
            );
            w(
                root,
                &format!("{b}/topology/core_cpus_list"),
                &format!("{}-{}\n", core_first, core_first + 1),
            );
            w(root, &format!("{b}/cache/index0/level"), "1\n");
            w(root, &format!("{b}/cache/index0/type"), "Data\n");
            w(root, &format!("{b}/cache/index0/size"), "32K\n");
            w(root, &format!("{b}/cache/index1/level"), "2\n");
            w(root, &format!("{b}/cache/index1/type"), "Unified\n");
            w(root, &format!("{b}/cache/index1/size"), "1024K\n");
            w(root, &format!("{b}/cache/index2/level"), "3\n");
            w(root, &format!("{b}/cache/index2/type"), "Unified\n");
            w(root, &format!("{b}/cache/index2/size"), "32M\n");
            w(
                root,
                &format!("{b}/cache/index2/shared_cpu_list"),
                if pkg == 0 { "0-3\n" } else { "4-7\n" },
            );
        }
        w(root, "system/node/online", "0-1\n");
        w(root, "system/node/node0/cpulist", "0-3\n");
        w(root, "system/node/node1/cpulist", "4-7\n");
        w(
            root,
            "system/node/node0/meminfo",
            "Node 0 MemTotal:       16777216 kB\nNode 0 MemFree: 1 kB\n",
        );
        w(
            root,
            "system/node/node1/meminfo",
            "Node 1 MemTotal:       8388608 kB\n",
        );
    }

    #[test]
    fn parses_two_socket_numa_fixture() {
        let d = Scratch::new();
        two_socket_fixture(d.path());
        let t = CpuTopology::from_linux_sysfs(d.path()).unwrap();
        assert_eq!((t.sockets, t.physical_cores, t.logical_cpus), (2, 4, 8));
        assert_eq!(
            (t.l1d_kib, t.l2_kib, t.l3_total_kib),
            (Some(32), Some(1024), Some(65536))
        );
        assert_eq!(t.numa_nodes.len(), 2);
        assert_eq!(t.numa_nodes[1].logical_cpus, 4);
        assert_eq!(t.numa_nodes[0].ram_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!((t.performance_cores, t.efficiency_cores), (None, None));
        assert_eq!(t.default_compute_threads(), 4);
    }

    #[test]
    fn parses_hybrid_fixture() {
        // 2 P-cores with SMT (cpus 0-3) + 4 E-cores (cpus 4-7).
        let d = Scratch::new();
        let root = d.path();
        w(root, "system/cpu/online", "0-7");
        for cpu in 0..8usize {
            let first = if cpu < 4 { (cpu / 2) * 2 } else { cpu };
            let list = if cpu < 4 {
                format!("{}-{}", first, first + 1)
            } else {
                format!("{cpu}")
            };
            w(
                root,
                &format!("system/cpu/cpu{cpu}/topology/core_cpus_list"),
                &list,
            );
        }
        w(root, "cpu_core/cpus", "0-3");
        w(root, "cpu_atom/cpus", "4-7");
        let t = CpuTopology::from_linux_sysfs(root).unwrap();
        assert_eq!((t.physical_cores, t.logical_cpus), (6, 8));
        assert_eq!(
            (t.performance_cores, t.efficiency_cores),
            (Some(2), Some(4))
        );
        assert_eq!(t.default_compute_threads(), 5);
    }

    #[test]
    fn hostile_inputs_are_bounded() {
        assert_eq!(parse_cpu_list("0-3,8"), Some(vec![0, 1, 2, 3, 8]));
        assert_eq!(parse_cpu_list("5-2"), None);
        assert_eq!(parse_cpu_list("0-999999999"), None);
        assert_eq!(parse_cpu_list("x"), None);
        assert_eq!(parse_size_kib("48K"), Some(48));
        assert_eq!(parse_size_kib("32M"), Some(32768));
        assert_eq!(parse_size_kib("99999999999999999999G"), None);
        let d = Scratch::new();
        // Missing tree -> None; oversized file -> skipped.
        assert!(CpuTopology::from_linux_sysfs(d.path()).is_none());
        w(d.path(), "system/cpu/online", &"0,".repeat(40_000));
        assert!(CpuTopology::from_linux_sysfs(d.path()).is_none());
    }

    #[test]
    fn probe_never_panics_and_is_consistent() {
        let t = CpuTopology::probe();
        assert!(t.logical_cpus >= 1 && t.physical_cores >= 1 && t.sockets >= 1);
        assert!(t.physical_cores <= t.logical_cpus);
        let json = serde_json::to_string(&t).unwrap();
        let back: CpuTopology = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }
}
