// =============================================================================
// File: crates/nexus-fm-sys/src/numa.rs
// @security NIST SP 800-53 SC-6 / SI-10, CWE-20 / CWE-400
// Purpose: NUMA topology and CPU pinning for the cell placement map (CAP-021). Reads the kernel's
//          /sys/devices/system/node/node*/{cpulist,meminfo} (root is a parameter for fixture tests) and
//          pins the calling thread with sched_setaffinity (Linux). Other platforms report one node with
//          every CPU and pinning is a no-op that says so.
// Trust: cpulist text is untrusted: ranges are capped at 4096 CPUs and 64 nodes (CWE-400, CWE-20).
// =============================================================================

use crate::{invalid, Result};
use std::path::Path;

/// One NUMA node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumaNode {
    pub id: usize,
    pub cpus: Vec<usize>,
    pub mem_total_bytes: u64,
}

/// Parses a kernel cpulist such as `0-3,8,10-11`.
pub fn parse_cpulist(s: &str) -> Result<Vec<usize>> {
    let mut out = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a, b),
            None => (part, part),
        };
        let a: usize = a.trim().parse().map_err(|_| invalid("cpulist"))?;
        let b: usize = b.trim().parse().map_err(|_| invalid("cpulist"))?;
        if a > b || b >= 4096 {
            return Err(invalid("cpulist range"));
        }
        out.extend(a..=b);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Reads NUMA nodes under `sys_root` (normally `/sys`). Falls back to one node with all CPUs.
pub fn topology(sys_root: &Path) -> Vec<NumaNode> {
    let dir = sys_root.join("devices/system/node");
    let mut nodes = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut names: Vec<_> = rd
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_prefix("node")?
                    .parse::<usize>()
                    .ok()
            })
            .collect();
        names.sort_unstable();
        names.truncate(64);
        for id in names {
            let nd = dir.join(format!("node{id}"));
            let cpus = std::fs::read_to_string(nd.join("cpulist"))
                .ok()
                .and_then(|s| parse_cpulist(&s).ok())
                .unwrap_or_default();
            let mem = std::fs::read_to_string(nd.join("meminfo"))
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.contains("MemTotal:"))
                        .and_then(|l| l.split_whitespace().rev().nth(1)?.parse::<u64>().ok())
                })
                .unwrap_or(0)
                * 1024;
            nodes.push(NumaNode {
                id,
                cpus,
                mem_total_bytes: mem,
            });
        }
    }
    if nodes.is_empty() {
        let n = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        nodes.push(NumaNode {
            id: 0,
            cpus: (0..n).collect(),
            mem_total_bytes: 0,
        });
    }
    nodes
}

/// Pins the calling thread to `cpus`. Returns `Ok(true)` when pinned, `Ok(false)` when the platform has
/// no thread affinity call here.
pub fn pin_current_thread(cpus: &[usize]) -> Result<bool> {
    if cpus.is_empty() || cpus.iter().any(|c| *c >= 1024) {
        return Err(invalid("cpu set must be non-empty and < 1024"));
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: zeroed cpu_set_t; CPU_SET writes inside it for indices < CPU_SETSIZE (1024).
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for &c in cpus {
            // SAFETY: c < 1024 checked above.
            unsafe { libc::CPU_SET(c, &mut set) };
        }
        // SAFETY: pid 0 = calling thread; set is a valid cpu_set_t.
        if unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) } != 0
        {
            return Err(crate::os("sched_setaffinity"));
        }
        Ok(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(false)
    }
}

/// CPUs the calling thread may run on (Linux), or all CPUs elsewhere.
pub fn current_affinity() -> Vec<usize> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: zeroed out-parameter.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer and size.
        if unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) }
            == 0
        {
            // SAFETY: CPU_ISSET reads inside the set for i < 1024.
            return (0..1024)
                .filter(|&i| unsafe { libc::CPU_ISSET(i, &set) })
                .collect();
        }
    }
    (0..std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpulist_and_topology() {
        assert_eq!(
            parse_cpulist("0-3,8,10-11\n").unwrap(),
            vec![0, 1, 2, 3, 8, 10, 11]
        );
        assert!(parse_cpulist("3-1").is_err());
        assert!(parse_cpulist("0-99999").is_err());
        let r = std::env::temp_dir().join(format!("nexus_fm_sys_numa_{}", std::process::id()));
        for (n, cl, mem) in [(0, "0-1", 1000), (1, "2-3", 2000)] {
            let d = r.join(format!("devices/system/node/node{n}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("cpulist"), cl).unwrap();
            std::fs::write(
                d.join("meminfo"),
                format!("Node {n} MemTotal:       {mem} kB\n"),
            )
            .unwrap();
        }
        let t = topology(&r);
        assert_eq!(t.len(), 2);
        assert_eq!(t[1].cpus, vec![2, 3]);
        assert_eq!(t[1].mem_total_bytes, 2000 * 1024);
        assert!(!topology(Path::new("/sys")).is_empty());
    }
}
