//! pool_affinity.rs -- BSL-6 (Basalt plan): pin matvec pool workers one per physical core (opt-in).
//!
//! Security references in this file: CWE-20, CWE-400, CWE-190, CWE-125 (cited in the comments below).
//!
//! Purpose: on SMT machines (the owner's Ryzen 9 5900X: 12 cores, 24 threads) the OS may put two matvec workers on
//! the two hardware threads of one core. They then share that core's load/store units and L1/L2, and decode is
//! memory-bound, so the pair runs about as fast as one worker while a whole core elsewhere sits idle. LAT round 1
//! measured 12 threads slower than 8 on that PC. With `NEXUS_POOL_AFFINITY=physical`, worker `k` of the spin and
//! epoch pools is pinned to the first allowed hardware thread of physical core `k` (in package, core order), so no
//! two workers share a core. The calling thread is not pinned. Combine with `NEXUS_MATVEC_THREADS=topology`
//! (one thread per physical core) or a count at or below the physical cores.
//!
//! The container CPU-quota half of BSL-6 needs no code: `std::thread::available_parallelism`, which sets the default
//! thread count, already honours cgroup v1/v2 CPU quotas on Linux.
//!
//! Results are unchanged: pinning changes only where a worker runs.
//!
//! Attribution: idea follows Basalt's `--pool-affinity` (`src/platform/*affinity*`, commit 2b9ba7f,
//! https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo); written for NEXUS, no code copied.
//!
//! Inputs / trust boundary: the environment switch (allow-listed) and OS topology data (Linux sysfs, Windows
//! `GetLogicalProcessorInformationEx`), both local and trusted, still parsed defensively.
//! Security controls: allow-listed setting (CWE-20); sysfs values parsed as small integers, at most 4,096 CPUs
//! considered (CWE-400, CWE-190); the Windows buffer is size-checked before every record read (CWE-125); pinning only
//! narrows a thread to CPUs the process may already use, never widens them (least privilege); a failed pin is
//! ignored (the worker runs unpinned, fail safe). `unsafe` is limited to the documented OS calls.
//! Dependencies: `libc` (Linux `sched_getaffinity` / `sched_setaffinity`), `windows-sys` (already dependencies).

use std::sync::OnceLock;

/// SECURITY: most logical CPUs considered (CWE-400).
pub const MAX_CPUS: usize = 4096;

/// Whether `NEXUS_POOL_AFFINITY=physical` is set (read once; default off).
pub fn physical_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        matches!(
            std::env::var("NEXUS_POOL_AFFINITY")
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Ok("physical")
        )
    })
}

/// One hardware thread to pin to: (processor group, index inside the group). Linux uses group 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Windows processor group (0 on Linux).
    pub group: u16,
    /// Logical CPU number inside the group.
    pub cpu: u32,
}

/// The first allowed hardware thread of every physical core, in (package, core) order. Empty when unknown.
pub fn core_slots() -> &'static [Slot] {
    static S: OnceLock<Vec<Slot>> = OnceLock::new();
    S.get_or_init(probe)
}

/// Pins the calling worker thread (pool worker `index`, 1-based for workers) when the switch is on. Returns true
/// when pinned.
pub fn pin_worker(index: usize) -> bool {
    if !physical_enabled() {
        return false;
    }
    let slots = core_slots();
    if slots.is_empty() {
        return false;
    }
    // Worker k takes core k; the caller (index 0) stays unpinned and usually lands on the free core 0.
    pin_current(slots[index % slots.len()])
}

/// Picks the first allowed logical CPU per (package, core) from `(cpu, package, core)` rows (pure, testable).
pub fn representatives(rows: &[(u32, u32, u32)]) -> Vec<u32> {
    let mut v: Vec<(u32, u32, u32)> = rows.to_vec();
    v.sort_by_key(|&(cpu, pkg, core)| (pkg, core, cpu));
    v.dedup_by_key(|&mut (_, pkg, core)| (pkg, core));
    v.into_iter().map(|(cpu, _, _)| cpu).collect()
}

#[cfg(target_os = "linux")]
fn probe() -> Vec<Slot> {
    use std::path::Path;
    // SAFETY: `set` is a zeroed cpu_set_t owned here; sched_getaffinity(0) fills it for this thread.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let ok =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) }
            == 0;
    let read = |p: &Path| -> Option<u32> {
        let s = std::fs::read_to_string(p).ok()?;
        // SECURITY: small integers only (CWE-20 / CWE-190).
        s.trim().parse::<u32>().ok().filter(|v| *v < 1 << 20)
    };
    let mut rows = Vec::new();
    let max = (libc::CPU_SETSIZE as usize).min(MAX_CPUS);
    for cpu in 0..max {
        // SAFETY: cpu < CPU_SETSIZE.
        if ok && !unsafe { libc::CPU_ISSET(cpu, &set) } {
            continue;
        }
        let base = Path::new("/sys/devices/system/cpu")
            .join(format!("cpu{cpu}"))
            .join("topology");
        let (Some(pkg), Some(core)) = (
            read(&base.join("physical_package_id")),
            read(&base.join("core_id")),
        ) else {
            continue;
        };
        rows.push((cpu as u32, pkg, core));
    }
    representatives(&rows)
        .into_iter()
        .map(|cpu| Slot { group: 0, cpu })
        .collect()
}

#[cfg(target_os = "linux")]
fn pin_current(slot: Slot) -> bool {
    if slot.cpu as usize >= libc::CPU_SETSIZE as usize {
        return false;
    }
    // SAFETY: zeroed set, one bit set below CPU_SETSIZE, applied to the calling thread (pid 0).
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(slot.cpu as usize, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

#[cfg(windows)]
fn probe() -> Vec<Slot> {
    use windows_sys::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationProcessorCore,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };
    let mut len: u32 = 0;
    // SAFETY: size query with a null buffer.
    unsafe {
        GetLogicalProcessorInformationEx(RelationProcessorCore, std::ptr::null_mut(), &mut len)
    };
    // SECURITY: bounded buffer (CWE-400).
    if len == 0 || len > 16 << 20 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: buffer of at least `len` bytes, 8-byte aligned.
    let ok = unsafe {
        GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
            &mut len,
        )
    };
    if ok == 0 {
        return Vec::new();
    }
    // SAFETY: byte view of the buffer the OS filled.
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
    let end = (len as usize).min(bytes.len());
    let full = std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= end && out.len() < MAX_CPUS {
        // SECURITY: size-checked record copy into an aligned local (CWE-125), as in cpu_topology.rs.
        let size = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        if size < 8 || off + size > end {
            break;
        }
        let mut rec: SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX = unsafe { std::mem::zeroed() };
        // SAFETY: copies min(size, size_of rec) bytes from inside `bytes`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr().add(off),
                &mut rec as *mut _ as *mut u8,
                size.min(full),
            )
        };
        if rec.Relationship == RelationProcessorCore {
            // SAFETY: the record is a processor relationship.
            let p = unsafe { &rec.Anonymous.Processor };
            let m = p.GroupMask[0];
            if m.Mask != 0 {
                out.push(Slot {
                    group: m.Group,
                    cpu: m.Mask.trailing_zeros(),
                });
            }
        }
        off += size;
    }
    out
}

#[cfg(windows)]
fn pin_current(slot: Slot) -> bool {
    use windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadGroupAffinity};
    if slot.cpu >= usize::BITS {
        return false;
    }
    let aff = GROUP_AFFINITY {
        Mask: 1usize << slot.cpu,
        Group: slot.group,
        Reserved: [0; 3],
    };
    // SAFETY: pseudo-handle of the calling thread; `aff` is a valid GROUP_AFFINITY; previous affinity not needed.
    unsafe { SetThreadGroupAffinity(GetCurrentThread(), &aff, std::ptr::null_mut()) != 0 }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn probe() -> Vec<Slot> {
    // macOS has no hard thread pinning; workers stay unpinned.
    Vec::new()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn pin_current(_slot: Slot) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_representative_per_physical_core_lowest_cpu_first() {
        // 2 packages x 2 cores x 2 SMT threads, siblings numbered n and n+4 (as on many x86 machines).
        let rows = vec![
            (0, 0, 0),
            (1, 0, 1),
            (2, 1, 0),
            (3, 1, 1),
            (4, 0, 0),
            (5, 0, 1),
            (6, 1, 0),
            (7, 1, 1),
        ];
        assert_eq!(representatives(&rows), vec![0, 1, 2, 3]);
        // Adjacent siblings (Windows / AMD style numbering).
        let rows = vec![(0, 0, 0), (1, 0, 0), (2, 0, 1), (3, 0, 1)];
        assert_eq!(representatives(&rows), vec![0, 2]);
        assert!(representatives(&[]).is_empty());
    }

    #[test]
    fn probe_finds_cores_and_pinning_is_off_by_default() {
        #[cfg(target_os = "linux")]
        assert!(!core_slots().is_empty(), "sysfs topology readable");
        if !physical_enabled() {
            assert!(!pin_worker(1));
        }
    }
}
