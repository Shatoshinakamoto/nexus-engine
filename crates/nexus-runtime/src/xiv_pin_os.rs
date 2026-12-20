// =============================================================================
// File: crates/nexus-runtime/src/xiv_pin_os.rs
// Purpose: OS layer of `POST /v1/nexus/slices/pin` (xiv_pin.rs): lock a read-only file map in RAM and
//   measure how much of it is resident.
//   - Unix: mlock / munlock, residency by mincore.
//   - Windows (2026-12-12, PC check FM-PC-XIV-PIN-1): VirtualLock / VirtualUnlock. VirtualLock counts against
//     the process working-set MINIMUM. When it answers ERROR_WORKING_SET_QUOTA, the minimum (and maximum,
//     if needed) is raised by exactly the region size plus a small slack, ONCE, and the lock is retried. The
//     raise is undone when the pin is dropped. Residency by QueryWorkingSetEx (Valid bit per page).
// Inputs:  a live memmap2::Mmap owned by the caller.
// Outputs: Ok / a refusal string (never a panic), resident byte counts.
// Trust boundary: none (called only after xiv_pin.rs validated the request and the byte cap).
// Security controls:
//   - CWE-400 / NIST SC-5: the working-set raise per region equals the region size (already under the pin
//     byte cap) plus 64 KiB; it is never repeated in a loop, and every raise is undone on drop with
//     saturating arithmetic. All working-set changes are serialised by one mutex (no lost updates, CWE-362).
//   - CWE-755: every OS failure (quota, privilege, no memory) becomes an Err string; the caller turns it into
//     `507 pin_limit` and keeps nothing.
//   - Residency queries walk at most 4,096 pages per call, in a loop bounded by the region size.
// Dependencies: memmap2, libc (Unix), windows-sys 0.61.2 (Windows: Win32_System_Memory, Win32_System_Threading,
//   Win32_System_ProcessStatus, Win32_Foundation). No new crate (windows-sys is already in the lock).
// =============================================================================

/// A read-only map whose pages are locked in RAM until this value is dropped.
pub struct LockedMap {
    map: memmap2::Mmap,
    /// Bytes added to the process working-set minimum for this lock (Windows); undone on drop.
    #[allow(dead_code)]
    ws_added: usize,
}

impl LockedMap {
    /// The mapped bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.map[..]
    }

    /// Locks `map` in RAM. Err carries a short, caller-safe reason (no addresses).
    pub fn lock(map: memmap2::Mmap) -> Result<Self, String> {
        imp::lock(&map).map(|ws_added| Self { map, ws_added })
    }

    /// Bytes of this map that are resident in RAM now.
    pub fn resident_bytes(&self) -> u64 {
        imp::resident(&self.map)
    }
}

impl Drop for LockedMap {
    fn drop(&mut self) {
        imp::unlock(&self.map, self.ws_added);
    }
}

#[cfg(unix)]
mod imp {
    pub fn lock(m: &memmap2::Mmap) -> Result<usize, String> {
        m.lock().map(|_| 0).map_err(|e| {
            format!(
                "mlock refused ({:?}); raise RLIMIT_MEMLOCK or pin fewer cells",
                e.kind()
            )
        })
    }

    pub fn unlock(m: &memmap2::Mmap, _ws_added: usize) {
        // munmap (when the map drops right after this) also unlocks; unlocking first keeps the order explicit.
        let _ = m.unlock();
    }

    pub fn resident(m: &memmap2::Mmap) -> u64 {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
        let base = m.as_ptr() as usize;
        let start = base - base % page;
        let len = base + m.len() - start;
        let mut vec = vec![0u8; len.div_ceil(page)];
        // SAFETY: [start, start+len) covers the live mapping `m` (aligned down to its page); `vec` has one byte per page.
        let rc =
            unsafe { libc::mincore(start as *mut libc::c_void, len, vec.as_mut_ptr() as *mut _) };
        if rc != 0 {
            return 0;
        }
        ((vec.iter().filter(|b| **b & 1 == 1).count() * page).min(len)) as u64
    }
}

#[cfg(windows)]
mod imp {
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_WORKING_SET_QUOTA};
    use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows_sys::Win32::System::ProcessStatus::{
        QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    /// Slack added on top of the region when the working-set minimum is raised (page tables, guard pages).
    const WS_SLACK: usize = 64 * 1024;
    const PAGE: usize = 4096;

    /// Serialises every working-set read-modify-write of this process (CWE-362).
    fn ws_lock() -> &'static Mutex<()> {
        static M: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
        M.get_or_init(|| Mutex::new(()))
    }

    fn try_lock(m: &memmap2::Mmap) -> Result<(), u32> {
        // SAFETY: pointer and length describe the live read-only view `m`.
        if unsafe { VirtualLock(m.as_ptr() as *const _, m.len()) } != 0 {
            Ok(())
        } else {
            // SAFETY: no preconditions.
            Err(unsafe { GetLastError() })
        }
    }

    /// Adds `delta` to the working-set minimum (and to the maximum if the new minimum would pass it).
    fn grow(delta: usize) -> Result<(), String> {
        let (mut min, mut max) = (0usize, 0usize);
        // SAFETY: GetCurrentProcess is a pseudo-handle; out-pointers are valid locals.
        let proc_ = unsafe { GetCurrentProcess() };
        if unsafe { GetProcessWorkingSetSize(proc_, &mut min, &mut max) } == 0 {
            return Err(format!(
                "cannot read the working-set size (error {})",
                unsafe { GetLastError() }
            ));
        }
        let new_min = min.checked_add(delta).ok_or("working-set size overflow")?;
        let new_max = if max < new_min.saturating_add(WS_SLACK) {
            new_min
                .checked_add(delta)
                .ok_or("working-set size overflow")?
        } else {
            max
        };
        // SAFETY: plain values; the call fails cleanly (FALSE) on missing privilege or no memory.
        if unsafe { SetProcessWorkingSetSize(proc_, new_min, new_max) } == 0 {
            return Err(format!(
                "Windows refused to raise the working set by {delta} bytes (error {})",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }

    /// Takes `delta` back off the working-set minimum (best effort, saturating; never below the OS defaults it had).
    fn shrink(delta: usize) {
        let (mut min, mut max) = (0usize, 0usize);
        // SAFETY: as in `grow`.
        let proc_ = unsafe { GetCurrentProcess() };
        if unsafe { GetProcessWorkingSetSize(proc_, &mut min, &mut max) } == 0 {
            return;
        }
        let new_min = min.saturating_sub(delta).max(PAGE * 50);
        let _ = unsafe { SetProcessWorkingSetSize(proc_, new_min, max.max(new_min)) };
    }

    pub fn lock(m: &memmap2::Mmap) -> Result<usize, String> {
        let _g = ws_lock().lock().unwrap_or_else(|p| p.into_inner());
        match try_lock(m) {
            Ok(()) => Ok(0),
            Err(code) if code == ERROR_WORKING_SET_QUOTA => {
                // One bounded raise, then one retry. Never loops.
                let delta = m.len().div_ceil(PAGE) * PAGE + WS_SLACK;
                grow(delta)?;
                match try_lock(m) {
                    Ok(()) => Ok(delta),
                    Err(code) => {
                        shrink(delta);
                        Err(format!("VirtualLock refused after raising the working set (error {code}); pin fewer cells"))
                    }
                }
            }
            Err(code) => Err(format!(
                "VirtualLock refused (error {code}); pin fewer cells"
            )),
        }
    }

    pub fn unlock(m: &memmap2::Mmap, ws_added: usize) {
        let _g = ws_lock().lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: same live view that was locked.
        let _ = unsafe { VirtualUnlock(m.as_ptr() as *const _, m.len()) };
        if ws_added > 0 {
            shrink(ws_added);
        }
    }

    pub fn resident(m: &memmap2::Mmap) -> u64 {
        let base = m.as_ptr() as usize;
        let start = base - base % PAGE;
        let pages = (base + m.len() - start).div_ceil(PAGE);
        let mut resident = 0usize;
        let mut done = 0usize;
        // SAFETY: pseudo-handle, no preconditions.
        let proc_ = unsafe { GetCurrentProcess() };
        while done < pages {
            let n = (pages - done).min(4096);
            let mut info: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = (0..n)
                .map(|i| PSAPI_WORKING_SET_EX_INFORMATION {
                    VirtualAddress: (start + (done + i) * PAGE) as *mut _,
                    ..Default::default()
                })
                .collect();
            let cb = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
            // SAFETY: `info` holds `n` initialised entries and `cb` is exactly their byte size.
            if unsafe { QueryWorkingSetEx(proc_, info.as_mut_ptr() as *mut _, cb) } == 0 {
                return 0;
            }
            // Bit 0 of the block = Valid (the page is in the working set, i.e. resident).
            resident += info
                .iter()
                .filter(|e| unsafe { e.VirtualAttributes.Flags } & 1 == 1)
                .count();
            done += n;
        }
        ((resident * PAGE).min(m.len() + (base - start))) as u64
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn lock(_m: &memmap2::Mmap) -> Result<usize, String> {
        Err("DRAM pinning is not implemented on this OS".into())
    }
    pub fn unlock(_m: &memmap2::Mmap, _ws_added: usize) {}
    pub fn resident(_m: &memmap2::Mmap) -> u64 {
        0
    }
}
