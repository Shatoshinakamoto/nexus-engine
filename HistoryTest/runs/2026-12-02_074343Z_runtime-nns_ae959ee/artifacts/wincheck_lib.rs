pub fn release_range(start: usize, len: usize) -> u64 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_LOCKED};
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
        // SAFETY of the call: GetSystemInfo only fills the struct it is given.
        let page = unsafe {
            let mut si: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut si);
            si.dwPageSize as usize
        };
        let page = if page > 0 { page } else { 4096 };
        let end = start.saturating_add(len);
        let a = start.div_ceil(page).saturating_mul(page);
        let b = end / page * page;
        if b > a {
            // SECURITY: VirtualUnlock on pages that are not locked removes them from this process's working set
            // (documented behaviour; it then reports ERROR_NOT_LOCKED). They stay in the OS standby cache, reusable
            // by other programs, and a later read faults them back from the file. Only whole pages inside the
            // caller's read-only file range are touched (CWE-119); nothing is written or freed.
            let ok = unsafe { VirtualUnlock(a as *const core::ffi::c_void, b - a) };
            if ok != 0 || unsafe { GetLastError() } == ERROR_NOT_LOCKED {
                return (b - a) as u64;
            }
        }
        0
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (start, len);
        0
    }
}
