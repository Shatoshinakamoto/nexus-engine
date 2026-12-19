// =============================================================================
// File: crates/nexus-fm-sys/src/fault.rs
// @security NIST SP 800-53 SC-39 / SI-10 / SI-7, CWE-119 / CWE-400 / CWE-416 / CWE-667
// Purpose: Cold-cell paging (grid column "Zero-Copy userfaultfd / Windows VirtualAlloc2 Placeholder
//          Paging"). A large virtual range stands for the whole cold model; physical pages appear only for
//          cells that are actually touched.
//   - Linux [`ColdRegion`]: an anonymous mapping registered with userfaultfd in user-mode-only mode
//     (UFFD_USER_MODE_ONLY, kernel >= 5.11; needs no privilege even with vm.unprivileged_userfaultfd=0).
//     A handler thread receives each missing-page fault, asks the caller's resolver for that page's
//     bytes (e.g. from the ring arena, after Merkle verification) and installs them atomically with
//     UFFDIO_COPY. The faulting thread resumes without ever seeing a partial page.
//   - Windows [`PlaceholderRegion`]: VirtualAlloc2 MEM_RESERVE_PLACEHOLDER reserves the range; the
//     router materializes a page (split placeholder + MEM_REPLACE_PLACEHOLDER commit) before compute
//     touches it. Windows has no user-mode fault delivery, so resolution is explicit. Compiled with
//     `cargo check --target x86_64-pc-windows-msvc`; run on the PC pass (FM-PC list).
// Fail-closed: if the resolver refuses a page (failed integrity check) the handler installs a zero page
//          and increments `resolve_failures`; callers must check it before trusting results (documented
//          in docs/features/fourth-mode-hw-primitives.md). Every size is capped (CWE-400).
// =============================================================================

#[cfg(target_os = "linux")]
pub use linux::ColdRegion;
#[cfg(windows)]
pub use windows::PlaceholderRegion;

/// Resolver: fills `page` (exactly 4096 bytes) for page index `idx`; returns false to refuse.
pub type Resolver = std::sync::Arc<dyn Fn(usize, &mut [u8]) -> bool + Send + Sync>;

#[cfg(target_os = "linux")]
mod linux {
    use super::Resolver;
    use crate::{invalid, os, AlignedBuf, Result, PAGE};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    // Kernel ABI constants (include/uapi/linux/userfaultfd.h). ioctl numbers are _IOWR/_IOR(0xAA, nr, T).
    const UFFD_API: u64 = 0xAA;
    const UFFD_USER_MODE_ONLY: libc::c_int = 1;
    const UFFDIO_API: libc::c_ulong = 0xC018_AA3F; // _IOWR(0xAA, 0x3F, struct uffdio_api /*24 B*/)
    const UFFDIO_REGISTER: libc::c_ulong = 0xC020_AA00; // _IOWR(0xAA, 0x00, struct uffdio_register /*32 B*/)
    const UFFDIO_UNREGISTER: libc::c_ulong = 0x8010_AA01; // _IOR(0xAA, 0x01, struct uffdio_range /*16 B*/)
    const UFFDIO_COPY: libc::c_ulong = 0xC028_AA03; // _IOWR(0xAA, 0x03, struct uffdio_copy /*40 B*/)
    const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;
    const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

    #[repr(C)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }
    #[repr(C)]
    struct UffdioRange {
        start: u64,
        len: u64,
    }
    #[repr(C)]
    struct UffdioRegister {
        range: UffdioRange,
        mode: u64,
        ioctls: u64,
    }
    #[repr(C)]
    struct UffdioCopy {
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
        copy: i64,
    }

    /// Most bytes one cold region may reserve (64 GiB of virtual space; physical use is only touched pages).
    pub const MAX_COLD_REGION: usize = 64 << 30;

    /// A virtual range whose pages are filled on first touch by a resolver.
    pub struct ColdRegion {
        base: *mut u8,
        len: usize,
        uffd: Arc<OwnedFd>,
        stop: Arc<AtomicBool>,
        faults: Arc<AtomicU64>,
        failures: Arc<AtomicU64>,
        handler: Option<std::thread::JoinHandle<()>>,
    }

    // SAFETY: the mapping is owned by this value; shared access is read-only through `as_slice`.
    unsafe impl Send for ColdRegion {}
    // SAFETY: as above; page installation is atomic in the kernel.
    unsafe impl Sync for ColdRegion {}

    impl ColdRegion {
        /// Reserves `len` bytes (rounded to pages) and starts the fault handler.
        pub fn new(len: usize, resolver: Resolver) -> Result<Self> {
            if len == 0 || len > MAX_COLD_REGION {
                return Err(invalid("cold region length outside 1..=64 GiB"));
            }
            let len = len.div_ceil(PAGE) * PAGE;
            // SAFETY: plain syscall; returns a new fd or -1.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_userfaultfd,
                    libc::O_CLOEXEC | libc::O_NONBLOCK | UFFD_USER_MODE_ONLY,
                )
            };
            if fd < 0 {
                return Err(os("userfaultfd"));
            }
            // SAFETY: fd is a fresh descriptor we own.
            let uffd = Arc::new(unsafe { OwnedFd::from_raw_fd(fd as i32) });
            let mut api = UffdioApi {
                api: UFFD_API,
                features: 0,
                ioctls: 0,
            };
            // SAFETY: valid fd and correctly sized struct for this ioctl.
            if unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_API, &mut api) } != 0 {
                return Err(os("UFFDIO_API"));
            }
            // SAFETY: anonymous private mapping; no file backing.
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            if base == libc::MAP_FAILED {
                return Err(os("mmap"));
            }
            let base = base.cast::<u8>();
            let mut reg = UffdioRegister {
                range: UffdioRange {
                    start: base as u64,
                    len: len as u64,
                },
                mode: UFFDIO_REGISTER_MODE_MISSING,
                ioctls: 0,
            };
            // SAFETY: range is the mapping just created.
            if unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_REGISTER, &mut reg) } != 0 {
                let e = os("UFFDIO_REGISTER");
                // SAFETY: unmapping our own mapping.
                unsafe { libc::munmap(base.cast(), len) };
                return Err(e);
            }
            let stop = Arc::new(AtomicBool::new(false));
            let faults = Arc::new(AtomicU64::new(0));
            let failures = Arc::new(AtomicU64::new(0));
            let (u2, s2, f2, x2) = (
                Arc::clone(&uffd),
                Arc::clone(&stop),
                Arc::clone(&faults),
                Arc::clone(&failures),
            );
            let base_addr = base as usize;
            let handler = std::thread::Builder::new()
                .name("nexus-uffd".into())
                .spawn(move || handle_faults(&u2, base_addr, len, &resolver, &s2, &f2, &x2))
                .map_err(|e| crate::SysError::Os {
                    op: "spawn",
                    source: e,
                })?;
            Ok(Self {
                base,
                len,
                uffd,
                stop,
                faults,
                failures,
                handler: Some(handler),
            })
        }

        /// The whole region; reading an untouched page blocks until the handler installs it.
        pub fn as_slice(&self) -> &[u8] {
            // SAFETY: mapping of `len` bytes alive for &self; pages are installed atomically before any
            // read returns; the region is never written by user code.
            unsafe { std::slice::from_raw_parts(self.base, self.len) }
        }
        pub fn len(&self) -> usize {
            self.len
        }
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
        /// Faults served so far (pages materialized).
        pub fn faults_served(&self) -> u64 {
            self.faults.load(Ordering::Acquire)
        }
        /// Pages the resolver refused (installed as zero pages). Non-zero means the data is untrusted.
        pub fn resolve_failures(&self) -> u64 {
            self.failures.load(Ordering::Acquire)
        }
        /// Resident pages (mincore), for tests: only touched pages are backed.
        pub fn resident_pages(&self) -> Result<usize> {
            let mut v = vec![0u8; self.len / PAGE];
            // SAFETY: vector has one byte per page of our own mapping.
            if unsafe { libc::mincore(self.base.cast(), self.len, v.as_mut_ptr().cast()) } != 0 {
                return Err(os("mincore"));
            }
            Ok(v.iter().filter(|b| **b & 1 == 1).count())
        }
    }

    fn handle_faults(
        uffd: &OwnedFd,
        base: usize,
        len: usize,
        resolver: &Resolver,
        stop: &AtomicBool,
        faults: &AtomicU64,
        failures: &AtomicU64,
    ) {
        let Ok(mut page) = AlignedBuf::new(PAGE) else {
            return;
        };
        let mut msg = [0u8; 32];
        while !stop.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd: uffd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd; 50 ms timeout so `stop` is observed promptly.
            let r = unsafe { libc::poll(&mut pfd, 1, 50) };
            if r <= 0 {
                continue;
            }
            // SAFETY: reading one 32-byte uffd_msg into a 32-byte buffer.
            let n = unsafe { libc::read(uffd.as_raw_fd(), msg.as_mut_ptr().cast(), msg.len()) };
            if n != 32 || msg[0] != UFFD_EVENT_PAGEFAULT {
                continue;
            }
            let addr = u64::from_ne_bytes(msg[16..24].try_into().unwrap_or([0; 8])) as usize;
            // SECURITY: only serve faults inside our region (CWE-119).
            if addr < base || addr >= base + len {
                continue;
            }
            let page_addr = addr & !(PAGE - 1);
            let idx = (page_addr - base) / PAGE;
            let buf = page.as_mut_slice();
            buf.fill(0);
            if !resolver(idx, buf) {
                buf.fill(0);
                failures.fetch_add(1, Ordering::AcqRel);
            }
            let mut copy = UffdioCopy {
                dst: page_addr as u64,
                src: page.as_mut_ptr() as u64,
                len: PAGE as u64,
                mode: 0,
                copy: 0,
            };
            // Count before installing: UFFDIO_COPY wakes the faulting thread, which may read the counter.
            faults.fetch_add(1, Ordering::AcqRel);
            // SAFETY: dst is a page inside our registered range; src is our aligned page buffer.
            let rc = unsafe { libc::ioctl(uffd.as_raw_fd(), UFFDIO_COPY, &mut copy) };
            // EEXIST: another fault already installed the page (not a new materialization).
            if rc != 0 {
                faults.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    impl Drop for ColdRegion {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handler.take() {
                let _ = h.join();
            }
            let mut range = UffdioRange {
                start: self.base as u64,
                len: self.len as u64,
            };
            // SAFETY: unregistering and unmapping our own region once; no borrows outlive &mut self.
            unsafe {
                libc::ioctl(self.uffd.as_raw_fd(), UFFDIO_UNREGISTER, &mut range);
                libc::munmap(self.base.cast(), self.len);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn faults_are_resolved_on_first_touch_only() {
            let r: Resolver = Arc::new(|idx, page: &mut [u8]| {
                page.iter_mut()
                    .enumerate()
                    .for_each(|(i, b)| *b = (idx * 13 + i % 7) as u8);
                idx != 5
            });
            let region = ColdRegion::new(64 * PAGE, r).unwrap();
            let s = region.as_slice();
            assert_eq!(s[3 * PAGE + 2], 3 * 13 + 2);
            assert_eq!(s[9 * PAGE], 9 * 13);
            assert_eq!(s[3 * PAGE + 9], 3 * 13 + 2); // same page: no new fault
            assert_eq!(region.faults_served(), 2);
            assert_eq!(region.resident_pages().unwrap(), 2);
            assert_eq!(s[5 * PAGE], 0);
            assert_eq!(region.resolve_failures(), 1);
        }
    }
}

#[cfg(windows)]
mod windows {
    use crate::{invalid, Result, PAGE};
    use windows_sys::Win32::System::Memory::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// A VirtualAlloc2 placeholder reservation whose pages are materialized explicitly.
    pub struct PlaceholderRegion {
        base: *mut u8,
        len: usize,
        present: Vec<bool>,
    }

    impl PlaceholderRegion {
        pub fn new(len: usize) -> Result<Self> {
            if len == 0 || len > (64usize << 30) {
                return Err(invalid("placeholder length outside 1..=64 GiB"));
            }
            let len = len.div_ceil(PAGE) * PAGE;
            // SAFETY: reserve-only placeholder; no memory is committed.
            let base = unsafe {
                VirtualAlloc2(
                    GetCurrentProcess(),
                    std::ptr::null(),
                    len,
                    MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                    PAGE_NOACCESS,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if base.is_null() {
                return Err(crate::os("VirtualAlloc2(placeholder)"));
            }
            Ok(Self {
                base: base.cast(),
                len,
                present: vec![false; len / PAGE],
            })
        }

        /// Replaces page `idx`'s placeholder with committed memory holding `data` (exactly one page).
        pub fn materialize(&mut self, idx: usize, data: &[u8]) -> Result<()> {
            if idx >= self.present.len() || data.len() != PAGE {
                return Err(invalid("page index or size out of range"));
            }
            if self.present[idx] {
                return Ok(());
            }
            // SAFETY: page lies inside our reservation.
            let addr = unsafe { self.base.add(idx * PAGE) };
            // Split this page out of the larger placeholder (no-op error if it already is one page).
            // SAFETY: freeing with MEM_PRESERVE_PLACEHOLDER only splits our own reservation.
            unsafe { VirtualFree(addr.cast(), PAGE, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) };
            // SAFETY: replaces exactly that placeholder page with committed read/write memory.
            let p = unsafe {
                VirtualAlloc2(
                    GetCurrentProcess(),
                    addr.cast(),
                    PAGE,
                    MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER,
                    PAGE_READWRITE,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if p.is_null() {
                return Err(crate::os("VirtualAlloc2(replace)"));
            }
            // SAFETY: freshly committed page of PAGE bytes.
            unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), addr, PAGE) };
            self.present[idx] = true;
            Ok(())
        }

        /// A materialized page's bytes; `None` for a page still a placeholder.
        pub fn page(&self, idx: usize) -> Option<&[u8]> {
            // SAFETY: only committed pages are exposed.
            self.present
                .get(idx)
                .copied()
                .filter(|p| *p)
                .map(|_| unsafe { std::slice::from_raw_parts(self.base.add(idx * PAGE), PAGE) })
        }
        pub fn len(&self) -> usize {
            self.len
        }
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
    }

    impl Drop for PlaceholderRegion {
        fn drop(&mut self) {
            // Splitting leaves several allocations (committed pages and placeholder pieces); walk them
            // with VirtualQuery and release each one exactly once.
            let end = self.base as usize + self.len;
            let mut addr = self.base as usize;
            while addr < end {
                // SAFETY: zeroed POD out-parameter; querying our own reservation.
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let n = unsafe {
                    VirtualQuery(
                        addr as *const _,
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if n == 0 || mbi.RegionSize == 0 {
                    break;
                }
                // SAFETY: releases one allocation that starts at `addr` inside our reservation.
                unsafe { VirtualFree(addr as *mut _, 0, MEM_RELEASE) };
                addr += mbi.RegionSize;
            }
        }
    }
}
