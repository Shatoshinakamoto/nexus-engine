// =============================================================================
// File: crates/nexus-fm-sys/src/lib.rs
// @security NIST SP 800-53 SC-39 / SI-10 / SI-16, NIST SSDF PW.5 / PW.8, CWE-119 / CWE-400 / CWE-787 / CWE-822
// Purpose: Fourth mode operating-system primitives (built 2026-12-08 for CAP-005..036 and the grid columns of
//          CAP-561..860). Callers: nexus-runtime's `fourth_mode_*` modules, and the local request rings
//          ([`ipc_ring`]), which are off until a folder is named: the runtime answers on them only with
//          `NEXUS_IPC_RING_DIR`, the proxy sends over them only with `NEXUS_RUNTIME_RING_DIR`.
//   - [`AlignedBuf`]: 4096-byte aligned, zeroed heap buffer (O_DIRECT and DMA need page alignment).
//   - [`direct`]: O_DIRECT / FILE_FLAG_NO_BUFFERING opens and preadv2 vectored reads of 4 KB cells.
//   - [`arena`]: the double-buffered ring arena (io_uring on Linux, IoRing on Windows, a reader thread
//     everywhere else): compute reads buffer A while the kernel fills buffer B.
//   - [`fault`]: userfaultfd (Linux) cold-page interception and VirtualAlloc2 placeholders (Windows).
//   - [`shm`]: one physical copy of read-only weights shared by many processes (memfd / FileMapping).
//   - [`ipc_ring`]: CAP-435 memory-mapped SPSC ring buffers + request/response between local processes (POSIX).
//   - [`sensors`]: thermal zones, battery discharge, RAPL energy and per-process I/O counters.
//   - [`numa`]: NUMA node topology and CPU-affinity pinning.
// Trust boundaries: file contents and sensor files are untrusted bytes; every length and offset is checked
//          before any unsafe pointer use, and every size is capped (CWE-400).
// =============================================================================

#![deny(unsafe_op_in_unsafe_fn)]

pub mod arena;
pub mod direct;
pub mod fault;
#[cfg(unix)]
pub mod ipc_ring;
pub mod numa;
pub mod sensors;
pub mod shm;

use std::alloc::{alloc_zeroed, dealloc, Layout};

/// Page size every buffer in this crate is aligned to (x86-64, AArch64 4 KB pages; NVMe logical blocks
/// are 512 B or 4 KB, so 4096 satisfies both).
pub const PAGE: usize = 4096;

/// Largest single buffer this crate allocates (1 GiB). SECURITY: bounds memory a caller-supplied size can
/// request (CWE-400, CWE-789).
pub const MAX_BUFFER: usize = 1 << 30;

/// Errors from OS primitives. Messages never include file contents.
#[derive(Debug, thiserror::Error)]
pub enum SysError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("os error in {op}: {source}")]
    Os {
        op: &'static str,
        source: std::io::Error,
    },
    #[error("not supported on this platform: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, SysError>;

pub(crate) fn os(op: &'static str) -> SysError {
    SysError::Os {
        op,
        source: std::io::Error::last_os_error(),
    }
}

pub(crate) fn invalid(msg: impl Into<String>) -> SysError {
    SysError::Invalid(msg.into())
}

/// A zeroed heap buffer aligned to [`PAGE`]. Length is a multiple of [`PAGE`].
///
/// Security: the allocation is zeroed (no stale heap bytes leak into a short read, CWE-908); the length
/// is capped at [`MAX_BUFFER`]; the pointer is never exposed mutably while an asynchronous read owns it
/// (the arena tracks that state).
pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: AlignedBuf owns its allocation exclusively (like Vec<u8>); moving it across threads is sound.
unsafe impl Send for AlignedBuf {}
// SAFETY: shared references only give out `&[u8]`.
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    /// Allocates `len` bytes rounded up to a page multiple.
    ///
    /// Errors: `len == 0`, `len > MAX_BUFFER`, or allocation failure.
    pub fn new(len: usize) -> Result<Self> {
        if len == 0 || len > MAX_BUFFER {
            return Err(invalid(format!(
                "buffer length {len} outside 1..={MAX_BUFFER}"
            )));
        }
        let len = len.div_ceil(PAGE) * PAGE;
        let layout = Layout::from_size_align(len, PAGE).map_err(|_| invalid("bad layout"))?;
        // SAFETY: layout has non-zero size (len >= PAGE) and a valid power-of-two alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(invalid("allocation failed"));
        }
        Ok(Self { ptr, len })
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr is a live allocation of exactly len initialized (zeroed) bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
    /// Raw pointer for kernel submissions. Callers must keep `self` alive and unaliased until the
    /// kernel completes.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }
    /// True when the address is page aligned (always, by construction; exposed for tests).
    pub fn is_page_aligned(&self) -> bool {
        (self.ptr as usize).is_multiple_of(PAGE)
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: same layout as in `new`; ptr came from alloc_zeroed with it.
        unsafe { dealloc(self.ptr, Layout::from_size_align_unchecked(self.len, PAGE)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aligned_buf_rounds_and_aligns() {
        let b = AlignedBuf::new(100).unwrap();
        assert_eq!(b.len(), PAGE);
        assert!(b.is_page_aligned());
        assert!(b.as_slice().iter().all(|&x| x == 0));
        assert!(AlignedBuf::new(0).is_err());
        assert!(AlignedBuf::new(MAX_BUFFER + 1).is_err());
    }
}
