// =============================================================================
// File: crates/nexus-fm-sys/src/shm.rs
// @security NIST SP 800-53 AC-3 / AC-6 / SC-4 / SI-7, CWE-20 / CWE-276 / CWE-362 / CWE-732
// Purpose: One physical copy of read-only model bytes shared by many local processes (CAP-033
//          "Zero-Copy Shared-Memory Multi-Process Model Server (POSIX shm / Windows FileMapping)").
//   - [`SharedRegion::publish`] creates a named region, copies the bytes in once, makes it read-only
//     (POSIX: fchmod 0400 and a PROT_READ mapping; Windows: the publisher keeps only a FILE_MAP_READ
//     view) and returns a read-only view.
//   - [`SharedRegion::attach`] maps an existing region read-only in another process (CLI, desktop worker,
//     background sentinel). Attachers share the publisher's physical pages; no copy is made.
// Security: names are allow-listed (`[a-z0-9-]`, 1..=48 chars, CWE-20) and prefixed `nexus-`; POSIX
//          objects are created O_EXCL with mode 0600 then fchmod 0400 (owner-only, CWE-276/CWE-732), so
//          other users cannot attach and nobody can write; Windows names live in the per-session `Local\`
//          namespace. Attach mappings are PROT_READ / FILE_MAP_READ: a write faults (tested). Region size
//          is capped at 16 GiB (CWE-400).
// =============================================================================

use crate::{invalid, Result};

/// Largest region (16 GiB).
pub const MAX_SHARED: usize = 16 << 30;

fn check_name(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid(
            "shared region name must be 1..=48 chars of [a-z0-9-]",
        ));
    }
    Ok(format!("nexus-{name}"))
}

/// A read-only view of a named shared region.
pub struct SharedRegion {
    ptr: *const u8,
    len: usize,
    name: String,
    owner: bool,
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: read-only mapping owned by this value.
unsafe impl Send for SharedRegion {}
// SAFETY: shared access is read-only.
unsafe impl Sync for SharedRegion {}

impl SharedRegion {
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: mapping of `len` bytes alive for &self, mapped read-only.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// True for the publishing process's view (it removes the name on drop on POSIX).
    pub fn is_publisher(&self) -> bool {
        self.owner
    }
    /// Start address of this process's mapping (tests compare it with /proc/self/smaps).
    pub fn addr(&self) -> usize {
        self.ptr as usize
    }
}

#[cfg(unix)]
impl SharedRegion {
    /// Creates region `name` holding `data` and returns a read-only view. Fails if the name exists.
    pub fn publish(name: &str, data: &[u8]) -> Result<Self> {
        let full = check_name(name)?;
        if data.is_empty() || data.len() > MAX_SHARED {
            return Err(invalid("shared region size outside 1..=16 GiB"));
        }
        let cname = std::ffi::CString::new(format!("/{full}")).map_err(|_| invalid("name"))?;
        // SECURITY: O_EXCL refuses to reuse (and so to trust) an object someone else created (CWE-362).
        // SAFETY: valid C string.
        let fd = unsafe {
            libc::shm_open(
                cname.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(crate::os("shm_open(create)"));
        }
        let cleanup = |e| {
            // SAFETY: closing and unlinking the object we just created.
            unsafe {
                libc::close(fd);
                libc::shm_unlink(cname.as_ptr());
            }
            e
        };
        // SAFETY: fd is ours.
        if unsafe { libc::ftruncate(fd, data.len() as libc::off_t) } != 0 {
            return Err(cleanup(crate::os("ftruncate")));
        }
        // Copy the bytes in once through a temporary writable mapping.
        // SAFETY: shared mapping of the object we sized above.
        let w = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                data.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if w == libc::MAP_FAILED {
            return Err(cleanup(crate::os("mmap(write)")));
        }
        // SAFETY: w has data.len() writable bytes; regions do not overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), w.cast::<u8>(), data.len());
            libc::munmap(w, data.len());
        }
        // SECURITY: from here on nobody (owner included) may open it for writing.
        // SAFETY: fd is ours.
        if unsafe { libc::fchmod(fd, 0o400) } != 0 {
            return Err(cleanup(crate::os("fchmod")));
        }
        // SAFETY: read-only shared mapping.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                data.len(),
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        // SAFETY: the mapping keeps the object alive; the fd is no longer needed.
        unsafe { libc::close(fd) };
        if p == libc::MAP_FAILED {
            // SAFETY: unlink our object.
            unsafe { libc::shm_unlink(cname.as_ptr()) };
            return Err(crate::os("mmap(read)"));
        }
        Ok(Self {
            ptr: p.cast(),
            len: data.len(),
            name: full,
            owner: true,
        })
    }

    /// Maps an existing region read-only.
    pub fn attach(name: &str) -> Result<Self> {
        let full = check_name(name)?;
        let cname = std::ffi::CString::new(format!("/{full}")).map_err(|_| invalid("name"))?;
        // SAFETY: valid C string; read-only open.
        let fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC, 0) };
        if fd < 0 {
            return Err(crate::os("shm_open(attach)"));
        }
        // SAFETY: zeroed stat out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is ours.
        if unsafe { libc::fstat(fd, &mut st) } != 0
            || st.st_size <= 0
            || st.st_size as u64 > MAX_SHARED as u64
        {
            // SAFETY: fd is ours.
            unsafe { libc::close(fd) };
            return Err(invalid("shared region missing or oversized"));
        }
        let len = st.st_size as usize;
        // SAFETY: read-only shared mapping of an O_RDONLY descriptor (PROT_WRITE is impossible on it).
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        // SAFETY: fd is ours.
        unsafe { libc::close(fd) };
        if p == libc::MAP_FAILED {
            return Err(crate::os("mmap(attach)"));
        }
        Ok(Self {
            ptr: p.cast(),
            len,
            name: full,
            owner: false,
        })
    }

    /// Tries to make this view writable; must fail (attach views come from read-only descriptors).
    pub fn try_make_writable(&self) -> bool {
        // SAFETY: mprotect on our own mapping; on success we immediately restore read-only.
        let ok = unsafe {
            libc::mprotect(
                self.ptr as *mut _,
                self.len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0;
        if ok {
            // SAFETY: as above.
            unsafe { libc::mprotect(self.ptr as *mut _, self.len, libc::PROT_READ) };
        }
        ok
    }
}

#[cfg(unix)]
impl Drop for SharedRegion {
    fn drop(&mut self) {
        // SAFETY: unmapping our own mapping once; the publisher also removes the name.
        unsafe {
            libc::munmap(self.ptr as *mut _, self.len);
            if self.owner {
                if let Ok(c) = std::ffi::CString::new(format!("/{}", self.name)) {
                    libc::shm_unlink(c.as_ptr());
                }
            }
        }
    }
}

#[cfg(windows)]
impl SharedRegion {
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn publish(name: &str, data: &[u8]) -> Result<Self> {
        use windows_sys::Win32::Foundation::*;
        use windows_sys::Win32::System::Memory::*;
        let full = check_name(name)?;
        if data.is_empty() || data.len() > MAX_SHARED {
            return Err(invalid("shared region size outside 1..=16 GiB"));
        }
        let w = Self::wide(&format!("Local\\{full}"));
        let size = data.len() as u64;
        // SAFETY: pagefile-backed mapping; default security descriptor (creator + SYSTEM + admins).
        let h = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                (size >> 32) as u32,
                size as u32,
                w.as_ptr(),
            )
        };
        if h.is_null() {
            return Err(crate::os("CreateFileMappingW"));
        }
        // SECURITY: refuse to reuse an existing object of the same name (CWE-362).
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: closing our handle.
            unsafe { CloseHandle(h) };
            return Err(invalid("shared region already exists"));
        }
        // SAFETY: writable view used once to copy the bytes in, then unmapped.
        let v = unsafe { MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, data.len()) };
        if v.Value.is_null() {
            unsafe { CloseHandle(h) };
            return Err(crate::os("MapViewOfFile(write)"));
        }
        // SAFETY: view holds data.len() bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), v.Value.cast::<u8>(), data.len());
            UnmapViewOfFile(v);
        }
        // SAFETY: read-only view kept for the region's lifetime.
        let r = unsafe { MapViewOfFile(h, FILE_MAP_READ, 0, 0, data.len()) };
        if r.Value.is_null() {
            unsafe { CloseHandle(h) };
            return Err(crate::os("MapViewOfFile(read)"));
        }
        Ok(Self {
            ptr: r.Value.cast(),
            len: data.len(),
            name: full,
            owner: true,
            handle: h,
        })
    }

    pub fn attach(name: &str) -> Result<Self> {
        use windows_sys::Win32::Foundation::*;
        use windows_sys::Win32::System::Memory::*;
        let full = check_name(name)?;
        let w = Self::wide(&format!("Local\\{full}"));
        // SAFETY: read-only open of a named mapping.
        let h = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, w.as_ptr()) };
        if h.is_null() {
            return Err(crate::os("OpenFileMappingW"));
        }
        // SAFETY: map the whole object read-only (length 0 = entire mapping).
        let r = unsafe { MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0) };
        if r.Value.is_null() {
            unsafe { CloseHandle(h) };
            return Err(crate::os("MapViewOfFile(attach)"));
        }
        // SAFETY: zeroed POD out-parameter; query our own view's size.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        unsafe {
            VirtualQuery(
                r.Value,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        Ok(Self {
            ptr: r.Value.cast(),
            len: mbi.RegionSize.min(MAX_SHARED),
            name: full,
            owner: false,
            handle: h,
        })
    }

    pub fn try_make_writable(&self) -> bool {
        use windows_sys::Win32::System::Memory::*;
        let mut old = 0u32;
        // SAFETY: VirtualProtect on our own view; FILE_MAP_READ views refuse PAGE_READWRITE.
        unsafe { VirtualProtect(self.ptr as *const _, self.len, PAGE_READWRITE, &mut old) != 0 }
    }
}

#[cfg(windows)]
impl Drop for SharedRegion {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{UnmapViewOfFile, MEMORY_MAPPED_VIEW_ADDRESS};
        // SAFETY: unmapping our view and closing our handle once.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.ptr as *mut _,
            });
            CloseHandle(self.handle);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn publish_attach_read_only() {
        let name = format!("t{}", std::process::id());
        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
        let p = SharedRegion::publish(&name, &data).unwrap();
        assert!(SharedRegion::publish(&name, &data).is_err(), "O_EXCL");
        let a = SharedRegion::attach(&name).unwrap();
        assert_eq!(a.as_slice(), &data[..]);
        assert!(!a.try_make_writable());
        assert!(SharedRegion::attach("Bad_Name").is_err());
        drop(a);
        drop(p);
        assert!(
            SharedRegion::attach(&name).is_err(),
            "publisher unlinked the name"
        );
    }
}
