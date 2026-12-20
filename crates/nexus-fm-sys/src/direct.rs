// =============================================================================
// File: crates/nexus-fm-sys/src/direct.rs
// @security NIST SP 800-53 SI-10 / SC-39, CWE-20 / CWE-119 / CWE-400 / CWE-787
// Purpose: Page-cache-bypassing reads of 4 KB micro-cells (CAP-562 column "Non-Blocking O_DIRECT NVMe
//          Scatter-Gather Vectored Read (preadv2)").
//   - [`open_direct`] opens a file with O_DIRECT (Linux) or FILE_FLAG_NO_BUFFERING (Windows). When the
//     filesystem refuses direct I/O (tmpfs, some overlay mounts) it falls back to a buffered open and says
//     so in the returned flag; callers record which mode ran (no silent claim of direct I/O).
//   - [`read_cells_vectored`] reads up to 64 cell offsets. Offsets are sorted and merged into contiguous
//     runs; each run is one `preadv2` call whose iovecs point at the separate aligned destination buffers
//     (scatter-gather). Linux first tries RWF_NOWAIT (non-blocking: returns EAGAIN instead of sleeping on
//     the device) and only then a blocking read, counting both.
// Inputs: caller-supplied offsets (untrusted): each must be cell aligned, inside the file, and at most 64
//         per call (CWE-400). Output buffers are page aligned (O_DIRECT requirement).
// =============================================================================

#[cfg(target_os = "linux")]
use crate::os;
use crate::{invalid, AlignedBuf, Result, PAGE};
use std::fs::File;
use std::path::Path;

/// Most cells one vectored call may read (the encyclopedia's "up to 64 non-contiguous offsets").
pub const MAX_VECTORED_CELLS: usize = 64;

/// Opens `path` read-only, bypassing the OS page cache when the filesystem allows it.
///
/// Returns the file and `true` when direct I/O is active, `false` for the buffered fallback.
pub fn open_direct(path: &Path) -> Result<(File, bool)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
        {
            Ok(f) => return Ok((f, true)),
            // EINVAL: filesystem does not support O_DIRECT; fall back to buffered and report it.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
            Err(e) => {
                return Err(crate::SysError::Os {
                    op: "open(O_DIRECT)",
                    source: e,
                })
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(path)
        {
            return Ok((f, true));
        }
    }
    let f = File::open(path).map_err(|e| crate::SysError::Os {
        op: "open",
        source: e,
    })?;
    Ok((f, false))
}

/// What a vectored read did, for tests and telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VectoredReport {
    /// Kernel read calls issued (one per contiguous run, plus blocking retries).
    pub syscalls: usize,
    /// Runs merged from the sorted offsets.
    pub runs: usize,
    /// Runs served by the non-blocking attempt.
    pub nowait_served: usize,
    /// Runs that needed the blocking retry.
    pub blocking_retries: usize,
}

/// Reads `offsets.len()` cells of `cell_bytes` each. Returns buffers in the caller's offset order.
///
/// Preconditions: `cell_bytes` is a positive multiple of [`PAGE`]; every offset is a multiple of
/// `cell_bytes`; `offset + cell_bytes <= file_len`; at most [`MAX_VECTORED_CELLS`] offsets, no duplicates.
///
/// Security: all preconditions are checked before any pointer is handed to the kernel (CWE-119, CWE-787);
/// short reads are errors, never silently zero-filled data (CWE-252).
pub fn read_cells_vectored(
    file: &File,
    file_len: u64,
    offsets: &[u64],
    cell_bytes: usize,
) -> Result<(Vec<AlignedBuf>, VectoredReport)> {
    if cell_bytes == 0 || !cell_bytes.is_multiple_of(PAGE) || cell_bytes > crate::MAX_BUFFER {
        return Err(invalid("cell_bytes must be a positive multiple of 4096"));
    }
    if offsets.is_empty() || offsets.len() > MAX_VECTORED_CELLS {
        return Err(invalid(format!(
            "1..={MAX_VECTORED_CELLS} offsets per call"
        )));
    }
    for &o in offsets {
        if o % cell_bytes as u64 != 0
            || o.checked_add(cell_bytes as u64)
                .is_none_or(|end| end > file_len)
        {
            return Err(invalid("offset not cell aligned or past end of file"));
        }
    }
    // Sort indices by offset; reject duplicates (two buffers for one cell is a caller bug).
    let mut order: Vec<usize> = (0..offsets.len()).collect();
    order.sort_by_key(|&i| offsets[i]);
    if order.windows(2).any(|w| offsets[w[0]] == offsets[w[1]]) {
        return Err(invalid("duplicate offset"));
    }
    let mut bufs: Vec<AlignedBuf> = offsets
        .iter()
        .map(|_| AlignedBuf::new(cell_bytes))
        .collect::<Result<_>>()?;
    let mut report = VectoredReport::default();
    // Merge sorted offsets into contiguous runs.
    let mut runs: Vec<Vec<usize>> = Vec::new();
    for &i in &order {
        match runs.last_mut() {
            Some(run) if offsets[*run.last().unwrap_or(&i)] + cell_bytes as u64 == offsets[i] => {
                run.push(i)
            }
            _ => runs.push(vec![i]),
        }
    }
    report.runs = runs.len();
    for run in &runs {
        let start = offsets[run[0]];
        read_run(file, start, run, &mut bufs, cell_bytes, &mut report)?;
    }
    Ok((bufs, report))
}

#[cfg(target_os = "linux")]
fn read_run(
    file: &File,
    start: u64,
    run: &[usize],
    bufs: &mut [AlignedBuf],
    cell: usize,
    rep: &mut VectoredReport,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let iov: Vec<libc::iovec> = run
        .iter()
        .map(|&i| libc::iovec {
            iov_base: bufs[i].as_mut_ptr().cast(),
            iov_len: cell,
        })
        .collect();
    let want = (cell * run.len()) as isize;
    let off = i64::try_from(start).map_err(|_| invalid("offset too large"))?;
    // SECURITY: iovecs point at live, exclusively borrowed, page-aligned buffers of exactly `cell` bytes.
    // SAFETY: fd is open for the duration; iov array outlives the call; lengths match the buffers.
    let mut n = unsafe {
        libc::preadv2(
            file.as_raw_fd(),
            iov.as_ptr(),
            iov.len() as i32,
            off,
            libc::RWF_NOWAIT,
        )
    };
    rep.syscalls += 1;
    if n == want {
        rep.nowait_served += 1;
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    // EAGAIN: data not ready without blocking; EOPNOTSUPP/EINVAL: kernel or fs without RWF_NOWAIT.
    // A short non-blocking read is retried whole with a blocking call (simpler than resuming mid-iovec).
    if n >= 0
        || matches!(
            err.raw_os_error(),
            Some(libc::EAGAIN) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL)
        )
    {
        // SAFETY: as above.
        n = unsafe { libc::preadv2(file.as_raw_fd(), iov.as_ptr(), iov.len() as i32, off, 0) };
        rep.syscalls += 1;
        rep.blocking_retries += 1;
        if n == want {
            return Ok(());
        }
        if n < 0 {
            return Err(os("preadv2"));
        }
        return Err(invalid("short read"));
    }
    Err(crate::SysError::Os {
        op: "preadv2(RWF_NOWAIT)",
        source: err,
    })
}

#[cfg(windows)]
fn read_run(
    file: &File,
    start: u64,
    run: &[usize],
    bufs: &mut [AlignedBuf],
    cell: usize,
    rep: &mut VectoredReport,
) -> Result<()> {
    use std::os::windows::fs::FileExt;
    // Windows has no preadv2; each cell is one positioned read (seek_read uses an OVERLAPPED offset).
    for (k, &i) in run.iter().enumerate() {
        let off = start + (k * cell) as u64;
        let n = file
            .seek_read(bufs[i].as_mut_slice(), off)
            .map_err(|e| crate::SysError::Os {
                op: "ReadFile",
                source: e,
            })?;
        rep.syscalls += 1;
        rep.blocking_retries += 1;
        if n != cell {
            return Err(invalid("short read"));
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_run(
    file: &File,
    start: u64,
    run: &[usize],
    bufs: &mut [AlignedBuf],
    cell: usize,
    rep: &mut VectoredReport,
) -> Result<()> {
    use std::os::unix::fs::FileExt;
    for (k, &i) in run.iter().enumerate() {
        file.read_exact_at(bufs[i].as_mut_slice(), start + (k * cell) as u64)
            .map_err(|e| crate::SysError::Os {
                op: "pread",
                source: e,
            })?;
        rep.syscalls += 1;
        rep.blocking_retries += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture(cells: usize) -> (std::path::PathBuf, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!("nexus_fm_sys_direct_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("cells.bin");
        let data: Vec<u8> = (0..cells * PAGE)
            .map(|i| (i / PAGE * 7 + i % 251) as u8)
            .collect();
        std::fs::File::create(&p).unwrap().write_all(&data).unwrap();
        (p, data)
    }

    #[test]
    fn vectored_reads_match_file_bytes() {
        let (p, data) = fixture(16);
        let (f, _direct) = open_direct(&p).unwrap();
        let offs = [9u64, 2, 3, 4, 12].map(|c| c * PAGE as u64);
        let (bufs, rep) = read_cells_vectored(&f, data.len() as u64, &offs, PAGE).unwrap();
        for (b, &o) in bufs.iter().zip(&offs) {
            assert_eq!(b.as_slice(), &data[o as usize..o as usize + PAGE]);
        }
        assert_eq!(rep.runs, 3); // {2,3,4} {9} {12}
        assert!(read_cells_vectored(&f, data.len() as u64, &[16 * PAGE as u64], PAGE).is_err());
        assert!(read_cells_vectored(&f, data.len() as u64, &[1], PAGE).is_err());
        assert!(read_cells_vectored(&f, data.len() as u64, &[0, 0], PAGE).is_err());
    }
}
