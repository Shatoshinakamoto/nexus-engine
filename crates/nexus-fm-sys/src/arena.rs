// =============================================================================
// File: crates/nexus-fm-sys/src/arena.rs
// @security NIST SP 800-53 SC-5 / SI-10, CWE-119 / CWE-362 / CWE-400 / CWE-416 / CWE-787
// Purpose: The double-buffered ring arena of CAP-010 ("Asynchronous io_uring (Linux) & DirectStorage /
//          IORing (Windows) Double-Buffered 1B Ring Arena"). Two page-aligned slots of `slot_cells` 4 KB
//          cells each. `begin_load(slot, offsets)` queues non-blocking kernel reads into one slot and
//          returns at once; the caller computes on the other slot; `finish_load(slot)` waits for the
//          queued reads and hands out the bytes.
//   Backends: io_uring (Linux; one submission for every cell of a slot), IoRing (Windows 11; same
//          shape, compiled with `cargo check --target x86_64-pc-windows-msvc`, run on the PC pass), and a
//          reader thread (everything else, and the fallback when the kernel refuses io_uring). The chosen
//          backend is reported, never silently swapped.
// Memory safety: a slot's buffer is owned by the kernel (or the reader thread) from `begin_load` until
//          `finish_load` reaps every completion; the slot state machine refuses access in between, and
//          `Drop` drains outstanding io_uring / IoRing operations before freeing buffers (CWE-416).
// Inputs: offsets are untrusted: cell aligned, inside the file, at most `slot_cells` per load (CWE-400).
// =============================================================================

use crate::{invalid, AlignedBuf, Result, SysError, PAGE};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;

/// Which kernel interface fills the slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Linux io_uring submission queue.
    IoUring,
    /// Windows 11 IoRing (the kernel half of DirectStorage).
    IoRing,
    /// A reader thread doing positioned reads (portable fallback).
    Thread,
}

enum SlotState {
    Idle,
    Loading {
        cells: usize,
        outstanding: usize,
        failed: Option<String>,
    },
    Ready {
        cells: usize,
    },
}

struct Slot {
    buf: Option<AlignedBuf>,
    state: SlotState,
    thread: Option<std::thread::JoinHandle<std::result::Result<AlignedBuf, String>>>,
}

/// Counters for tests and telemetry.
#[derive(Debug, Clone, Default)]
pub struct ArenaStats {
    pub submissions: u64,
    pub cells_read: u64,
    pub waits: u64,
}

/// Double-buffered arena over one read-only weight file.
pub struct RingArena {
    file: Arc<File>,
    file_len: u64,
    cell: usize,
    slot_cells: usize,
    slots: [Slot; 2],
    backend: Backend,
    pub stats: ArenaStats,
    #[cfg(target_os = "linux")]
    ring: Option<io_uring::IoUring>,
    #[cfg(windows)]
    ioring: Option<win::IoRing>,
}

impl RingArena {
    /// Opens `path` (direct I/O when the filesystem allows) and allocates two slots.
    ///
    /// `prefer` selects the backend; an unavailable kernel interface falls back to [`Backend::Thread`],
    /// visible through [`RingArena::backend`].
    pub fn new(path: &Path, cell_bytes: usize, slot_cells: usize, prefer: Backend) -> Result<Self> {
        if cell_bytes == 0
            || !cell_bytes.is_multiple_of(PAGE)
            || slot_cells == 0
            || slot_cells > 4096
        {
            return Err(invalid(
                "cell_bytes must be a multiple of 4096 and slot_cells 1..=4096",
            ));
        }
        let slot_bytes = cell_bytes
            .checked_mul(slot_cells)
            .filter(|b| *b <= crate::MAX_BUFFER)
            .ok_or_else(|| invalid("slot too large"))?;
        let (file, _direct) = crate::direct::open_direct(path)?;
        let file_len = file
            .metadata()
            .map_err(|e| SysError::Os {
                op: "metadata",
                source: e,
            })?
            .len();
        let mk = || -> Result<Slot> {
            Ok(Slot {
                buf: Some(AlignedBuf::new(slot_bytes)?),
                state: SlotState::Idle,
                thread: None,
            })
        };
        let mut arena = Self {
            file: Arc::new(file),
            file_len,
            cell: cell_bytes,
            slot_cells,
            slots: [mk()?, mk()?],
            backend: Backend::Thread,
            stats: ArenaStats::default(),
            #[cfg(target_os = "linux")]
            ring: None,
            #[cfg(windows)]
            ioring: None,
        };
        match prefer {
            #[cfg(target_os = "linux")]
            Backend::IoUring => {
                if let Ok(r) = io_uring::IoUring::new((2 * slot_cells).next_power_of_two() as u32) {
                    arena.ring = Some(r);
                    arena.backend = Backend::IoUring;
                }
            }
            #[cfg(windows)]
            Backend::IoRing => {
                if let Ok(r) = win::IoRing::new((2 * slot_cells) as u32) {
                    arena.ioring = Some(r);
                    arena.backend = Backend::IoRing;
                }
            }
            _ => {}
        }
        Ok(arena)
    }

    /// The backend actually in use.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Bytes per slot.
    pub fn slot_bytes(&self) -> usize {
        self.cell * self.slot_cells
    }

    /// Queues reads of `offsets` (cell `i` lands at slot byte `i * cell`) and returns without waiting.
    ///
    /// Errors: slot index not 0/1, slot still loading, bad offsets, or a kernel submission error.
    pub fn begin_load(&mut self, slot: usize, offsets: &[u64]) -> Result<()> {
        if slot > 1 {
            return Err(invalid("slot must be 0 or 1"));
        }
        if matches!(self.slots[slot].state, SlotState::Loading { .. }) {
            return Err(invalid("slot is still loading"));
        }
        if offsets.is_empty() || offsets.len() > self.slot_cells {
            return Err(invalid("1..=slot_cells offsets per load"));
        }
        for &o in offsets {
            // SECURITY: every kernel read stays inside the file and inside its cell (CWE-125/CWE-787).
            if o % self.cell as u64 != 0
                || o.checked_add(self.cell as u64)
                    .is_none_or(|e| e > self.file_len)
            {
                return Err(invalid("offset not cell aligned or past end of file"));
            }
        }
        let cell = self.cell;
        match self.backend {
            #[cfg(target_os = "linux")]
            Backend::IoUring => {
                use io_uring::{opcode, types};
                use std::os::fd::AsRawFd;
                let ring = self.ring.as_mut().ok_or_else(|| invalid("ring missing"))?;
                let buf = self.slots[slot]
                    .buf
                    .as_mut()
                    .ok_or_else(|| invalid("slot buffer missing"))?;
                let base = buf.as_mut_ptr();
                let fd = types::Fd(self.file.as_raw_fd());
                for (i, &o) in offsets.iter().enumerate() {
                    // SAFETY: `base + i*cell .. + cell` lies inside this slot's buffer (i < slot_cells);
                    // the buffer is not touched again until finish_load reaps this entry, and Drop
                    // drains the ring before freeing it.
                    let dst = unsafe { base.add(i * cell) };
                    let sqe = opcode::Read::new(fd, dst, cell as u32)
                        .offset(o)
                        .build()
                        .user_data(((slot as u64) << 32) | i as u64);
                    // SAFETY: the SQE's buffer outlives the operation (see above).
                    unsafe {
                        ring.submission()
                            .push(&sqe)
                            .map_err(|_| invalid("submission queue full"))?
                    };
                }
                ring.submit().map_err(|e| SysError::Os {
                    op: "io_uring_enter",
                    source: e,
                })?;
                self.stats.submissions += 1;
            }
            #[cfg(windows)]
            Backend::IoRing => {
                let ring = self
                    .ioring
                    .as_mut()
                    .ok_or_else(|| invalid("ioring missing"))?;
                let buf = self.slots[slot]
                    .buf
                    .as_mut()
                    .ok_or_else(|| invalid("slot buffer missing"))?;
                let base = buf.as_mut_ptr();
                for (i, &o) in offsets.iter().enumerate() {
                    // SAFETY: as for io_uring: in-bounds destination owned by the ring until reaped.
                    let dst = unsafe { base.add(i * cell) };
                    unsafe {
                        ring.build_read(
                            &self.file,
                            dst,
                            cell as u32,
                            o,
                            ((slot as u64) << 32) | i as u64,
                        )?
                    };
                }
                ring.submit()?;
                self.stats.submissions += 1;
            }
            _ => {
                let mut buf = self.slots[slot]
                    .buf
                    .take()
                    .ok_or_else(|| invalid("slot buffer missing"))?;
                let file = Arc::clone(&self.file);
                let offs = offsets.to_vec();
                self.slots[slot].thread = Some(std::thread::spawn(move || {
                    for (i, o) in offs.iter().enumerate() {
                        read_at(&file, &mut buf.as_mut_slice()[i * cell..(i + 1) * cell], *o)
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(buf)
                }));
                self.stats.submissions += 1;
            }
        }
        self.slots[slot].state = SlotState::Loading {
            cells: offsets.len(),
            outstanding: offsets.len(),
            failed: None,
        };
        Ok(())
    }

    /// Waits for `slot`'s reads and returns its bytes (`cells * cell_bytes`).
    pub fn finish_load(&mut self, slot: usize) -> Result<&[u8]> {
        if slot > 1 {
            return Err(invalid("slot must be 0 or 1"));
        }
        match self.slots[slot].state {
            SlotState::Ready { .. } => return self.ready(slot),
            SlotState::Idle => return Err(invalid("slot has no load")),
            SlotState::Loading { .. } => {}
        }
        self.stats.waits += 1;
        match self.backend {
            #[cfg(target_os = "linux")]
            Backend::IoUring => self.reap_uring(Some(slot))?,
            #[cfg(windows)]
            Backend::IoRing => self.reap_ioring(Some(slot))?,
            _ => {
                let h = self.slots[slot]
                    .thread
                    .take()
                    .ok_or_else(|| invalid("reader thread missing"))?;
                let res = h.join().map_err(|_| invalid("reader thread panicked"))?;
                match res {
                    Ok(buf) => {
                        self.slots[slot].buf = Some(buf);
                        if let SlotState::Loading { outstanding, .. } = &mut self.slots[slot].state
                        {
                            *outstanding = 0;
                        }
                    }
                    Err(e) => {
                        // The buffer is lost with the failed thread; allocate a fresh zeroed one.
                        self.slots[slot].buf = Some(AlignedBuf::new(self.slot_bytes())?);
                        self.slots[slot].state = SlotState::Idle;
                        return Err(invalid(format!("read failed: {e}")));
                    }
                }
            }
        }
        let SlotState::Loading { cells, failed, .. } =
            std::mem::replace(&mut self.slots[slot].state, SlotState::Idle)
        else {
            return Err(invalid("slot state changed"));
        };
        if let Some(e) = failed {
            return Err(invalid(format!("read failed: {e}")));
        }
        self.stats.cells_read += cells as u64;
        self.slots[slot].state = SlotState::Ready { cells };
        self.ready(slot)
    }

    /// The bytes of a slot whose load finished.
    pub fn ready(&self, slot: usize) -> Result<&[u8]> {
        match (
            &self
                .slots
                .get(slot)
                .ok_or_else(|| invalid("slot must be 0 or 1"))?
                .state,
            &self.slots[slot].buf,
        ) {
            (SlotState::Ready { cells }, Some(b)) => Ok(&b.as_slice()[..cells * self.cell]),
            _ => Err(invalid("slot not ready")),
        }
    }

    #[cfg(target_os = "linux")]
    fn reap_uring(&mut self, until_slot: Option<usize>) -> Result<()> {
        let cell = self.cell;
        let ring = self.ring.as_mut().ok_or_else(|| invalid("ring missing"))?;
        loop {
            let done = |s: &Slot| !matches!(s.state, SlotState::Loading { outstanding, .. } if outstanding > 0);
            let finished = match until_slot {
                Some(s) => done(&self.slots[s]),
                None => self.slots.iter().all(done),
            };
            if finished {
                return Ok(());
            }
            ring.submit_and_wait(1).map_err(|e| SysError::Os {
                op: "io_uring_enter(wait)",
                source: e,
            })?;
            let cqes: Vec<(u64, i32)> = ring
                .completion()
                .map(|c| (c.user_data(), c.result()))
                .collect();
            for (ud, res) in cqes {
                let s = (ud >> 32) as usize;
                if let Some(SlotState::Loading {
                    outstanding,
                    failed,
                    ..
                }) = self.slots.get_mut(s).map(|x| &mut x.state)
                {
                    *outstanding = outstanding.saturating_sub(1);
                    // SECURITY: a short or failed read marks the whole slot failed (no partial weights).
                    if res != cell as i32 && failed.is_none() {
                        *failed = Some(if res < 0 {
                            std::io::Error::from_raw_os_error(-res).to_string()
                        } else {
                            format!("short read {res}")
                        });
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    fn reap_ioring(&mut self, until_slot: Option<usize>) -> Result<()> {
        let cell = self.cell;
        let ring = self
            .ioring
            .as_mut()
            .ok_or_else(|| invalid("ioring missing"))?;
        loop {
            let done = |s: &Slot| !matches!(s.state, SlotState::Loading { outstanding, .. } if outstanding > 0);
            let finished = match until_slot {
                Some(s) => done(&self.slots[s]),
                None => self.slots.iter().all(done),
            };
            if finished {
                return Ok(());
            }
            for (ud, ok, bytes) in ring.wait_completions()? {
                let s = (ud >> 32) as usize;
                if let Some(SlotState::Loading {
                    outstanding,
                    failed,
                    ..
                }) = self.slots.get_mut(s).map(|x| &mut x.state)
                {
                    *outstanding = outstanding.saturating_sub(1);
                    if (!ok || bytes != cell as u32) && failed.is_none() {
                        *failed = Some(format!("IoRing read failed ({bytes} bytes)"));
                    }
                }
            }
        }
    }
}

impl Drop for RingArena {
    fn drop(&mut self) {
        // SECURITY: never free a buffer the kernel may still write into (CWE-416).
        #[cfg(target_os = "linux")]
        if self.ring.is_some() {
            let _ = self.reap_uring(None);
        }
        #[cfg(windows)]
        if self.ioring.is_some() {
            let _ = self.reap_ioring(None);
        }
        for s in &mut self.slots {
            if let Some(h) = s.thread.take() {
                let _ = h.join();
            }
        }
    }
}

fn read_at(file: &File, dst: &mut [u8], off: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(dst, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < dst.len() {
            let n = file.seek_read(&mut dst[done..], off + done as u64)?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod win {
    //! Minimal safe wrapper over the Windows 11 IoRing API (ioringapi.h).
    use crate::{invalid, Result, SysError};
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::*;

    pub struct IoRing {
        h: HIORING,
    }

    impl IoRing {
        pub fn new(entries: u32) -> Result<Self> {
            let mut h: HIORING = std::ptr::null_mut();
            let flags = IORING_CREATE_FLAGS {
                Required: IORING_CREATE_REQUIRED_FLAGS_NONE,
                Advisory: IORING_CREATE_ADVISORY_FLAGS_NONE,
            };
            // SAFETY: out-pointer is a valid local.
            let hr = unsafe {
                CreateIoRing(
                    IORING_VERSION_3,
                    flags,
                    entries.max(8),
                    entries.max(8) * 2,
                    &mut h,
                )
            };
            if hr < 0 {
                return Err(SysError::Os {
                    op: "CreateIoRing",
                    source: std::io::Error::from_raw_os_error(hr),
                });
            }
            Ok(Self { h })
        }

        /// # Safety
        /// `dst..dst+len` must stay valid and unaliased until the completion is popped.
        pub unsafe fn build_read(
            &mut self,
            file: &File,
            dst: *mut u8,
            len: u32,
            off: u64,
            user: u64,
        ) -> Result<()> {
            let fref = IORING_HANDLE_REF {
                Kind: IORING_REF_RAW,
                Handle: IORING_HANDLE_REF_0 {
                    Handle: file.as_raw_handle() as _,
                },
            };
            let bref = IORING_BUFFER_REF {
                Kind: IORING_REF_RAW,
                Buffer: IORING_BUFFER_REF_0 {
                    Address: dst.cast(),
                },
            };
            // SAFETY: refs describe a live handle and buffer per the caller's contract.
            let hr = unsafe {
                BuildIoRingReadFile(
                    self.h,
                    fref,
                    bref,
                    len,
                    off,
                    user as usize,
                    IOSQE_FLAGS_NONE,
                )
            };
            if hr < 0 {
                return Err(invalid(format!("BuildIoRingReadFile failed {hr:#x}")));
            }
            Ok(())
        }

        pub fn submit(&mut self) -> Result<()> {
            let mut submitted = 0u32;
            // SAFETY: valid ring handle; zero wait.
            let hr = unsafe { SubmitIoRing(self.h, 0, 0, &mut submitted) };
            if hr < 0 {
                return Err(invalid(format!("SubmitIoRing failed {hr:#x}")));
            }
            Ok(())
        }

        /// Waits for at least one completion and pops all available ones as (user_data, ok, bytes).
        pub fn wait_completions(&mut self) -> Result<Vec<(u64, bool, u32)>> {
            let mut submitted = 0u32;
            // SAFETY: valid ring handle; waits for one op, 5 s cap so a stuck device cannot hang forever.
            let hr = unsafe { SubmitIoRing(self.h, 1, 5000, &mut submitted) };
            if hr < 0 {
                return Err(invalid(format!("SubmitIoRing(wait) failed {hr:#x}")));
            }
            let mut out = Vec::new();
            loop {
                // SAFETY: zero-initialised POD out-parameter.
                let mut cqe: IORING_CQE = unsafe { std::mem::zeroed() };
                // SAFETY: valid ring handle and out-pointer.
                let hr = unsafe { PopIoRingCompletion(self.h, &mut cqe) };
                if hr != 0 {
                    break; // S_FALSE (1): queue empty.
                }
                out.push((
                    cqe.UserData as u64,
                    cqe.ResultCode >= 0,
                    cqe.Information as u32,
                ));
            }
            Ok(out)
        }
    }

    impl Drop for IoRing {
        fn drop(&mut self) {
            // SAFETY: handle from CreateIoRing, closed once.
            unsafe { CloseIoRing(self.h) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn double_buffer_round_trip_on_every_available_backend() {
        let dir = std::env::temp_dir().join(format!("nexus_fm_sys_arena_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("w.bin");
        let data: Vec<u8> = (0..32 * PAGE).map(|i| (i * 31 / 7) as u8).collect();
        std::fs::File::create(&p).unwrap().write_all(&data).unwrap();
        for prefer in [Backend::IoUring, Backend::Thread] {
            let mut a = RingArena::new(&p, PAGE, 4, prefer).unwrap();
            a.begin_load(0, &[0, 5 * PAGE as u64]).unwrap();
            a.begin_load(1, &[31 * PAGE as u64]).unwrap();
            assert!(a.begin_load(0, &[0]).is_err(), "loading slot refused");
            let s1 = a.finish_load(1).unwrap().to_vec();
            assert_eq!(s1, &data[31 * PAGE..]);
            let s0 = a.finish_load(0).unwrap();
            assert_eq!(&s0[..PAGE], &data[..PAGE]);
            assert_eq!(&s0[PAGE..], &data[5 * PAGE..6 * PAGE]);
            assert!(a.begin_load(0, &[32 * PAGE as u64]).is_err());
        }
    }
}
