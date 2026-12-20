// =============================================================================
// File: crates/nexus-fm-sys/src/ipc_ring.rs
// @security NIST SP 800-53 AC-3 / AC-6 / SC-4 / SI-7 / SI-10, CWE-20 / CWE-276 / CWE-362 / CWE-367 / CWE-400 / CWE-787
// Purpose: CAP-435 "Memory-Mapped Ring-Buffer IPC Between nexus-proxy, nexus-runtime and mcp-gateway".
//   - [`Ring`]: a single-producer / single-consumer ring of fixed-size slots in a file-backed shared
//     mapping (POSIX only). The producer writes payload, length and CRC-32, then publishes the slot by a
//     Release store of its sequence number; the consumer Acquire-loads it. No lock, no syscall, no copy
//     beyond the one into/out of the slot.
//   - [`RingClient`] / [`RingServer`]: request/response over two rings per client, discovered in a
//     directory. A peer WITHOUT mmap (the Node.js mcp-gateway) speaks the same layout with
//     pread/pwrite on the same file (the page cache is the shared memory): per-slot commit sequence +
//     CRC-32 make that safe. See `packages/mcp-gateway/src/ipc/ring.ts`.
// Layout (little endian): header 64 B = magic "NXRING01"(8) slots u32 slot_size u32 head u64 tail u64 ..;
//   slot i at 64 + i*slot_size = seq u64 (pos+1 once committed) | len u32 | crc32 u32 | payload.
// Security: the ring directory must be a real directory owned by the caller with mode 0700 and ring files
//   are created O_EXCL|O_NOFOLLOW with mode 0600, so another user cannot attach (CWE-276, CWE-59). The
//   header is validated before mapping (size, slot count 2..=4096, slot size 64..=1 MiB, CWE-20/400);
//   every message is length-bounded and CRC-checked before it is handed out (a torn or forged slot is
//   dropped and counted, never returned: fail closed, CWE-345); a producer never overwrites a slot the
//   consumer has not released (no overrun, CWE-787). Spinning is bounded (about 100 us hot, then sleeps).
// Limits: SPSC per file; one client = two files. Messages larger than a slot are refused (the caller falls
//   back to HTTP). Windows is not implemented here (named pipes remain the transport there): a PC check.
// Dependencies: libc (already pinned for shm.rs).
// =============================================================================

use crate::{invalid, os, Result};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Header size in bytes.
pub const HEADER: usize = 64;
/// Slot header (seq + len + crc) in bytes.
pub const SLOT_HEADER: usize = 16;
/// Largest slot (1 MiB) and slot count (4096): bounds the mapping (CWE-400).
pub const MAX_SLOT: usize = 1 << 20;
pub const MAX_SLOTS: u32 = 4096;
const MAGIC: &[u8; 8] = b"NXRING01";

/// CRC-32 (IEEE 802.3, the same polynomial as zlib's `crc32`, so Node's `zlib.crc32` matches).
pub fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    !data.iter().fold(!0u32, |c, b| {
        t[((c ^ *b as u32) & 0xFF) as usize] ^ (c >> 8)
    })
}

/// What a ring operation can report besides OS errors.
#[derive(Debug, PartialEq, Eq)]
pub enum RingEvent {
    /// A message was returned / sent.
    Ok,
    /// The ring is full (producer) or empty (consumer).
    WouldBlock,
}

/// One end of a ring file mapped shared.
pub struct Ring {
    base: *mut u8,
    map_len: usize,
    slots: u32,
    slot_size: usize,
    /// Next position to write (producer) or read (consumer), counted from 0.
    pos: u64,
    producer: bool,
    /// Slots dropped because CRC or length was wrong (consumer).
    dropped: u64,
    _file: File,
}

// SAFETY: the mapping is owned by this value; all shared access goes through atomics.
unsafe impl Send for Ring {}

fn dir_ok(dir: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(dir).map_err(|e| crate::SysError::Os {
        op: "stat ring dir",
        source: e,
    })?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !m.file_type().is_dir() || m.uid() != euid || m.mode() & 0o077 != 0 {
        return Err(invalid(
            "ring directory must be a real directory owned by the caller with mode 0700",
        ));
    }
    Ok(())
}

/// Creates (or re-checks) a private ring directory: mode 0700, owned by the caller.
pub fn make_ring_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
    {
        Ok(()) => {}
        Err(e) => {
            return Err(crate::SysError::Os {
                op: "create ring dir",
                source: e,
            })
        }
    }
    dir_ok(dir)
}

impl Ring {
    fn map(file: File, slots: u32, slot_size: usize, producer: bool) -> Result<Self> {
        let map_len = HEADER + slots as usize * slot_size;
        // SAFETY: valid fd, length matches the file size checked/set by the caller; MAP_SHARED so the
        // other process (and pread/pwrite peers) see every store.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(os("mmap ring"));
        }
        Ok(Self {
            base: p as *mut u8,
            map_len,
            slots,
            slot_size,
            pos: 0,
            producer,
            dropped: 0,
            _file: file,
        })
    }

    /// Creates a new ring file (O_EXCL, mode 0600) and returns the PRODUCER end when `producer`, else the
    /// consumer end. `slot_size` includes the 16-byte slot header.
    pub fn create(path: &Path, slots: u32, slot_size: usize, producer: bool) -> Result<Self> {
        if !(2..=MAX_SLOTS).contains(&slots)
            || !(64..=MAX_SLOT).contains(&slot_size)
            || !slot_size.is_multiple_of(8)
        {
            return Err(invalid(
                "ring: slots 2..=4096, slot size 64..=1 MiB and a multiple of 8",
            ));
        }
        if let Some(d) = path.parent() {
            dir_ok(d)?;
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| crate::SysError::Os {
                op: "create ring file",
                source: e,
            })?;
        f.set_len((HEADER + slots as usize * slot_size) as u64)
            .map_err(|e| crate::SysError::Os {
                op: "size ring file",
                source: e,
            })?;
        let r = Self::map(f, slots, slot_size, producer)?;
        // SAFETY: header bytes lie inside the fresh mapping.
        unsafe {
            std::ptr::copy_nonoverlapping(MAGIC.as_ptr(), r.base, 8);
            std::ptr::write(r.base.add(8) as *mut u32, slots.to_le());
            std::ptr::write(r.base.add(12) as *mut u32, (slot_size as u32).to_le());
        }
        Ok(r)
    }

    /// Opens an existing ring file (checks owner, mode, magic, geometry and file size first).
    pub fn open(path: &Path, producer: bool) -> Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| crate::SysError::Os {
                op: "open ring file",
                source: e,
            })?;
        let m = f.metadata().map_err(|e| crate::SysError::Os {
            op: "stat ring file",
            source: e,
        })?;
        // SAFETY: geteuid has no preconditions.
        if m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o077 != 0
            || !m.file_type().is_file()
        {
            return Err(invalid(
                "ring file must be a regular file owned by the caller with mode 0600",
            ));
        }
        let mut h = [0u8; HEADER];
        std::os::unix::fs::FileExt::read_exact_at(&f, &mut h, 0).map_err(|e| {
            crate::SysError::Os {
                op: "read ring header",
                source: e,
            }
        })?;
        let slots = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let slot_size = u32::from_le_bytes([h[12], h[13], h[14], h[15]]) as usize;
        if &h[..8] != MAGIC
            || !(2..=MAX_SLOTS).contains(&slots)
            || !(64..=MAX_SLOT).contains(&slot_size)
            || !slot_size.is_multiple_of(8)
            || m.len() != (HEADER + slots as usize * slot_size) as u64
        {
            return Err(invalid("ring header or size is not valid"));
        }
        Self::map(f, slots, slot_size, producer)
    }

    /// Largest payload one message may carry.
    pub fn max_payload(&self) -> usize {
        self.slot_size - SLOT_HEADER
    }
    /// Messages dropped by the consumer because of a CRC/length failure.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn head(&self) -> &AtomicU64 {
        // SAFETY: offset 16 of the mapping, 8-aligned (page-aligned base).
        unsafe { &*(self.base.add(16) as *const AtomicU64) }
    }
    fn tail(&self) -> &AtomicU64 {
        // SAFETY: offset 24 of the mapping, 8-aligned.
        unsafe { &*(self.base.add(24) as *const AtomicU64) }
    }
    fn slot(&self, pos: u64) -> *mut u8 {
        // SAFETY: index reduced modulo the slot count, inside the mapping.
        unsafe {
            self.base
                .add(HEADER + (pos % self.slots as u64) as usize * self.slot_size)
        }
    }

    /// Producer: queues one message. `WouldBlock` when every slot is unconsumed.
    pub fn push(&mut self, payload: &[u8]) -> Result<RingEvent> {
        if !self.producer {
            return Err(invalid("push on a consumer ring"));
        }
        if payload.len() > self.max_payload() {
            return Err(invalid("message larger than a ring slot"));
        }
        // SECURITY: never overwrite a slot the consumer has not released (CWE-787).
        if self.pos.saturating_sub(self.tail().load(Ordering::Acquire)) >= self.slots as u64 {
            return Ok(RingEvent::WouldBlock);
        }
        let s = self.slot(self.pos);
        // SAFETY: s points at a slot inside the mapping; payload.len() <= slot_size - 16.
        unsafe {
            std::ptr::write(s.add(8) as *mut u32, (payload.len() as u32).to_le());
            std::ptr::write(s.add(12) as *mut u32, crc32(payload).to_le());
            std::ptr::copy_nonoverlapping(payload.as_ptr(), s.add(SLOT_HEADER), payload.len());
            // Publish: everything above is visible to a consumer that Acquire-loads this value.
            (&*(s as *const AtomicU64)).store(self.pos + 1, Ordering::Release);
        }
        self.pos += 1;
        self.head().store(self.pos, Ordering::Release);
        Ok(RingEvent::Ok)
    }

    /// Consumer: takes the next message, if one is committed. A slot whose length or CRC is wrong is
    /// dropped (counted) and the next one is tried.
    pub fn pop(&mut self) -> Result<Option<Vec<u8>>> {
        if self.producer {
            return Err(invalid("pop on a producer ring"));
        }
        loop {
            let s = self.slot(self.pos);
            // SAFETY: slot inside the mapping; seq is 8-aligned.
            let seq = unsafe { (&*(s as *const AtomicU64)).load(Ordering::Acquire) };
            if seq != self.pos + 1 {
                return Ok(None);
            }
            // SAFETY: reads stay inside the slot; length is bounded before slicing.
            let (len, crc) = unsafe {
                (
                    u32::from_le(std::ptr::read(s.add(8) as *const u32)) as usize,
                    u32::from_le(std::ptr::read(s.add(12) as *const u32)),
                )
            };
            let good = len <= self.max_payload() && {
                // SAFETY: len <= slot payload size.
                let p = unsafe { std::slice::from_raw_parts(s.add(SLOT_HEADER), len) };
                crc32(p) == crc
            };
            let out = good
                .then(|| unsafe { std::slice::from_raw_parts(s.add(SLOT_HEADER), len) }.to_vec());
            self.pos += 1;
            // Release the slot to the producer only after the copy above.
            self.tail().store(self.pos, Ordering::Release);
            match out {
                Some(v) => return Ok(Some(v)),
                None => self.dropped += 1, // SECURITY: a torn or forged slot is never returned (CWE-345)
            }
        }
    }

    /// Pushes, waiting up to `timeout` for a free slot.
    pub fn push_wait(&mut self, payload: &[u8], timeout: Duration) -> Result<bool> {
        let t0 = Instant::now();
        let mut idle = Backoff::new();
        loop {
            if self.push(payload)? == RingEvent::Ok {
                return Ok(true);
            }
            if t0.elapsed() >= timeout {
                return Ok(false);
            }
            idle.wait();
        }
    }

    /// Pops, waiting up to `timeout`; `None` on timeout.
    pub fn pop_wait(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        let t0 = Instant::now();
        let mut idle = Backoff::new();
        loop {
            if let Some(m) = self.pop()? {
                return Ok(Some(m));
            }
            if t0.elapsed() >= timeout {
                return Ok(None);
            }
            idle.wait();
        }
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: base/map_len are exactly what mmap returned.
        unsafe { libc::munmap(self.base as *mut libc::c_void, self.map_len) };
    }
}

/// Hot spin for about 100 us, then yield, then short sleeps: sub-50 us when busy, no burn when idle.
struct Backoff {
    started: Instant,
    n: u32,
}
impl Backoff {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            n: 0,
        }
    }
    fn wait(&mut self) {
        self.n += 1;
        let e = self.started.elapsed();
        if e < Duration::from_micros(100) {
            std::hint::spin_loop();
        } else if e < Duration::from_micros(500) {
            std::thread::yield_now();
        } else {
            std::thread::sleep(Duration::from_micros(if e < Duration::from_millis(20) {
                100
            } else {
                1000
            }));
        }
    }
}

// -----------------------------------------------------------------------------
// Request / response over rings
// -----------------------------------------------------------------------------

/// Default geometry: 64 slots of 64 KiB (4 MiB per ring file).
pub const DEFAULT_SLOTS: u32 = 64;
pub const DEFAULT_SLOT: usize = 64 * 1024;

fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A client: creates its own request/response ring pair in the server's directory.
pub struct RingClient {
    req: Ring,
    resp: Ring,
    paths: [PathBuf; 2],
}

impl RingClient {
    /// Connects as `id` (`[a-z0-9-]`, 1..=48). The response ring is created first, the request ring last:
    /// the server attaches when it sees the request file.
    pub fn connect(dir: &Path, id: &str) -> Result<Self> {
        if !valid_client_id(id) {
            return Err(invalid("client id must be 1..=48 chars of [a-z0-9-]"));
        }
        dir_ok(dir)?;
        let (rp, qp) = (
            dir.join(format!("{id}.resp")),
            dir.join(format!("{id}.req")),
        );
        let resp = Ring::create(&rp, DEFAULT_SLOTS, DEFAULT_SLOT, false)?;
        let req = Ring::create(&qp, DEFAULT_SLOTS, DEFAULT_SLOT, true)?;
        Ok(Self {
            req,
            resp,
            paths: [rp, qp],
        })
    }

    /// Sends one message and waits for the answer. `None` on timeout (server absent or slow).
    pub fn call(&mut self, msg: &[u8], timeout: Duration) -> Result<Option<Vec<u8>>> {
        if !self.req.push_wait(msg, timeout)? {
            return Ok(None);
        }
        self.resp.pop_wait(timeout)
    }
}

impl Drop for RingClient {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A server: watches a directory for client ring pairs and answers each message with `handler`.
pub struct RingServer {
    stop: Arc<AtomicBool>,
    scanner: Option<std::thread::JoinHandle<()>>,
    served: Arc<AtomicU64>,
}

impl RingServer {
    /// Creates the private directory and starts the discovery thread; one thread per attached client.
    pub fn start(dir: &Path, handler: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>) -> Result<Self> {
        make_ring_dir(dir)?;
        let (stop, served) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        let (d, st, sv) = (dir.to_path_buf(), stop.clone(), served.clone());
        let scanner = std::thread::Builder::new()
            .name("nexus-ring-scan".into())
            .spawn(move || {
                let mut attached: std::collections::BTreeSet<String> = Default::default();
                while !st.load(Ordering::Relaxed) {
                    if let Ok(rd) = std::fs::read_dir(&d) {
                        for e in rd.flatten() {
                            let name = e.file_name().to_string_lossy().to_string();
                            let Some(id) = name.strip_suffix(".req") else {
                                continue;
                            };
                            if !valid_client_id(id) || attached.contains(id) {
                                continue;
                            }
                            let (qp, rp) =
                                (d.join(format!("{id}.req")), d.join(format!("{id}.resp")));
                            // SECURITY: a malformed or foreign file is skipped, never mapped (CWE-20, CWE-59).
                            let (Ok(req), Ok(resp)) =
                                (Ring::open(&qp, false), Ring::open(&rp, true))
                            else {
                                continue;
                            };
                            attached.insert(id.to_string());
                            let (h, st2, sv2, qp2) =
                                (handler.clone(), st.clone(), sv.clone(), qp.clone());
                            let _ = std::thread::Builder::new()
                                .name(format!("nexus-ring-{id}"))
                                .spawn(move || serve_one(req, resp, qp2, h, st2, sv2));
                        }
                        // Forget clients whose files are gone so an id can be reused.
                        attached.retain(|id| d.join(format!("{id}.req")).exists());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
        Ok(Self {
            stop,
            scanner: scanner.ok(),
            served,
        })
    }
    /// Requests answered so far.
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::Relaxed)
    }
}

fn serve_one(
    mut req: Ring,
    mut resp: Ring,
    path: PathBuf,
    handler: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>,
    stop: Arc<AtomicBool>,
    served: Arc<AtomicU64>,
) {
    let mut idle = Backoff::new();
    let mut last_check = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match req.pop() {
            Ok(Some(m)) => {
                idle = Backoff::new();
                let mut out = handler(&m);
                // A reply larger than a slot becomes a small error instead of being cut (fail closed).
                if out.len() > resp.max_payload() {
                    out = br#"{"status":502,"error":"reply larger than a ring slot"}"#.to_vec();
                }
                let _ = resp.push_wait(&out, Duration::from_secs(5));
                served.fetch_add(1, Ordering::Relaxed);
            }
            Ok(None) => {
                idle.wait();
                if last_check.elapsed() > Duration::from_millis(200) {
                    last_check = Instant::now();
                    if !path.exists() {
                        return; // client left
                    }
                }
            }
            Err(_) => return,
        }
    }
}

impl Drop for RingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.scanner.take() {
            let _ = h.join();
        }
    }
}
