// ordered_reader.rs — DRV-6: one ordered reader for memory-mapped models larger than RAM (opt-in).
// Security references in this file: CWE-125, CWE-416, CWE-825, CWE-400, NIST SP 800-53 SC, CWE-20, CWE-190 (cited in the comments below).
//
//
// Purpose
//   Models larger than RAM run from a memory map: every weight a matvec touches that is not resident is a page fault,
//   and the drive sees small, scattered reads. The older NRT-4 prefetch (`NEXUS_EXPERT_PREFETCH`) touched the same
//   pages from 32 threads at once; on the owner's PC (DeepSeek 671B, 2026-12-01) that competed with the demand faults
//   and was slower (472 s vs 346 s to the first token). This module is the replacement the storage plan asks for
//   (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, DRV-6): a SINGLE background reader that walks the weights the
//   engine will need next in ascending file order, so the drive sees one steady sequential stream that stays ahead
//   of the compute instead of fighting it.
//
//   The engine submits jobs (lists of byte ranges inside its own mapping): the next layer's non-expert weights while
//   the current layer runs, and the chosen experts of a layer before they are multiplied. Ranges are sorted by
//   address (the mapping is the file, so address order is file order) and adjacent ranges merged
//   ([`plan_ranges`]). The reader pages each range in by touching one byte per 4 KiB page; before it does, it tells the
//   operating system about the piece, so that the kernel can queue the read in one request (Linux
//   `madvise(MADV_WILLNEED)`, Windows `PrefetchVirtualMemory`).
//
//   BML-13 (docs/features/prompt-blocks.md): on Linux the reader starts by itself for a model larger than half the
//   memory. A long prompt of such a model needs nearly every weight of each layer, so the engine then hands over the
//   whole next layer. Measured with DeepSeek-V2-Lite (10.4 GB) and 6 GB of memory: a prompt of 289 tokens in 16.6 s
//   against 22.6 s, writing with 1.54 against 1.26 tokens per second. When the same model fits in memory, reading ahead
//   brings nothing and costs 8 % of the writing speed. So a reader that started by itself rests while nothing comes from
//   the disk ([`Rest`]).
//
// Inputs / outputs / trust boundaries
//   Input: byte ranges the engine took from `NexusFile::tensor_bytes`, which bounds-checks each tensor against the
//   mapping (CWE-125). Output: nothing but resident pages and counters ([`ReaderStats`]). No file is opened or
//   written, no data leaves the process. Results of the computation are unchanged (reads only).
//
// Security controls
//   - CWE-416 / CWE-825: the reader thread only holds addresses, never references. The owner (the engine) MUST call
//     [`OrderedReader::shutdown`] (it does, in `Drop for NexusEngine`) before the mapping is unmapped; `shutdown`
//     joins the thread, and `Drop for OrderedReader` does the same as a second line of defence.
//   - CWE-400: bounded queue ([`QUEUE_DEPTH`] jobs, extra jobs are dropped and counted, never block compute), bounded
//     job size ([`MAX_RANGES_PER_JOB`]), stale jobs skipped, optional read-rate cap (`NEXUS_ORDERED_READER_MAX_MIBS`).
//   - Fail safe: any failure to start leaves the engine on plain demand paging, and so does any value of
//     `NEXUS_ORDERED_READER` that is not on its list. Errors of the hints are ignored (they are advice only).
//   - NIST SP 800-53 SC-5 (resource availability): one reader per engine, so a model cannot flood the drive queue.
//
// Dependencies: std only, plus `libc` for `madvise` and `getrusage` on Linux and `windows-sys` for
//   `PrefetchVirtualMemory` on Windows (both already dependencies of this crate).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Jobs that may wait for the reader. Two keeps the reader at most about one layer ahead plus one expert set, so the
/// look-ahead cannot evict pages the current layer still needs on a machine with little free RAM.
pub const QUEUE_DEPTH: usize = 2;
/// Upper bound on ranges in one job after merging (CWE-400). A layer of a 671B MoE has a few dozen tensors.
pub const MAX_RANGES_PER_JOB: usize = 4096;
/// Size of one read step: the reader checks for shutdown and staleness and applies the rate cap between pieces.
pub const PIECE_BYTES: usize = 4 << 20;
/// A job submitted this many jobs before the newest one is stale (the compute has moved past it) and is skipped.
pub const STALE_AFTER: u64 = 4;
/// Jobs in a row that found every page in memory, after which the reader rests ([`Rest`]). A model with 26 layers has
/// about two jobs per layer and token, so this is one or two tokens.
pub const QUIET_JOBS: u32 = 64;
/// A resting reader still does one job in this many, to notice when weights come from the disk again.
pub const PROBE_EVERY: u32 = 16;
/// Page stride used to touch memory. 4 KiB is the smallest page on every supported OS; touching more often than the
/// real page size only costs a few extra loads.
const PAGE: usize = 4096;

/// Counters of what the reader did, for `/v1/nexus` diagnostics and the CLI. All monotonic.
#[derive(Debug, Default)]
pub struct ReaderStats {
    /// Jobs accepted into the queue.
    pub jobs_submitted: AtomicU64,
    /// Jobs refused because the queue was full (compute never waits for the reader).
    pub jobs_dropped_full: AtomicU64,
    /// Jobs skipped because they were stale by the time the reader reached them.
    pub jobs_stale: AtomicU64,
    /// Jobs that were not even prepared because the reader rested.
    pub jobs_rested: AtomicU64,
    /// Jobs read to the end.
    pub jobs_done: AtomicU64,
    /// Bytes paged in (touched) by the reader.
    pub bytes_read: AtomicU64,
    /// Total time the reader spent reading, in microseconds.
    pub busy_us: AtomicU64,
    /// Total time the reader slept to respect the rate cap, in microseconds.
    pub paced_us: AtomicU64,
}

/// A plain copy of [`ReaderStats`] for reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReaderSnapshot {
    pub jobs_submitted: u64,
    pub jobs_dropped_full: u64,
    pub jobs_stale: u64,
    pub jobs_rested: u64,
    pub jobs_done: u64,
    pub bytes_read: u64,
    pub busy_us: u64,
    pub paced_us: u64,
}

impl ReaderStats {
    /// Reads every counter once.
    pub fn snapshot(&self) -> ReaderSnapshot {
        ReaderSnapshot {
            jobs_submitted: self.jobs_submitted.load(Ordering::Relaxed),
            jobs_dropped_full: self.jobs_dropped_full.load(Ordering::Relaxed),
            jobs_stale: self.jobs_stale.load(Ordering::Relaxed),
            jobs_rested: self.jobs_rested.load(Ordering::Relaxed),
            jobs_done: self.jobs_done.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            busy_us: self.busy_us.load(Ordering::Relaxed),
            paced_us: self.paced_us.load(Ordering::Relaxed),
        }
    }
}

/// Settings of the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderConfig {
    /// Read-rate cap in MiB/s; `0` = no cap. Leaves room for the demand faults of the running layer.
    pub max_mib_s: u64,
    /// Whether the reader rests while every weight is in memory ([`Rest`]). A person who switched the reader on wants it
    /// always, so only a reader that started by itself rests.
    pub may_rest: bool,
}

impl ReaderConfig {
    /// Reads `NEXUS_ORDERED_READER` / `NEXUS_ORDERED_READER_MAX_MIBS`. `1`, `on` or `true` turns the reader on. Without
    /// the switch, `automatic` decides (a model larger than half the memory, on a system where the reader was measured
    /// faster). Any other value means off (`None`).
    ///
    /// # Security
    /// Allow-list parse: anything else means off; the rate cap is a bounded integer (values above 1,000,000 MiB/s
    /// are clamped, garbage means no cap). CWE-20.
    pub fn from_env(automatic: bool) -> Option<Self> {
        Self::parse(
            std::env::var("NEXUS_ORDERED_READER").ok().as_deref(),
            std::env::var("NEXUS_ORDERED_READER_MAX_MIBS")
                .ok()
                .as_deref(),
            automatic,
        )
    }

    /// Pure form of [`Self::from_env`] for tests.
    pub fn parse(switch: Option<&str>, max_mib_s: Option<&str>, automatic: bool) -> Option<Self> {
        let on = switch.map_or(automatic, |v| matches!(v.trim(), "1" | "on" | "true"));
        if !on {
            return None;
        }
        let max_mib_s = max_mib_s
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
            .min(1_000_000);
        Some(Self {
            max_mib_s,
            may_rest: switch.is_none(),
        })
    }
}

/// Decides when the reader rests.
///
/// Reading ahead costs processor time, and it brings nothing while the system still holds the whole model in memory. After
/// [`QUIET_JOBS`] jobs in a row without any reading from the disk, only one job in [`PROBE_EVERY`] is still done. The first
/// of them that reads from the disk wakes the reader.
#[derive(Debug, Default)]
struct Rest {
    /// Jobs in a row that found everything in memory, up to [`QUIET_JOBS`].
    quiet: AtomicU32,
    /// Jobs offered while resting. Chooses the ones that are still done.
    offered: AtomicU32,
}

impl Rest {
    /// Whether the next job is worth preparing.
    fn wants_job(&self) -> bool {
        self.quiet.load(Ordering::Relaxed) < QUIET_JOBS
            || self
                .offered
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(PROBE_EVERY)
    }

    /// Takes note of one job. Only the reader's thread calls this, so load and store need no lock.
    fn note(&self, from_memory: bool) {
        let quiet = if from_memory {
            self.quiet.load(Ordering::Relaxed) + 1
        } else {
            0
        };
        self.quiet.store(quiet.min(QUIET_JOBS), Ordering::Relaxed);
    }
}

/// How often the calling thread had to wait, and how many blocks it brought from the disk, since it started. The sum grows
/// whenever a page was not there at once: a read from a local disk counts as blocks, and a wait for another thread, a
/// network drive or a file system in user space counts as a voluntary change to another thread. A thread that was only
/// interrupted because the processor is busy counts neither.
///
/// `None` where the system does not say. The reader then never rests.
#[allow(clippy::useless_conversion)] // the fields of `rusage` have 32 bits on some systems
fn waits_and_blocks() -> Option<i64> {
    #[cfg(target_os = "linux")]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SECURITY: the kernel fills exactly this one structure, which lives on our stack for the whole call (CWE-787).
        let failed = unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) };
        if failed != 0 {
            return None;
        }
        // SECURITY: zeroed above, and every bit pattern is a valid value of its integer fields (CWE-908).
        let usage = unsafe { usage.assume_init() };
        Some(i64::from(usage.ru_nvcsw).saturating_add(i64::from(usage.ru_inblock)))
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// One unit of work: address ranges inside the owner's mapping, in the order they will be read.
struct Job {
    seq: u64,
    ranges: Vec<(usize, usize)>,
}

/// Sorts `(address, length)` ranges, drops empty ones, merges overlapping or touching ones, and caps the count at
/// [`MAX_RANGES_PER_JOB`]. Address order equals file order because each range lies inside one file mapping.
///
/// # Security
/// Uses checked addition so a corrupt length cannot wrap (CWE-190); ranges that would overflow are dropped.
pub fn plan_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.retain(|&(a, l)| l > 0 && a.checked_add(l).is_some());
    ranges.sort_unstable_by_key(|&(a, _)| a);
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (a, l) in ranges {
        let end = a + l;
        if let Some(last) = out.last_mut() {
            let last_end = last.0 + last.1;
            if a <= last_end {
                if end > last_end {
                    last.1 = end - last.0;
                }
                continue;
            }
        }
        out.push((a, l));
    }
    out.truncate(MAX_RANGES_PER_JOB);
    out
}

/// The background reader. Create with [`OrderedReader::start`], feed with [`OrderedReader::submit`], stop with
/// [`OrderedReader::shutdown`] before the memory the ranges point into goes away.
pub struct OrderedReader {
    tx: Option<SyncSender<Job>>,
    handle: Option<std::thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    newest: Arc<AtomicU64>,
    stats: Arc<ReaderStats>,
    /// `None` for a reader that never rests.
    rest: Option<Arc<Rest>>,
}

impl OrderedReader {
    /// Starts the reader thread. Returns `None` when the OS refuses a thread (the engine then just runs on demand
    /// paging, which is correct and the default).
    pub fn start(cfg: ReaderConfig) -> Option<Self> {
        let (tx, rx) = sync_channel::<Job>(QUEUE_DEPTH);
        let stop = Arc::new(AtomicBool::new(false));
        let newest = Arc::new(AtomicU64::new(0));
        let stats = Arc::new(ReaderStats::default());
        let rest = cfg.may_rest.then(Arc::<Rest>::default);
        let (s2, n2, st2, r2) = (stop.clone(), newest.clone(), stats.clone(), rest.clone());
        let handle = std::thread::Builder::new()
            .name("nexus-ordered-reader".into())
            .spawn(move || run(rx, cfg, &s2, &n2, &st2, r2.as_deref()))
            .ok()?;
        Some(Self {
            tx: Some(tx),
            handle: Some(handle),
            stop,
            newest,
            stats,
            rest,
        })
    }

    /// Whether the engine should prepare the next job. Ask once for each job, before the work of collecting its ranges;
    /// `false` only while the reader rests because the whole model is in memory.
    pub fn wants_job(&self) -> bool {
        let wanted = self.rest.as_ref().is_none_or(|rest| rest.wants_job());
        if !wanted {
            self.stats.jobs_rested.fetch_add(1, Ordering::Relaxed);
        }
        wanted
    }

    /// Queues `ranges` (address, length) for reading in file order. Never blocks: when the queue is full the job is
    /// dropped and counted, so the compute never waits for the reader.
    ///
    /// # Safety contract (checked by the owner, not here)
    /// Every range must lie inside memory that stays mapped until [`Self::shutdown`] returns. The engine only passes
    /// slices of its own mapping, and shuts the reader down in its `Drop` before the mapping is released.
    pub fn submit(&self, ranges: Vec<(usize, usize)>) {
        let ranges = plan_ranges(ranges);
        if ranges.is_empty() {
            return;
        }
        let Some(tx) = &self.tx else { return };
        let seq = self.newest.fetch_add(1, Ordering::AcqRel) + 1;
        match tx.try_send(Job { seq, ranges }) {
            Ok(()) => {
                self.stats.jobs_submitted.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.stats.jobs_dropped_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Counters so far.
    pub fn stats(&self) -> ReaderSnapshot {
        self.stats.snapshot()
    }

    /// Stops the reader and waits for its thread. After this returns the reader holds no address any more, so the
    /// owner may release the mapping. Safe to call twice.
    ///
    /// # Security
    /// This join is what makes the raw addresses safe (CWE-416): the thread checks `stop` between 4 MiB pieces, so
    /// the wait is bounded by one piece.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Dropping the sender wakes a reader blocked on an empty queue.
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for OrderedReader {
    fn drop(&mut self) {
        // SECURITY: second line of defence; the engine calls shutdown first (CWE-416).
        self.shutdown();
    }
}

/// Reader thread body: one job at a time, ranges in order, pieces of [`PIECE_BYTES`].
fn run(
    rx: Receiver<Job>,
    cfg: ReaderConfig,
    stop: &AtomicBool,
    newest: &AtomicU64,
    stats: &ReaderStats,
    rest: Option<&Rest>,
) {
    let rate_bytes_s = cfg.max_mib_s.saturating_mul(1 << 20);
    while let Ok(job) = rx.recv() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        if newest.load(Ordering::Acquire).saturating_sub(job.seq) >= STALE_AFTER {
            stats.jobs_stale.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let mut finished = true;
        // Whether all pieces so far were in memory, `None` before the first one. A job that is given up on the way counts
        // with the pieces it did.
        let mut from_memory: Option<bool> = None;
        'job: for &(addr, len) in &job.ranges {
            let mut off = 0usize;
            while off < len {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                if newest.load(Ordering::Acquire).saturating_sub(job.seq) >= STALE_AFTER {
                    stats.jobs_stale.fetch_add(1, Ordering::Relaxed);
                    finished = false;
                    break 'job;
                }
                let n = PIECE_BYTES.min(len - off);
                let before = rest.and_then(|_| waits_and_blocks());
                let t0 = Instant::now();
                touch(addr + off, n);
                let took = t0.elapsed();
                // Looks only at the reading itself, so the pauses of the rate cap below do not count as waiting.
                let was_there = before.is_some() && before == waits_and_blocks();
                from_memory = Some(from_memory.unwrap_or(true) && was_there);
                stats.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
                stats
                    .busy_us
                    .fetch_add(took.as_micros() as u64, Ordering::Relaxed);
                if rate_bytes_s > 0 {
                    // Keep the average at or below the cap: a piece of n bytes may take n / rate seconds.
                    let want = Duration::from_secs_f64(n as f64 / rate_bytes_s as f64);
                    if want > took {
                        let wait = (want - took).min(Duration::from_secs(1));
                        std::thread::sleep(wait);
                        stats
                            .paced_us
                            .fetch_add(wait.as_micros() as u64, Ordering::Relaxed);
                    }
                }
                off += n;
            }
        }
        if let (Some(rest), Some(from_memory)) = (rest, from_memory) {
            rest.note(from_memory);
        }
        if finished {
            stats.jobs_done.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Pages in `[addr, addr + len)` with one load per 4 KiB page, after a hint to the operating system (Linux and Windows)
/// that lets it read the whole piece at once.
fn touch(addr: usize, len: usize) {
    #[cfg(target_os = "linux")]
    {
        // Advice needs a page-aligned start; round down (the extra bytes before `addr` are in the same mapping page).
        let start = addr & !(PAGE - 1);
        let span = len + (addr - start);
        // SECURITY: advice only, never changes contents; errors are ignored (fail safe). The range lies in the
        // owner's live mapping per the `submit` contract.
        unsafe {
            libc::madvise(start as *mut libc::c_void, span, libc::MADV_WILLNEED);
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::{PrefetchVirtualMemory, WIN32_MEMORY_RANGE_ENTRY};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let piece = WIN32_MEMORY_RANGE_ENTRY {
            VirtualAddress: addr as *mut core::ffi::c_void,
            NumberOfBytes: len,
        };
        // SECURITY: advice only, never changes contents; errors are ignored (fail safe). `piece` is the one entry that
        // the call is told about and outlives it (CWE-125), and it lies in the owner's live mapping as above.
        unsafe {
            PrefetchVirtualMemory(GetCurrentProcess(), 1, &piece, 0);
        }
    }
    let mut acc = 0u8;
    let mut k = 0usize;
    while k < len {
        // SECURITY: read-only volatile load inside the owner's live mapping (submit contract, joined on shutdown,
        // CWE-416 / CWE-125). Volatile so the compiler cannot elide the load that triggers the page-in.
        acc ^= unsafe { std::ptr::read_volatile((addr + k) as *const u8) };
        k += PAGE;
    }
    if len > 0 {
        // Touch the last byte too, so a range ending mid-page is fully resident.
        acc ^= unsafe { std::ptr::read_volatile((addr + len - 1) as *const u8) };
    }
    std::hint::black_box(acc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_is_allow_listed_and_the_model_decides_without_it() {
        let on = |max_mib_s| {
            Some(ReaderConfig {
                max_mib_s,
                may_rest: false,
            })
        };
        // Without the switch the model and the system decide (BML-13), and the reader rests when it brings nothing.
        assert_eq!(ReaderConfig::parse(None, None, false), None);
        let by_itself = ReaderConfig {
            max_mib_s: 300,
            may_rest: true,
        };
        assert_eq!(
            ReaderConfig::parse(None, Some("300"), true),
            Some(by_itself)
        );
        for automatic in [false, true] {
            let parse = |switch, max| ReaderConfig::parse(Some(switch), max, automatic);
            // A value that is not on the list turns the reader off, also where it would start by itself.
            assert_eq!(parse("yes", None), None);
            assert_eq!(parse("0", Some("100")), None);
            assert_eq!(parse("on", None), on(0));
            assert_eq!(parse("1", Some("300")), on(300));
            assert_eq!(parse("true", Some("junk")), on(0));
            assert_eq!(parse("true", Some("99999999")), on(1_000_000));
        }
    }

    #[test]
    fn plan_sorts_merges_and_drops_bad_ranges() {
        let got = plan_ranges(vec![
            (300, 50),
            (100, 100),
            (150, 100),
            (0, 0),
            (250, 10),
            (usize::MAX - 2, 10),
        ]);
        // 100..200 and 150..250 merge to 100..250; 250..260 touches it and merges; 300..350 stays apart.
        assert_eq!(got, vec![(100, 160), (300, 50)]);
        let contained = plan_ranges(vec![(10, 100), (20, 5)]);
        assert_eq!(contained, vec![(10, 100)]);
        let many: Vec<(usize, usize)> = (0..10_000).map(|i| (i * 10, 1)).collect();
        assert_eq!(plan_ranges(many).len(), MAX_RANGES_PER_JOB);
    }

    #[test]
    fn the_reader_rests_after_quiet_jobs_and_wakes_at_the_first_read() {
        let rest = Rest::default();
        for _ in 1..QUIET_JOBS {
            assert!(rest.wants_job());
            rest.note(true);
        }
        // One read from the disk starts the count again.
        rest.note(false);
        for _ in 0..QUIET_JOBS {
            assert!(rest.wants_job());
            rest.note(true);
        }
        // Now it rests. More quiet jobs change nothing, and one job in sixteen is still done.
        rest.note(true);
        let done = |n: u32| (0..n).filter(|_| rest.wants_job()).count() as u32;
        assert_eq!(done(4 * PROBE_EVERY), 4);
        rest.note(false);
        assert_eq!(done(100), 100);
    }

    /// Hands the reader `jobs` jobs over `buf`, one after the other. Returns how many of them it wanted.
    fn feed(r: &OrderedReader, buf: &[u8], jobs: u32) -> u32 {
        let mut wanted = 0;
        for _ in 0..jobs {
            if r.wants_job() {
                wanted += 1;
                let before = r.stats().jobs_done;
                r.submit(vec![(buf.as_ptr() as usize, buf.len())]);
                let t0 = Instant::now();
                while r.stats().jobs_done == before && t0.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
        }
        wanted
    }

    #[test]
    fn weights_in_memory_let_only_a_reader_rest_that_started_by_itself() {
        let buf = vec![5u8; 64 << 10];
        for may_rest in [true, false] {
            let r = OrderedReader::start(ReaderConfig {
                max_mib_s: 0,
                may_rest,
            })
            .expect("thread");
            // Far more jobs than it takes to rest, because a job can wait now and then for other reasons.
            let wanted = feed(&r, &buf, 40 * QUIET_JOBS);
            let rested = r.stats().jobs_rested;
            assert_eq!(u64::from(wanted) + rested, u64::from(40 * QUIET_JOBS));
            // Only Linux tells whether a page was in memory; elsewhere the reader works on.
            assert_eq!(
                rested > 0,
                may_rest && cfg!(target_os = "linux"),
                "{rested}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_wait_is_noticed_and_memory_is_not_mistaken_for_one() {
        let buf = vec![9u8; 1 << 20];
        touch(buf.as_ptr() as usize, buf.len());
        // Memory that is there does not count. Tried a few times: other things can make a thread wait once.
        let quiet = (0..50).any(|_| {
            let before = waits_and_blocks().expect("Linux tells");
            touch(buf.as_ptr() as usize, buf.len());
            waits_and_blocks() == Some(before)
        });
        assert!(quiet);
        // A sleep is a wait, like a page that is still on its way.
        let before = waits_and_blocks().expect("Linux tells");
        std::thread::sleep(Duration::from_millis(5));
        assert!(waits_and_blocks().expect("Linux tells") > before);
    }

    /// A reader that never rests, with a limit in MiB per second (0 = none).
    fn always(max_mib_s: u64) -> OrderedReader {
        OrderedReader::start(ReaderConfig {
            max_mib_s,
            may_rest: false,
        })
        .expect("thread")
    }

    #[test]
    fn reader_touches_ranges_in_order_and_shuts_down() {
        let buf = vec![7u8; 9 << 20];
        let base = buf.as_ptr() as usize;
        let mut r = always(0);
        r.submit(vec![(base + (5 << 20), 4 << 20), (base, 5 << 20)]);
        // Wait (bounded) for the job; this is a unit test of the reader itself, not a poll of other work.
        let t0 = Instant::now();
        while r.stats().jobs_done < 1 && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        r.shutdown();
        let s = r.stats();
        assert_eq!(s.jobs_done, 1);
        // The two ranges touch and merge into one 9 MiB range.
        assert_eq!(s.bytes_read, 9 << 20);
        r.shutdown(); // second call is harmless
        drop(buf); // released only after the reader stopped
    }

    #[test]
    fn full_queue_drops_instead_of_blocking() {
        let buf = vec![1u8; 64 << 20];
        let base = buf.as_ptr() as usize;
        // A tight cap keeps the first job busy so later ones pile up.
        let mut r = always(8);
        let t0 = Instant::now();
        for _ in 0..20 {
            r.submit(vec![(base, 64 << 20)]);
        }
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "submit must never wait for the reader"
        );
        r.shutdown();
        let s = r.stats();
        assert!(s.jobs_dropped_full > 0, "{s:?}");
        assert_eq!(s.jobs_submitted + s.jobs_dropped_full, 20);
        drop(buf);
    }

    #[test]
    fn rate_cap_paces_reads() {
        let buf = vec![3u8; 8 << 20];
        let base = buf.as_ptr() as usize;
        let mut r = always(64);
        r.submit(vec![(base, 8 << 20)]);
        let t0 = Instant::now();
        while r.stats().jobs_done < 1 && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let elapsed = t0.elapsed();
        r.shutdown();
        // 8 MiB at 64 MiB/s needs about 125 ms; allow slack for a busy machine but require real pacing.
        assert!(elapsed >= Duration::from_millis(100), "{elapsed:?}");
        assert!(r.stats().paced_us > 0);
        drop(buf);
    }
}
