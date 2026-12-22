// paging_guard.rs — DRV-9: keep optional RAM copies from pushing the OS into paging (on by default).
//
// Purpose
//   On the owner's PC a Qwen3-30B run with the NNS-2 sparse copies stopped with Windows error 1455 ("the paging file
//   is too small"): the runtime kept building optional private copies of weights until Windows could not commit
//   memory for a new thread (HistoryTest 2026-12-01_101500Z_runtime-nns-moe-pc_babcc61). Before that point the
//   machine pages model data to the system drive, which is slow and wears it (plan
//   docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, DRV-9). Every such copy in NEXUS is optional (the runtime can run
//   the same weights from the file map), so this guard simply says "not now" when a copy would not fit in free RAM
//   with a safety margin; the caller then runs the plain path, with the same output.
//
// Inputs / outputs / trust boundaries
//   Input: the size of the copy a caller wants to make, and an OS memory reading (`big_model::mem_sample`). Output: a
//   yes / no and counters. No file, network or user input.
//
// Security controls
//   - CWE-400 / NIST SC-5 (resource availability): optional allocations are refused before they can exhaust RAM or
//     the commit limit; the system drive is protected from page-file thrash.
//   - Fail open only towards correctness: a refusal never changes results (callers fall back to the uncached path);
//     an unknown OS reading (0) allows the copy, so platforms without a probe behave as before.
//   - Switchable: `NEXUS_PAGING_GUARD=0|off|false` turns it off (allow-list parse, CWE-20).
//
// Dependencies: std; `big_model::mem_sample` (this crate).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// RAM always left free after an optional copy (the OS, the browser, the rest of the run).
pub const HEADROOM_BYTES: u64 = 2 << 30;

static SKIPPED: AtomicU64 = AtomicU64::new(0);
static SKIPPED_BYTES: AtomicU64 = AtomicU64::new(0);
static WARNED: AtomicBool = AtomicBool::new(false);

/// Why a copy was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Fits in free RAM with the headroom.
    Fits,
    /// Would leave less than the headroom of free RAM: the OS would start paging.
    WouldPage { need: u64, avail_phys: u64 },
    /// Would exceed what the OS can still commit (RAM plus page file / swap): allocations would fail.
    WouldFail { need: u64, commit_avail: u64 },
}

/// Share of installed RAM kept out of the reclaimable estimate (kernel non-paged memory, drivers, GPU-shared
/// memory are not in the commit charge).
const UNCOUNTED_RAM_DIVISOR: u64 = 8;

/// RAM a new private copy can use without the OS paging private memory, from one reading.
///
/// Windows counts a mapped model file's resident pages as "in use", so `avail_phys` falls to almost nothing while
/// a 671B model is read through its file map, although those pages are clean and the OS drops them (it never
/// writes them to the page file) when private memory needs RAM. On the owner's PC this made the guard refuse every
/// hot-expert copy at "0.4 GiB free" (PC pass 2026-12-09, `HistoryTest/runs/2026-12-09_071355Z_drive-safeguards_565e6d2`).
/// So the room is the larger of `avail_phys` and the RAM not yet promised to private memory (installed RAM minus
/// the machine's commit charge, minus 1/8 of RAM for memory the commit charge does not count). On Linux
/// `MemAvailable` already counts reclaimable cache and `Committed_AS` over-counts, so this rarely changes anything
/// there. Unknown parts (0) fall back to `avail_phys`.
pub fn room_without_paging(avail_phys: u64, total_phys: u64, commit_used: u64) -> u64 {
    if total_phys == 0 || commit_used == 0 {
        return avail_phys;
    }
    let unpromised = total_phys
        .saturating_sub(commit_used)
        .saturating_sub(total_phys / UNCOUNTED_RAM_DIVISOR);
    avail_phys.max(unpromised)
}

/// Private memory that a computer with `total_phys` bytes of RAM can hold without paging while nothing else runs: the
/// RAM less the share of it that is never free for programs and less the headroom. `None` when the amount is unknown.
///
/// Installed RAM, not free RAM, on purpose (`BML-12`): a decision that changes a model's rounding must come out the
/// same at every start on a computer, whatever else is open.
pub fn idle_room(total_phys: u64) -> Option<u64> {
    (total_phys > 0)
        .then(|| (total_phys - total_phys / UNCOUNTED_RAM_DIVISOR).saturating_sub(HEADROOM_BYTES))
}

/// Pure decision for `need` bytes given a memory reading (testable without the OS). `avail_phys` here is the
/// room from [`room_without_paging`].
pub fn decide(need: u64, avail_phys: u64, commit_avail: u64) -> Verdict {
    let with_margin = need.saturating_add(HEADROOM_BYTES);
    if commit_avail != 0 && with_margin > commit_avail {
        return Verdict::WouldFail { need, commit_avail };
    }
    if avail_phys != 0 && with_margin > avail_phys {
        return Verdict::WouldPage { need, avail_phys };
    }
    Verdict::Fits
}

/// Whether the guard is on (default) — `NEXUS_PAGING_GUARD=0|off|false` turns it off. Read once per process.
pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("NEXUS_PAGING_GUARD")
                .as_deref()
                .map(str::trim),
            Ok("0") | Ok("off") | Ok("false")
        )
    })
}

/// Asks whether an optional private copy of `need` bytes may be made now. Counts and (once per process) logs a
/// refusal. Callers must fall back to the uncached path on `false`.
pub fn allow_optional_copy(need: u64) -> bool {
    if !enabled() || need == 0 {
        return true;
    }
    let (avail_phys, commit_avail) = cached_reading();
    match decide(need, avail_phys, commit_avail) {
        Verdict::Fits => true,
        v => {
            SKIPPED.fetch_add(1, Ordering::Relaxed);
            SKIPPED_BYTES.fetch_add(need, Ordering::Relaxed);
            if !WARNED.swap(true, Ordering::Relaxed) {
                // Sizes only; no paths or names (CWE-532).
                let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
                let why = match v {
                    Verdict::WouldPage { avail_phys, .. } => {
                        format!("only {:.1} GiB of RAM free or reclaimable", gib(avail_phys))
                    }
                    Verdict::WouldFail { commit_avail, .. } => {
                        format!(
                            "only {:.1} GiB left before the page file is full",
                            gib(commit_avail)
                        )
                    }
                    Verdict::Fits => String::new(),
                };
                eprintln!(
                    "[nexus] paging guard (DRV-9): skipped an optional {:.2} GiB weight copy ({why}); the run continues \
                     on the plain path with the same output. NEXUS_PAGING_GUARD=0 turns this off.",
                    gib(need)
                );
            }
            false
        }
    }
}

/// Memory reading reused for up to [`READING_TTL`], so hot paths that ask again after a refusal (every token, per
/// expert) do not re-read the OS counters each time. A stale reading only delays a copy by under a second.
const READING_TTL: std::time::Duration = std::time::Duration::from_millis(500);

fn cached_reading() -> (u64, u64) {
    static LAST: std::sync::Mutex<Option<(std::time::Instant, u64, u64)>> =
        std::sync::Mutex::new(None);
    let now = std::time::Instant::now();
    if let Ok(g) = LAST.lock() {
        if let Some((at, a, c)) = *g {
            if now.duration_since(at) < READING_TTL {
                return (a, c);
            }
        }
    }
    let m = crate::big_model::mem_sample();
    let room = room_without_paging(m.avail_phys, m.total_phys, m.commit_used);
    if let Ok(mut g) = LAST.lock() {
        *g = Some((now, room, m.commit_avail));
    }
    (room, m.commit_avail)
}

/// Whether `need` bytes of new private memory fit now (same reading and headroom as [`allow_optional_copy`], but
/// ignores the on/off switch and counts nothing). For tools that must not push the machine into paging.
pub fn decide_now(need: u64) -> bool {
    let (room, commit_avail) = cached_reading();
    decide(need, room, commit_avail) == Verdict::Fits
}

/// `(copies skipped, bytes skipped)` in this process so far.
pub fn skipped() -> (u64, u64) {
    (
        SKIPPED.load(Ordering::Relaxed),
        SKIPPED_BYTES.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: u64 = 1 << 30;

    #[test]
    fn decide_keeps_headroom_and_respects_the_commit_limit() {
        assert_eq!(decide(G, 8 * G, 40 * G), Verdict::Fits);
        // 7 GiB + 2 GiB headroom does not fit in 8 GiB free RAM: the OS would page.
        assert_eq!(
            decide(7 * G, 8 * G, 40 * G),
            Verdict::WouldPage {
                need: 7 * G,
                avail_phys: 8 * G
            }
        );
        // The commit limit is checked first: allocations would fail outright (the 30B "page file too small" case).
        assert_eq!(
            decide(7 * G, 64 * G, 8 * G),
            Verdict::WouldFail {
                need: 7 * G,
                commit_avail: 8 * G
            }
        );
        // Unknown readings (0) never refuse, so platforms without a probe behave as before.
        assert_eq!(decide(100 * G, 0, 0), Verdict::Fits);
        // No overflow on huge requests.
        assert!(matches!(
            decide(u64::MAX, 8 * G, 40 * G),
            Verdict::WouldFail { .. }
        ));
    }

    #[test]
    fn mapped_file_pages_do_not_count_as_used_ram() {
        // The owner's PC during the 671B run: 128 GiB RAM, 0.4 GiB "available" because the file map's pages are
        // resident, but only 20 GiB of private memory committed. A 4 GiB hot copy fits: 128 - 20 - 16 = 92 GiB.
        let room = room_without_paging(G * 2 / 5, 128 * G, 20 * G);
        assert_eq!(room, 92 * G);
        assert_eq!(decide(4 * G, room, 200 * G), Verdict::Fits);
        // Private memory already fills RAM: the reading stays as low as the OS says, so the copy is refused.
        let tight = room_without_paging(G * 2 / 5, 128 * G, 125 * G);
        assert_eq!(tight, G * 2 / 5);
        assert!(matches!(
            decide(4 * G, tight, 200 * G),
            Verdict::WouldPage { .. }
        ));
        // Unknown commit charge or total keeps the plain reading.
        assert_eq!(room_without_paging(3 * G, 128 * G, 0), 3 * G);
        assert_eq!(room_without_paging(3 * G, 0, 10 * G), 3 * G);
        // The commit limit still wins: a copy that cannot be committed is refused however much RAM is reclaimable.
        assert!(matches!(
            decide(4 * G, 92 * G, 5 * G),
            Verdict::WouldFail { .. }
        ));
    }

    #[test]
    fn an_idle_computer_keeps_the_headroom_and_the_uncounted_share() {
        assert_eq!(idle_room(16 * G), Some(12 * G));
        assert_eq!(idle_room(96 * G), Some(82 * G));
        // The same numbers as the live rule for a computer with nothing committed and all RAM available.
        let live = room_without_paging(0, 96 * G, 1);
        assert_eq!(decide(82 * G - 1, live, 0), Verdict::Fits);
        assert!(matches!(decide(82 * G, live, 0), Verdict::WouldPage { .. }));
        // Less RAM than the headroom leaves no room; an unknown amount gives no answer; huge values do not wrap.
        assert_eq!(idle_room(G), Some(0));
        assert_eq!(idle_room(0), None);
        assert!(idle_room(u64::MAX).is_some());
    }

    #[test]
    fn small_copies_are_allowed_on_a_normal_machine() {
        // The test machine has more than 2 GiB + 1 KiB free; a refusal here would mean the probe is wrong.
        let m = crate::big_model::mem_sample();
        if m.avail_phys > 3 * G {
            assert!(allow_optional_copy(1024));
        }
        assert!(allow_optional_copy(0));
        let _ = skipped();
    }
}
