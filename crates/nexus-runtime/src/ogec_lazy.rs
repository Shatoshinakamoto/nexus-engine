//! OGEC-7: lazy generator engines that are released again when idle or when
//! the machine runs short of memory.
//!
//! Where it fits: the image (SD-Turbo, SD 2 multi-step), music (MusicGen) and
//! speech (Parler-TTS tiny) engines already load on their first request into
//! `Mutex<Option<engine>>` slots of `RuntimeAppState`. This module records when
//! each slot was last used and runs one background loop that empties a slot
//! (drops the engine) when
//!
//! * it has been idle longer than `NEXUS_GEN_IDLE_SECS` (default 600 s), or
//! * available system memory is below `NEXUS_GEN_FREE_FLOOR_MB` (default
//!   1024 MB) and the slot has been idle at least 30 s.
//!
//! The next request loads the engine again (slower first request, same output).
//!
//! Inputs: two optional environment values (operator-controlled, parsed with an
//! allow-list and bounded; invalid values fall back to the defaults with one
//! warning). Outputs: emptied slots and one log line per release (kind and idle
//! seconds only; no prompts, CWE-532).
//!
//! Security controls:
//! * CWE-400 / NIST SC-5: idle engines (0.5-4 GB each) no longer hold memory
//!   forever, so a burst of media requests cannot leave the server short of
//!   memory for text sessions.
//! * Text sessions never wait (`OGEC-G4`): the loop only `try_lock`s generator
//!   slots (a busy slot is in use and is skipped), never touches text model
//!   locks, and drops engines on a blocking thread, not on an async worker.
//! * CWE-362: a slot is emptied only while its own mutex is held, so a request
//!   either sees the engine or loads a new one; it never sees a half-dropped one.
//! * CWE-20: environment values are bounded (idle 0..=86400 s, floor 0..=1 TiB).
//!
//! Dependencies: std, tokio (already used by the server), `libc` on Linux/glibc
//! only, to return freed memory to the OS after a release (`malloc_trim`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default idle time before an engine is released (10 minutes).
pub const DEFAULT_IDLE_SECS: u64 = 600;
/// Default floor of available memory below which idle engines are released.
pub const DEFAULT_FREE_FLOOR_MB: u64 = 1024;
/// Under memory pressure, an engine must still have been idle this long, so a
/// request that just finished is not released between two steps of a session.
pub const PRESSURE_MIN_IDLE: Duration = Duration::from_secs(30);
/// How often the background loop looks at the slots.
pub const TICK: Duration = Duration::from_secs(10);
/// Upper bound for `NEXUS_GEN_IDLE_SECS` (one day; CWE-20).
const MAX_IDLE_SECS: u64 = 86_400;
/// Upper bound for `NEXUS_GEN_FREE_FLOOR_MB` (1 TiB; CWE-20).
const MAX_FREE_FLOOR_MB: u64 = 1 << 20;

/// The generator slots managed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `RuntimeAppState::image_engine` (SD-Turbo).
    ImageTurbo,
    /// `RuntimeAppState::image_sd2_engine` (SD 2 multi-step).
    ImageMultiStep,
    /// `image_diffusion_sana::ENGINE` (Sana-Sprint, LTX-E31).
    ImageSana,
    /// `image_diffusion_sdxl::ENGINE` (SDXL). Not covered before 2026-12-26 (LTX-E6): it stayed until a restart.
    ImageSdxl,
    /// `image_instruct_edit::ENGINE` (InstructPix2Pix). Covered since the same day.
    ImageInstruct,
    /// `RuntimeAppState::audio_engine` (MusicGen).
    Music,
    /// `RuntimeAppState::speech_engine` (Parler-TTS tiny) and
    /// `RuntimeAppState::vits_engine` (VITS, OGEC-6c).
    Speech,
}

impl Kind {
    /// Every kind, in a fixed order (index into `UseClock`).
    pub const ALL: [Kind; 7] = [
        Kind::ImageTurbo,
        Kind::ImageMultiStep,
        Kind::ImageSana,
        Kind::ImageSdxl,
        Kind::ImageInstruct,
        Kind::Music,
        Kind::Speech,
    ];

    /// Stable name for logs and status.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::ImageTurbo => "image-sd-turbo",
            Kind::ImageMultiStep => "image-sd2-multistep",
            Kind::ImageSana => "image-sana-sprint",
            Kind::ImageSdxl => "image-sdxl",
            Kind::ImageInstruct => "image-instruct-pix2pix",
            Kind::Music => "music-musicgen",
            Kind::Speech => "speech-parler",
        }
    }

    fn index(self) -> usize {
        match self {
            Kind::ImageTurbo => 0,
            Kind::ImageMultiStep => 1,
            Kind::Music => 2,
            Kind::Speech => 3,
            Kind::ImageSana => 4,
            Kind::ImageSdxl => 5,
            Kind::ImageInstruct => 6,
        }
    }
}

/// When to release an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePolicy {
    /// Release after this long without use; `None` = never on idle alone.
    pub idle: Option<Duration>,
    /// Release idle engines when available memory is below this many bytes;
    /// `None` = no pressure release.
    pub free_floor_bytes: Option<u64>,
}

impl ReleasePolicy {
    /// Reads `NEXUS_GEN_IDLE_SECS` and `NEXUS_GEN_FREE_FLOOR_MB`.
    ///
    /// `0` turns the matching rule off. Values that are not whole numbers or
    /// are above their bound keep the default and print one warning.
    pub fn from_env() -> Self {
        let idle = read_bounded("NEXUS_GEN_IDLE_SECS", DEFAULT_IDLE_SECS, MAX_IDLE_SECS);
        let floor = read_bounded(
            "NEXUS_GEN_FREE_FLOOR_MB",
            DEFAULT_FREE_FLOOR_MB,
            MAX_FREE_FLOOR_MB,
        );
        ReleasePolicy {
            idle: (idle > 0).then(|| Duration::from_secs(idle)),
            free_floor_bytes: (floor > 0).then(|| floor * 1024 * 1024),
        }
    }

    /// Whether a loaded engine idle for `idle_for` should be released when
    /// `available_bytes` of memory are free. Pure, so it is unit-tested.
    pub fn should_release(&self, idle_for: Duration, available_bytes: u64) -> bool {
        if self.idle.is_some_and(|limit| idle_for >= limit) {
            return true;
        }
        self.free_floor_bytes
            .is_some_and(|floor| available_bytes < floor && idle_for >= PRESSURE_MIN_IDLE)
    }
}

/// Parses one bounded whole-number environment value (CWE-20).
pub(crate) fn read_bounded(name: &str, default: u64, max: u64) -> u64 {
    match std::env::var(name) {
        Err(_) => default,
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(n) if n <= max => n,
            _ => {
                // SECURITY: the value itself is not echoed (it is operator text; CWE-117).
                eprintln!("[nexus] {name} is not a whole number in 0..={max}; using {default}");
                default
            }
        },
    }
}

/// Last-use times of the generator slots, in milliseconds since `start`.
#[derive(Debug)]
pub struct UseClock {
    start: Instant,
    last_use_ms: [AtomicU64; Kind::ALL.len()],
    releases: [AtomicU64; Kind::ALL.len()],
}

impl Default for UseClock {
    fn default() -> Self {
        Self::new()
    }
}

impl UseClock {
    /// A clock where every slot counts as used now.
    pub fn new() -> Self {
        UseClock {
            start: Instant::now(),
            last_use_ms: Default::default(),
            releases: Default::default(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Marks a slot as used now. Call when a request takes the engine and
    /// again when it finishes, so a long generation never counts as idle.
    pub fn touch(&self, kind: Kind) {
        self.last_use_ms[kind.index()].store(self.now_ms(), Ordering::Release);
    }

    /// How long the slot has gone without a `touch`.
    pub fn idle_for(&self, kind: Kind) -> Duration {
        let last = self.last_use_ms[kind.index()].load(Ordering::Acquire);
        Duration::from_millis(self.now_ms().saturating_sub(last))
    }

    /// How many times the slot was released since start.
    pub fn releases(&self, kind: Kind) -> u64 {
        self.releases[kind.index()].load(Ordering::Relaxed)
    }

    /// Touches the slot now and again when the returned guard is dropped.
    /// Declare it before the slot's mutex guard so it drops after it, and a
    /// long generation's end (also on errors) restarts the idle time.
    pub fn touch_guard(&self, kind: Kind) -> TouchGuard<'_> {
        self.touch(kind);
        TouchGuard { clock: self, kind }
    }

    fn count_release(&self, kind: Kind) {
        self.releases[kind.index()].fetch_add(1, Ordering::Relaxed);
    }
}

/// Touches its slot again when dropped (see `UseClock::touch_guard`).
#[derive(Debug)]
pub struct TouchGuard<'a> {
    clock: &'a UseClock,
    kind: Kind,
}

impl Drop for TouchGuard<'_> {
    fn drop(&mut self) {
        self.clock.touch(self.kind);
    }
}

/// Empties `slot` if the engine is loaded, not in use and `policy` says so.
///
/// Returns the engine taken out (the caller drops it off the async workers)
/// or `None`. Never blocks: a slot whose mutex is held is in use and skipped.
pub fn take_if_releasable<T>(
    slot: &std::sync::Mutex<Option<T>>,
    kind: Kind,
    clock: &UseClock,
    policy: &ReleasePolicy,
    available_bytes: u64,
) -> Option<T> {
    // SECURITY: try_lock never waits, so this loop cannot stall a request (OGEC-G4).
    let mut guard = slot.try_lock().ok()?;
    guard.as_ref()?;
    let idle = clock.idle_for(kind);
    if !policy.should_release(idle, available_bytes) {
        return None;
    }
    // SECURITY: emptied while the slot's own mutex is held, so a request sees
    // either the old engine or none (CWE-362).
    let engine = guard.take();
    drop(guard);
    clock.count_release(kind);
    eprintln!(
        "[nexus] released {} after {} s idle",
        kind.as_str(),
        idle.as_secs()
    );
    engine
}

/// Available system memory in bytes (Linux `MemAvailable`, or the platform probe).
fn available_bytes() -> u64 {
    crate::hardware::probe_system_ram().1
}

/// Returns freed heap pages to the OS after an engine is dropped, so the
/// release shows in the process's resident memory (glibc keeps them otherwise).
pub(crate) fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only walks glibc's own allocator state; 0 = keep no padding.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// The background loop: every `TICK`, releases the engines the policy picks.
/// Runs for the life of the server; does nothing when both rules are off.
pub async fn run_loop(state: Arc<crate::server::RuntimeAppState>) {
    let policy = ReleasePolicy::from_env();
    if policy.idle.is_none() && policy.free_floor_bytes.is_none() {
        return;
    }
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let st = Arc::clone(&state);
        // The memory probe reads /proc and the drop frees gigabytes: both stay
        // off the async workers so text streams are not delayed.
        let _ = tokio::task::spawn_blocking(move || release_pass(&st, &policy)).await;
    }
}

/// One pass over all slots; returns how many engines were released.
pub fn release_pass(state: &crate::server::RuntimeAppState, policy: &ReleasePolicy) -> usize {
    let avail = if policy.free_floor_bytes.is_some() {
        available_bytes()
    } else {
        u64::MAX
    };
    let clock = &state.generator_use;
    let mut released = 0;
    if let Some(e) = take_if_releasable(&state.image_engine, Kind::ImageTurbo, clock, policy, avail)
    {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(
        &state.image_sd2_engine,
        Kind::ImageMultiStep,
        clock,
        policy,
        avail,
    ) {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(
        &crate::image_diffusion_sana::ENGINE,
        Kind::ImageSana,
        clock,
        policy,
        avail,
    ) {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(
        &crate::image_diffusion_sdxl::ENGINE,
        Kind::ImageSdxl,
        clock,
        policy,
        avail,
    ) {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(
        &crate::image_instruct_edit::ENGINE,
        Kind::ImageInstruct,
        clock,
        policy,
        avail,
    ) {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(&state.audio_engine, Kind::Music, clock, policy, avail) {
        drop(e);
        released += 1;
    }
    if let Some(e) = take_if_releasable(&state.speech_engine, Kind::Speech, clock, policy, avail) {
        drop(e);
        released += 1;
    }
    // OGEC-6c: the VITS voice shares the speech slot's clock.
    if let Some(e) = take_if_releasable(&state.vits_engine, Kind::Speech, clock, policy, avail) {
        drop(e);
        released += 1;
    }
    if released > 0 {
        trim_heap();
    }
    released
}

/// Whether the engine of `k` is loaded; `None` while it is working (its lock is held, so it is loaded and not idle).
fn slot(state: &crate::server::RuntimeAppState, k: Kind) -> Option<bool> {
    match k {
        Kind::ImageTurbo => state.image_engine.try_lock().map(|g| g.is_some()).ok(),
        Kind::ImageMultiStep => state.image_sd2_engine.try_lock().map(|g| g.is_some()).ok(),
        Kind::ImageSana => crate::image_diffusion_sana::ENGINE
            .try_lock()
            .map(|g| g.is_some())
            .ok(),
        Kind::ImageSdxl => crate::image_diffusion_sdxl::ENGINE
            .try_lock()
            .map(|g| g.is_some())
            .ok(),
        Kind::ImageInstruct => crate::image_instruct_edit::ENGINE
            .try_lock()
            .map(|g| g.is_some())
            .ok(),
        Kind::Music => state.audio_engine.try_lock().map(|g| g.is_some()).ok(),
        Kind::Speech => {
            let parler = state.speech_engine.try_lock().map(|g| g.is_some()).ok();
            let vits = state.vits_engine.try_lock().map(|g| g.is_some()).ok();
            match (parler, vits) {
                (Some(a), Some(b)) => Some(a || b),
                _ => None,
            }
        }
    }
}

/// LTX-E6: whether an engine that nobody is using could be dropped for a job of `own` (whose own engine does not
/// count). Read only, and never waits for a lock.
pub fn has_idle_other(state: &crate::server::RuntimeAppState, own: Option<Kind>) -> bool {
    Kind::ALL
        .iter()
        .any(|&k| Some(k) != own && slot(state, k) == Some(true))
}

/// Status for `GET /v1/nexus/generators`: loaded or not, idle seconds,
/// release count, and the active policy. No prompts or paths (CWE-200).
pub fn status_json(state: &crate::server::RuntimeAppState) -> serde_json::Value {
    let policy = ReleasePolicy::from_env();
    let loaded = |k: Kind| slot(state, k).unwrap_or(true);
    let items: Vec<serde_json::Value> = Kind::ALL
        .iter()
        .map(|&k| {
            serde_json::json!({
                "kind": k.as_str(),
                "loaded": loaded(k),
                "idle_seconds": state.generator_use.idle_for(k).as_secs(),
                "releases": state.generator_use.releases(k),
            })
        })
        .collect();
    serde_json::json!({
        "generators": items,
        "policy": {
            "idle_seconds": policy.idle.map(|d| d.as_secs()),
            "free_floor_mb": policy.free_floor_bytes.map(|b| b / (1024 * 1024)),
            "pressure_min_idle_seconds": PRESSURE_MIN_IDLE.as_secs(),
        },
        "available_memory_mb": available_bytes() / (1024 * 1024),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const GIB: u64 = 1 << 30;

    #[test]
    fn policy_releases_on_idle_or_on_pressure_only_after_the_minimum_idle() {
        let p = ReleasePolicy {
            idle: Some(Duration::from_secs(600)),
            free_floor_bytes: Some(GIB),
        };
        // Plenty of memory: only the idle limit counts.
        assert!(!p.should_release(Duration::from_secs(599), 8 * GIB));
        assert!(p.should_release(Duration::from_secs(600), 8 * GIB));
        // Short of memory: released once idle 30 s, never mid-session.
        assert!(!p.should_release(Duration::from_secs(29), GIB / 2));
        assert!(p.should_release(Duration::from_secs(30), GIB / 2));
        // Both rules off: never.
        let off = ReleasePolicy {
            idle: None,
            free_floor_bytes: None,
        };
        assert!(!off.should_release(Duration::from_secs(1 << 30), 0));
    }

    #[test]
    fn a_busy_slot_is_never_taken_and_an_idle_one_is() {
        let clock = UseClock::new();
        let slot = Mutex::new(Some(7u32));
        let p = ReleasePolicy {
            idle: Some(Duration::ZERO),
            free_floor_bytes: None,
        };
        {
            let _busy = slot.lock().unwrap();
            assert_eq!(take_if_releasable(&slot, Kind::Music, &clock, &p, 0), None);
        }
        assert_eq!(
            take_if_releasable(&slot, Kind::Music, &clock, &p, 0),
            Some(7)
        );
        assert!(slot.lock().unwrap().is_none());
        assert_eq!(clock.releases(Kind::Music), 1);
        // Empty slot: nothing to release, count unchanged.
        assert_eq!(take_if_releasable(&slot, Kind::Music, &clock, &p, 0), None);
        assert_eq!(clock.releases(Kind::Music), 1);
    }

    #[test]
    fn touch_resets_idle_time() {
        let clock = UseClock::new();
        std::thread::sleep(Duration::from_millis(30));
        assert!(clock.idle_for(Kind::Speech) >= Duration::from_millis(30));
        clock.touch(Kind::Speech);
        assert!(clock.idle_for(Kind::Speech) < Duration::from_millis(30));
    }
}
