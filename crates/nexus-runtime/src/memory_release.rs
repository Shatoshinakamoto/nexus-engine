// =============================================================================
// memory_release.rs — loaded models give their memory back (owner report 2026-12-26)
// =============================================================================
//
// Purpose: NEXUS Desktop filled the whole RAM until it was closed, because the runtime kept every model it had ever
//          loaded. Three rules now give the memory back, all on by default:
//            1. A shared memory budget (`residency.rs`): old idle models go BEFORE a new one is read.
//            2. Idle unload: a model that a request loaded by itself is unloaded after `NEXUS_MODEL_IDLE_SECS`
//               without use (default 1800). A model that a person loaded with "keep until ejected" is left alone.
//            3. Low memory: when the computer runs short of free RAM, whatever the reason, the least recently used
//               idle model is unloaded, one every `TICK`, until there is room again (`NEXUS_MODEL_FREE_FLOOR_MB`).
//          An unloaded model loads again on its next use; no file is changed.
//          This file holds rules 2 and 3, the listing of image / music / speech engines that `GET /api/ps` shows next
//          to the text models, and their eject.
//
// Inputs:  two optional environment values; the OS memory counters; the server state.
// Outputs: unloaded models, one log line each (validated model names only, no paths or prompts, CWE-532).
// Trust boundary: environment values (operator) and model names of an eject request (validated by the caller).
//
// Security controls:
//   - CWE-400 / CWE-770 / NIST SC-5, SC-6: loaded models cannot use up the memory of the computer.
//   - CWE-362: victims are chosen and removed under the engines write lock; a model that a request holds is skipped.
//   - CWE-20: environment values are bounded whole numbers; anything else keeps the default.
//   - Availability: engine slots are only `try_lock`ed, so this loop never waits for a running generation.
//
// Dependencies: std, tokio, `nexus_ollama` memory counters (already used by the server).
// Removal: delete this file, its `pub mod` line, the call in `serve_runtime` and the uses in `handle_api_ps` /
//          `handle_api_generate`.
// =============================================================================

use crate::ogec_lazy::{read_bounded, trim_heap, Kind, UseClock};
use crate::server::RuntimeAppState;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Default idle time before a model that a request loaded is unloaded (30 minutes).
pub const DEFAULT_IDLE_SECS: u64 = 1800;
/// Under low memory, a model must still have been idle this long, so nobody loses it between two messages.
pub const PRESSURE_MIN_IDLE: Duration = Duration::from_secs(30);
/// How often free memory is looked at.
pub const TICK: Duration = Duration::from_secs(10);
const GIB: u64 = 1 << 30;

/// `NEXUS_MODEL_IDLE_SECS`: 60..=604800, `0` = off, unset or invalid = 1800. Read once.
pub fn default_idle() -> Option<Duration> {
    static IDLE: OnceLock<Option<Duration>> = OnceLock::new();
    *IDLE.get_or_init(|| {
        let secs = read_bounded(
            "NEXUS_MODEL_IDLE_SECS",
            DEFAULT_IDLE_SECS,
            crate::model_ttl::MAX_TTL_SECS,
        );
        // Shorter than the shortest TTL would unload between two messages.
        (secs > 0).then(|| Duration::from_secs(secs.max(crate::model_ttl::MIN_TTL_SECS)))
    })
}

/// Free memory below which idle models go: 1/16 of the RAM, at least 1 GiB and at most 4 GiB.
pub fn default_floor_bytes(total_ram: u64) -> u64 {
    (total_ram / 16).clamp(GIB, 4 * GIB)
}

/// `NEXUS_MODEL_FREE_FLOOR_MB`: 0..=1048576, `0` = off, unset or invalid = [`default_floor_bytes`].
fn floor_bytes(total_ram: u64) -> Option<u64> {
    let mb = read_bounded(
        "NEXUS_MODEL_FREE_FLOOR_MB",
        default_floor_bytes(total_ram) >> 20,
        1 << 20,
    );
    (mb > 0).then_some(mb << 20)
}

/// `(installed, free)` RAM. Free is what a program can still get without paging: pages of model files that the OS can
/// drop at once count as free (Windows reports them as used, see `paging_guard::room_without_paging`).
fn ram() -> (u64, u64) {
    let m = nexus_ollama::big_model::mem_sample();
    (
        m.total_phys,
        nexus_ollama::paging_guard::room_without_paging(m.avail_phys, m.total_phys, m.commit_used),
    )
}

/// Whether to unload an idle model now. Unknown counters (0) never unload anything.
pub fn is_low(total: u64, free: u64, floor: u64) -> bool {
    total > 0 && free > 0 && free < floor
}

/// The background loop of rule 3. Does nothing when the rule is off or the OS does not say how much RAM there is.
pub async fn run_loop(state: Arc<RuntimeAppState>) {
    let Some(floor) = floor_bytes(ram().0) else {
        return;
    };
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // Nothing loaded: no reason to read the counters.
        if state.loaded_count().await == 0 && state.asr_engines.read().await.is_empty() {
            continue;
        }
        let (total, free) = ram();
        if !is_low(total, free, floor) {
            continue;
        }
        if let Some(name) = state.unload_least_recent_idle(PRESSURE_MIN_IDLE).await {
            eprintln!(
                "[nexus-runtime] low memory ({} MiB free, floor {} MiB): unloaded idle model {name}",
                free >> 20,
                floor >> 20
            );
        } else if release_idle_asr(&state).await {
            eprintln!("[nexus-runtime] low memory: released an idle speech-to-text model");
        }
    }
}

/// Drops one speech-to-text model that nobody uses. True when one was dropped.
async fn release_idle_asr(state: &RuntimeAppState) -> bool {
    let gone = {
        let mut map = state.asr_engines.write().await;
        let idle = map
            .iter()
            .find(|(_, e)| Arc::strong_count(e) == 1)
            .map(|(k, _)| k.clone());
        idle.and_then(|k| map.remove(&k))
    };
    let released = gone.is_some();
    drop_and_trim(gone).await;
    released
}

/// Frees `what` off the async workers (engines hold gigabytes) and gives the freed heap back to the OS, so that the
/// memory is really free when this returns.
pub async fn drop_and_trim<T: Send + 'static>(what: T) {
    let _ = tokio::task::spawn_blocking(move || {
        drop(what);
        trim_heap();
    })
    .await;
}

/// One loaded engine that is not a text model, as `GET /api/ps` lists it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Component {
    pub name: String,
    /// `image`, `music`, `speech` or `speech-to-text`.
    pub nexus_kind: &'static str,
    pub nexus_in_use: bool,
    /// Seconds since the last use; `None` when it is not recorded (speech to text).
    pub nexus_idle_secs: Option<u64>,
}

/// Name of the second speech voice; the first one is `Kind::Speech`'s own name.
const VITS_NAME: &str = "speech-vits";

/// What one engine slot holds now. A locked slot is in use (or loading), so it counts as loaded.
fn slot<T>(
    m: &std::sync::Mutex<Option<T>>,
    name: &str,
    kind: Kind,
    clock: &UseClock,
) -> Option<Component> {
    let busy = match m.try_lock() {
        Ok(g) => {
            g.as_ref()?;
            false
        }
        Err(std::sync::TryLockError::WouldBlock) => true,
        Err(std::sync::TryLockError::Poisoned(p)) => {
            p.into_inner().as_ref()?;
            false
        }
    };
    Some(Component {
        name: name.to_string(),
        nexus_kind: match kind {
            Kind::ImageTurbo
            | Kind::ImageMultiStep
            | Kind::ImageSana
            | Kind::ImageSdxl
            | Kind::ImageInstruct => "image",
            Kind::Music => "music",
            Kind::Speech => "speech",
        },
        nexus_in_use: busy,
        nexus_idle_secs: Some(if busy {
            0
        } else {
            clock.idle_for(kind).as_secs()
        }),
    })
}

/// Every image, music, speech and speech-to-text engine in memory now.
pub async fn components(state: &RuntimeAppState) -> Vec<Component> {
    let c = &state.generator_use;
    let mut out: Vec<Component> = [
        slot(
            &state.image_engine,
            Kind::ImageTurbo.as_str(),
            Kind::ImageTurbo,
            c,
        ),
        slot(
            &state.image_sd2_engine,
            Kind::ImageMultiStep.as_str(),
            Kind::ImageMultiStep,
            c,
        ),
        slot(
            &crate::image_diffusion_sana::ENGINE,
            Kind::ImageSana.as_str(),
            Kind::ImageSana,
            c,
        ),
        slot(
            &crate::image_diffusion_sdxl::ENGINE,
            Kind::ImageSdxl.as_str(),
            Kind::ImageSdxl,
            c,
        ),
        slot(
            &crate::image_instruct_edit::ENGINE,
            Kind::ImageInstruct.as_str(),
            Kind::ImageInstruct,
            c,
        ),
        slot(&state.audio_engine, Kind::Music.as_str(), Kind::Music, c),
        slot(&state.speech_engine, Kind::Speech.as_str(), Kind::Speech, c),
        slot(&state.vits_engine, VITS_NAME, Kind::Speech, c),
    ]
    .into_iter()
    .flatten()
    .collect();
    let asr = state.asr_engines.read().await;
    let mut names: Vec<&String> = asr.keys().collect();
    names.sort();
    out.extend(names.into_iter().map(|n| Component {
        name: n.clone(),
        nexus_kind: "speech-to-text",
        nexus_in_use: Arc::strong_count(&asr[n]) > 1,
        nexus_idle_secs: None,
    }));
    out
}

/// Empties one slot. `None` = nothing loaded, `Some(false)` = in use, `Some(true)` = released.
async fn empty<T: Send + 'static>(m: &std::sync::Mutex<Option<T>>) -> Option<bool> {
    let taken = match m.try_lock() {
        Ok(mut g) => g.take(),
        Err(std::sync::TryLockError::WouldBlock) => return Some(false),
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner().take(),
    }?;
    drop_and_trim(taken).await;
    Some(true)
}

/// Ejects the engine that [`components`] lists as `name`: `None` = no such engine is loaded, `Some(false)` = it is
/// working now and stays, `Some(true)` = its memory is free.
///
/// Security: `name` is only compared with fixed names and with loaded keys, never used as a path (CWE-22).
pub async fn eject_component(state: &RuntimeAppState, name: &str) -> Option<bool> {
    match name {
        n if n == Kind::ImageTurbo.as_str() => empty(&state.image_engine).await,
        n if n == Kind::ImageMultiStep.as_str() => empty(&state.image_sd2_engine).await,
        n if n == Kind::ImageSana.as_str() => empty(&crate::image_diffusion_sana::ENGINE).await,
        n if n == Kind::ImageSdxl.as_str() => empty(&crate::image_diffusion_sdxl::ENGINE).await,
        n if n == Kind::ImageInstruct.as_str() => empty(&crate::image_instruct_edit::ENGINE).await,
        n if n == Kind::Music.as_str() => empty(&state.audio_engine).await,
        n if n == Kind::Speech.as_str() => empty(&state.speech_engine).await,
        VITS_NAME => empty(&state.vits_engine).await,
        _ => {
            let gone = {
                let mut map = state.asr_engines.write().await;
                if Arc::strong_count(map.get(name)?) > 1 {
                    return Some(false);
                }
                map.remove(name)
            };
            drop_and_trim(gone).await;
            Some(true)
        }
    }
}

/// The memory part of `GET /api/ps`: numbers only (CWE-200).
pub fn memory_json(budget: Option<u64>) -> serde_json::Value {
    let m = nexus_ollama::big_model::mem_sample();
    let known = |v: u64| (v > 0).then_some(v);
    serde_json::json!({
        // What loaded models may use together; null = no limit.
        "budget_bytes": budget,
        "total_bytes": known(m.total_phys),
        "available_bytes": known(m.avail_phys),
        "process_bytes": known(m.process_private),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_floor_follows_the_ram_and_unknown_counters_unload_nothing() {
        assert_eq!(default_floor_bytes(8 * GIB), GIB);
        assert_eq!(default_floor_bytes(32 * GIB), 2 * GIB);
        assert_eq!(default_floor_bytes(96 * GIB), 4 * GIB);
        assert!(is_low(96 * GIB, 3 * GIB, 4 * GIB));
        assert!(!is_low(96 * GIB, 5 * GIB, 4 * GIB));
        assert!(!is_low(0, 0, 4 * GIB) && !is_low(96 * GIB, 0, 4 * GIB));
    }

    #[tokio::test]
    async fn a_slot_is_listed_and_emptied_only_when_it_is_free() {
        let clock = UseClock::new();
        let m = std::sync::Mutex::new(None::<Vec<u8>>);
        assert_eq!(slot(&m, "x", Kind::Music, &clock), None);
        assert_eq!(empty(&m).await, None);
        *m.lock().unwrap() = Some(vec![1]);
        let c = slot(&m, "x", Kind::Music, &clock).unwrap();
        assert_eq!((c.nexus_kind, c.nexus_in_use), ("music", false));
        // The guard's thread plays the running generation.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let m = Arc::new(m);
        let m2 = Arc::clone(&m);
        let t = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            held_tx.send(()).unwrap();
            let _ = go_rx.recv();
        });
        held_rx.recv().unwrap();
        assert!(slot(&m, "x", Kind::Music, &clock).unwrap().nexus_in_use);
        assert_eq!(empty(&m).await, Some(false), "a working engine stays");
        go_tx.send(()).unwrap();
        t.join().unwrap();
        assert_eq!(empty(&m).await, Some(true));
        assert_eq!(slot(&m, "x", Kind::Music, &clock), None);
    }

    /// LTX + #589: the picture engines that live outside the app state are listed and ejected by name too. A held
    /// lock stands for a running job, so no weights are needed.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_working_picture_engine_is_listed_and_stays() {
        let state = RuntimeAppState::new(std::env::temp_dir(), Some(512));
        let held = crate::image_diffusion_sana::ENGINE.lock().unwrap();
        let name = Kind::ImageSana.as_str();
        assert!(components(&state)
            .await
            .iter()
            .any(|c| c.name == name && c.nexus_kind == "image" && c.nexus_in_use));
        assert_eq!(eject_component(&state, name).await, Some(false));
        drop(held);
    }
}
