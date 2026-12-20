// =============================================================================
// Security references in this file: CWE-400, CWE-835, CWE-209, CWE-532, NIST SI-10, NIST AC-3, CWE-20 (cited in the comments below).
//
// File: crates/nexus-proxy/src/stagnation.rs
// Purpose: Automatic loop and stagnation escape for tool-using agents (fourth mode CAP-430,
//          2026-12-07). Agents stuck on a problem tend to repeat the same search or edit until
//          their step budget runs out. This module measures how much NEW state each successful
//          tool step adds to the session; when two consecutive steps add nothing
//          (||dH_state|| = 0), it issues a pivot: the stagnating call is refused for the rest of
//          the stagnation period (a forced strategy change) and, when specialist slices are
//          registered, it names the registered slice most orthogonal to the active one.
//
// How state is measured: the session state H is an indicator vector over distinct content
//          units the session has seen (each non-empty, whitespace-normalised line of a step's
//          summary, each extracted fact, each archived artifact id). A unit is identified by
//          its SHA-256 digest, so dH for a step is the number of digests that were not in the
//          set before, and ||dH|| = sqrt(new units). A cache hit or a repeat of the same output
//          therefore has ||dH|| = 0 exactly; there is no threshold to tune.
//
// Opt-in: off unless `NEXUS_STAGNATION_ESCAPE=1|true|on` or `set_enabled(true)` (owner rule
//          2026-12-05: new behaviour in separate opt-in files). When off, `before_call` and
//          `after_call` return at once and the tool pipeline behaves exactly as before.
//
// Inputs:  session id, tool name, canonical args hash (all from the proxy pipeline, which has
//          already validated them), and the pipeline's own response (summary/facts/artifact).
// Outputs: `StepProgress` per step, `Pivot` when the escape fires, a refusal message for a
//          call blocked by an active pivot.
// Trust boundary: tool output is untrusted text; it is only hashed, never parsed or echoed.
//
// Security controls:
//   - CWE-400 / CWE-835: bounded state (MAX_SESSIONS sessions, MAX_UNITS digests per session,
//     MAX_UNIT_BYTES per unit, MAX_UNITS_PER_STEP per step, MAX_SLICES slices, MAX_DIM floats)
//     so neither a flood of sessions nor a huge tool output can grow memory without limit; the
//     escape itself is the CWE-835 (infinite loop) control for agent loops.
//   - CWE-209: refusal messages are fixed text plus the tool name the caller sent; no output.
//   - CWE-532: nothing here logs content; the events module only ever sees ids.
//   - NIST SI-10: env toggle allow-list; slice ids validated (1..=64 chars, [A-Za-z0-9_.:-]).
//   - NIST AC-3 spirit: a pivot only ever refuses calls (fail closed for the stagnant call);
//     it never grants or widens anything.
//
// Dependencies: sha2 (already a nexus-proxy dependency, used for content digests), std.
// Removal: delete this file, its `pub mod` line in lib.rs and the two calls in executor.rs.
// =============================================================================

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

/// Most sessions tracked at once; the oldest-touched session is evicted beyond this (CWE-400).
pub const MAX_SESSIONS: usize = 1024;
/// Most distinct content units remembered per session (CWE-400).
pub const MAX_UNITS: usize = 8192;
/// Most units taken from one step (CWE-400).
pub const MAX_UNITS_PER_STEP: usize = 512;
/// Longest unit hashed; longer lines are hashed on their first bytes only (CWE-400).
pub const MAX_UNIT_BYTES: usize = 4096;
/// Consecutive zero-progress steps that trigger a pivot (the encyclopedia's "2 consecutive").
pub const ZERO_STEPS_TO_PIVOT: u32 = 2;
/// Most registered specialist slices (CWE-400).
pub const MAX_SLICES: usize = 256;
/// Longest slice centroid (CWE-400).
pub const MAX_DIM: usize = 4096;

/// Progress of one successful tool step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepProgress {
    /// Distinct content units this step added to the session state.
    pub new_units: usize,
    /// ||dH_state|| = sqrt(new_units) on the indicator space.
    pub delta_norm: f64,
    /// Consecutive zero-progress steps, including this one.
    pub zero_streak: u32,
    /// Set when this step completed a stagnation streak.
    pub pivot: Option<Pivot>,
}

/// The escape issued after `ZERO_STEPS_TO_PIVOT` zero-progress steps.
#[derive(Debug, Clone, PartialEq)]
pub struct Pivot {
    /// The calls (tool name, canonical args hash) that stagnated; refused until progress resumes.
    pub blocked_calls: Vec<(String, String)>,
    /// Active slice before the pivot (None when no slices are registered).
    pub from_slice: Option<String>,
    /// Registered slice most orthogonal to `from_slice` (smallest |cosine|), now active.
    pub to_slice: Option<String>,
}

#[derive(Default)]
struct SessionState {
    units: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    zero_streak: u32,
    streak_calls: Vec<(String, String)>,
    blocked: HashSet<(String, String)>,
    active_slice: Option<String>,
    touched: u64,
}

#[derive(Default)]
struct Guard {
    sessions: HashMap<String, SessionState>,
    slices: Vec<(String, Vec<f32>)>,
    clock: u64,
}

static ENABLED_OVERRIDE: AtomicU8 = AtomicU8::new(0); // 0 = read env, 1 = on, 2 = off
static ENV_ENABLED: OnceLock<bool> = OnceLock::new();
static GUARD: OnceLock<Mutex<Guard>> = OnceLock::new();
static PIVOTS_ISSUED: AtomicBool = AtomicBool::new(false);

fn guard() -> std::sync::MutexGuard<'static, Guard> {
    // A poisoned lock only means a panic elsewhere mid-update; the state is still bounded and
    // consistent enough to keep refusing stagnant calls, so recover instead of failing open.
    GUARD
        .get_or_init(|| Mutex::new(Guard::default()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// True when the escape is on (explicit `set_enabled` wins over `NEXUS_STAGNATION_ESCAPE`).
pub fn enabled() -> bool {
    match ENABLED_OVERRIDE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => *ENV_ENABLED.get_or_init(|| {
            // SECURITY: allow-list parse of the toggle (NIST SI-10).
            std::env::var("NEXUS_STAGNATION_ESCAPE")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
                .unwrap_or(false)
        }),
    }
}

/// Turns the escape on or off for this process (tests, embedding hosts). Clears all state.
pub fn set_enabled(on: bool) {
    ENABLED_OVERRIDE.store(if on { 1 } else { 2 }, Ordering::Relaxed);
    let mut g = guard();
    g.sessions.clear();
}

/// True once any pivot was issued in this process (for diagnostics; never reset).
pub fn any_pivot_issued() -> bool {
    PIVOTS_ISSUED.load(Ordering::Relaxed)
}

fn valid_slice_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Registers the specialist slices a pivot may rotate to: (slice id, centroid vector).
///
/// All centroids must share one dimension (1..=MAX_DIM), be finite and non-zero.
/// Errors: fixed messages on invalid ids, sizes or values (CWE-20).
pub fn register_slices(slices: Vec<(String, Vec<f32>)>) -> Result<(), &'static str> {
    if slices.len() > MAX_SLICES {
        return Err("too many slices");
    }
    let dim = slices.first().map(|s| s.1.len()).unwrap_or(0);
    for (id, c) in &slices {
        if !valid_slice_id(id) {
            return Err("invalid slice id");
        }
        if c.is_empty() || c.len() > MAX_DIM || c.len() != dim {
            return Err("slice centroids must share one dimension of 1..=4096");
        }
        if c.iter().any(|x| !x.is_finite()) || c.iter().all(|x| *x == 0.0) {
            return Err("slice centroid must be finite and non-zero");
        }
    }
    guard().slices = slices;
    Ok(())
}

/// Sets the session's active slice (must be registered).
pub fn set_active_slice(session: &str, slice: &str) -> Result<(), &'static str> {
    let mut g = guard();
    if !g.slices.iter().any(|(id, _)| id == slice) {
        return Err("unknown slice");
    }
    g.clock += 1;
    let clock = g.clock;
    let st = session_mut(&mut g, session, clock);
    st.active_slice = Some(slice.to_string());
    Ok(())
}

/// The session's active slice, if any.
pub fn active_slice(session: &str) -> Option<String> {
    guard()
        .sessions
        .get(session)
        .and_then(|s| s.active_slice.clone())
}

fn session_mut<'a>(g: &'a mut Guard, session: &str, clock: u64) -> &'a mut SessionState {
    if !g.sessions.contains_key(session) && g.sessions.len() >= MAX_SESSIONS {
        // SECURITY: evict the least recently touched session (CWE-400).
        if let Some(oldest) = g
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.touched)
            .map(|(k, _)| k.clone())
        {
            g.sessions.remove(&oldest);
        }
    }
    let st = g.sessions.entry(session.to_string()).or_default();
    st.touched = clock;
    st
}

fn cosine(a: &[f32], b: &[f32]) -> f64 {
    let (mut dot, mut na, mut nb) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        dot += *x as f64 * *y as f64;
        na += (*x as f64).powi(2);
        nb += (*y as f64).powi(2);
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

/// The registered slice most orthogonal to `current` (smallest |cosine|, ties by registration
/// order), excluding `current` itself. With no current slice, the first registered one.
pub fn orthogonal_slice(slices: &[(String, Vec<f32>)], current: Option<&str>) -> Option<String> {
    let cur = current.and_then(|c| slices.iter().find(|(id, _)| id == c));
    let Some((cur_id, cur_vec)) = cur else {
        return slices.first().map(|(id, _)| id.clone());
    };
    slices
        .iter()
        .filter(|(id, _)| id != cur_id)
        .map(|(id, v)| (id, cosine(cur_vec, v).abs()))
        .fold(None::<(&String, f64)>, |best, (id, c)| match best {
            Some((_, bc)) if bc <= c => best,
            _ => Some((id, c)),
        })
        .map(|(id, _)| id.clone())
}

/// Called before a tool call runs. Returns a fixed refusal message when the call is one that
/// stagnated and progress has not resumed since (the forced strategy pivot).
pub fn before_call(session: &str, tool: &str, args_hash: &str) -> Option<String> {
    if !enabled() {
        return None;
    }
    let g = guard();
    let st = g.sessions.get(session)?;
    if st
        .blocked
        .contains(&(tool.to_string(), args_hash.to_string()))
    {
        // SECURITY: fixed text; tool name is the caller's own, length-capped (CWE-209/117).
        let shown: String = tool.chars().take(64).collect();
        return Some(format!(
            "Stagnation escape: '{shown}' with these arguments made no progress twice in a row; \
             change strategy (different tool or arguments) before retrying"
        ));
    }
    None
}

fn unit_digest(bytes: &[u8]) -> [u8; 32] {
    let take = &bytes[..bytes.len().min(MAX_UNIT_BYTES)];
    Sha256::digest(take).into()
}

/// Content units of one step: normalised non-empty summary lines, facts, artifact id.
pub fn step_units(
    summary: &str,
    facts: &[serde_json::Value],
    artifact: Option<&str>,
) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for line in summary.lines() {
        let norm = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !norm.is_empty() {
            out.push(unit_digest(format!("l:{norm}").as_bytes()));
        }
        if out.len() >= MAX_UNITS_PER_STEP {
            return out;
        }
    }
    for f in facts {
        out.push(unit_digest(format!("f:{f}").as_bytes()));
        if out.len() >= MAX_UNITS_PER_STEP {
            return out;
        }
    }
    if let Some(a) = artifact {
        out.push(unit_digest(format!("a:{a}").as_bytes()));
    }
    out
}

/// Called after a successful tool step with the step's content units. Updates H, the
/// zero-progress streak, and issues a pivot when the streak reaches `ZERO_STEPS_TO_PIVOT`.
/// Returns None when the escape is off.
pub fn after_call(
    session: &str,
    tool: &str,
    args_hash: &str,
    units: &[[u8; 32]],
) -> Option<StepProgress> {
    if !enabled() {
        return None;
    }
    let mut g = guard();
    g.clock += 1;
    let clock = g.clock;
    let slices = g.slices.clone();
    let st = session_mut(&mut g, session, clock);
    let mut new_units = 0usize;
    for u in units.iter().take(MAX_UNITS_PER_STEP) {
        if st.units.insert(*u) {
            new_units += 1;
            st.order.push_back(*u);
            if st.order.len() > MAX_UNITS {
                if let Some(old) = st.order.pop_front() {
                    st.units.remove(&old);
                }
            }
        }
    }
    let call = (tool.to_string(), args_hash.to_string());
    let mut pivot = None;
    if new_units > 0 {
        // Progress resumed: lift earlier pivots so the agent may revisit those calls.
        st.zero_streak = 0;
        st.streak_calls.clear();
        st.blocked.clear();
    } else {
        st.zero_streak += 1;
        if !st.streak_calls.contains(&call) {
            st.streak_calls.push(call);
        }
        if st.zero_streak >= ZERO_STEPS_TO_PIVOT {
            let from = st.active_slice.clone();
            let to = if slices.is_empty() {
                None
            } else {
                orthogonal_slice(&slices, from.as_deref())
            };
            if to.is_some() {
                st.active_slice = to.clone();
            }
            let blocked: Vec<(String, String)> = std::mem::take(&mut st.streak_calls);
            for b in &blocked {
                st.blocked.insert(b.clone());
            }
            st.zero_streak = 0;
            PIVOTS_ISSUED.store(true, Ordering::Relaxed);
            pivot = Some(Pivot {
                blocked_calls: blocked,
                from_slice: from,
                to_slice: to,
            });
        }
    }
    let zero_streak = if pivot.is_some() {
        ZERO_STEPS_TO_PIVOT
    } else {
        st.zero_streak
    };
    Some(StepProgress {
        new_units,
        delta_norm: (new_units as f64).sqrt(),
        zero_streak,
        pivot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orthogonal_pick_prefers_smallest_abs_cosine() {
        let s = vec![
            ("parse".to_string(), vec![1.0, 0.0, 0.0]),
            ("audit".to_string(), vec![0.9, 0.1, 0.0]),
            ("patch".to_string(), vec![0.0, 0.0, -1.0]),
            ("anti".to_string(), vec![-1.0, 0.0, 0.0]),
        ];
        assert_eq!(
            orthogonal_slice(&s, Some("parse")).as_deref(),
            Some("patch")
        );
        assert_eq!(orthogonal_slice(&s, None).as_deref(), Some("parse"));
    }

    #[test]
    fn units_normalise_whitespace() {
        let a = step_units("x  y\n\n z ", &[], None);
        let b = step_units("x y\nz", &[], None);
        assert_eq!(a, b);
        assert_eq!(a.len(), 2);
    }
}
