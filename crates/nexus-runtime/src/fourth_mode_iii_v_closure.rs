// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_iii_v_closure.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / AU-10 / CM-3, NIST SSDF PW.5 / PW.8,
//           OWASP ASVS L2 V5.1 / V12.3, CWE-20 / CWE-22 / CWE-59 / CWE-345 / CWE-347 / CWE-400 / CWE-918
// Purpose: Fourth Model Mode Domains III-V, second pass (2026-12-08, thread "Build fourth-mode new
//          backbones and model growth"): the core capabilities left open by the first pass
//          (fourth_mode_backbones.rs, fourth_mode_growth.rs, fourth_mode_assimilation.rs):
//            CAP-098 two-level concept planning, CAP-114 neural firing telemetry ring,
//            CAP-142 idle / AC-power aware consolidation scheduler, CAP-155 repo immersion brain,
//            CAP-166 recurrent checkpoint ingestion, CAP-177 SEG 6 encoder codecs, CAP-178 chat
//            template -> SEG 5 formatter, CAP-183 shape-graph architecture detection, CAP-184 fact
//            offload to SEG 4 engrams, CAP-190 signed compile-time scorecard, CAP-191 cross-
//            architecture distillation bridge, CAP-193 RoPE base harmonisation, CAP-196 pull-and-
//            transcode pipe, CAP-200 legacy-format projection of .nxm.
//          Opt-in only: nothing in the default runtime calls this module.
// Scope:   unit scale, CPU only (no GPU code, owner rule 2026-12-01 not triggered).
// Inputs:  tensors, checkpoints and source files chosen by the caller; chat templates and remote
//          byte streams are UNTRUSTED.
// Outputs: plans, reports, segment payloads, files under caller-chosen directories.
// Security controls:
//   - SECURITY: explicit caps on every count/size read from input (CWE-400, CWE-770).
//   - SECURITY: repository walks never follow symlinks and stay under the root (CWE-22, CWE-59).
//   - SECURITY: chat templates render in minijinja's sandbox with no loader, no filesystem and a
//     fuel limit, so a hostile template cannot read files or loop forever (CWE-94, CWE-400).
//   - SECURITY: remote pulls verify the sha256 digest before the output is renamed into place and
//     only accept http(s) URLs; nothing partial is left behind on failure (CWE-345, CWE-918).
//   - SECURITY: scorecards are Ed25519-signed (ring) and bound to the model digest (CWE-347).
// Dependencies: ring, sha2, hex, serde, serde_json, minijinja (=3.1.0, new, OSV clean 2026-12-08),
//               nexus-ollama (safetensors reader, .nxm v2 container), nexus-ternary-kernels (ssm.rs).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_growth::{ridge_fit, sha_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}
fn sec(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(msg.into())
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let (mut d, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (x, y) in a.iter().zip(b) {
        d += x * y;
        na += x * x;
        nb += y * y;
    }
    d / (na.sqrt() * nb.sqrt()).max(1e-12)
}

// =============================================================================
// CAP-098 Large-concept-model style two-level generation
// =============================================================================

/// Concept vocabulary: one embedding per concept (sentence / AST block level) and the canonical
/// token expansion the local decoder falls back to when its own expansion fails verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConceptSpace {
    pub dim: usize,
    pub concepts: Vec<Vec<f32>>,
    pub expansions: Vec<Vec<String>>,
}

impl ConceptSpace {
    /// Validates shapes. SECURITY: bounded sizes and finite embeddings (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<()> {
        if self.dim == 0
            || self.dim > 4096
            || self.concepts.is_empty()
            || self.concepts.len() > 65_536
        {
            return Err(bad("concept space: bad sizes"));
        }
        if self.expansions.len() != self.concepts.len() {
            return Err(bad("concept space: one expansion per concept"));
        }
        if self
            .concepts
            .iter()
            .any(|c| c.len() != self.dim || c.iter().any(|v| !v.is_finite()))
        {
            return Err(bad(
                "concept space: embeddings must be finite and dim-sized",
            ));
        }
        Ok(())
    }

    /// Concepts ranked by cosine similarity to `v`, best first.
    pub fn ranked(&self, v: &[f32]) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..self.concepts.len()).collect();
        idx.sort_by(|&a, &b| {
            cosine(&self.concepts[b], v)
                .partial_cmp(&cosine(&self.concepts[a], v))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(&b))
        });
        idx
    }
}

/// Top-level concept backbone: predicts the next concept embedding from the current one in
/// embedding space (a ridge-regressed linear map, the smallest planner that can be checked exactly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConceptPlanner {
    pub dim: usize,
    /// Row-major `dim x (dim + 1)` (last column is the bias).
    pub w: Vec<f32>,
}

impl ConceptPlanner {
    /// Fits the planner on concept-id sequences (transitions `c_t -> c_{t+1}`).
    pub fn fit(space: &ConceptSpace, sequences: &[Vec<usize>], lambda: f64) -> Result<Self> {
        space.validate()?;
        let mut xs = Vec::new();
        let mut ys: Vec<Vec<f32>> = Vec::new();
        for s in sequences {
            for w in s.windows(2) {
                if w[0] >= space.concepts.len() || w[1] >= space.concepts.len() {
                    return Err(bad("planner: concept id out of range"));
                }
                xs.push(space.concepts[w[0]].clone());
                ys.push(space.concepts[w[1]].clone());
            }
        }
        if xs.is_empty() {
            return Err(bad("planner: no transitions"));
        }
        let d = space.dim;
        let mut w = vec![0.0f32; d * (d + 1)];
        for o in 0..d {
            let target: Vec<f32> = ys.iter().map(|y| y[o]).collect();
            let coef = ridge_fit(&xs, &target, lambda)?;
            for (j, c) in coef.iter().enumerate() {
                w[o * (d + 1) + j] = *c as f32;
            }
        }
        Ok(Self { dim: d, w })
    }

    /// Next concept embedding.
    pub fn next(&self, cur: &[f32]) -> Vec<f32> {
        let d = self.dim;
        (0..d)
            .map(|o| {
                (0..d)
                    .map(|j| self.w[o * (d + 1) + j] * cur[j])
                    .sum::<f32>()
                    + self.w[o * (d + 1) + d]
            })
            .collect()
    }
}

/// Output of two-level generation.
#[derive(Debug, Clone, PartialEq)]
pub struct LcmOutput {
    pub concepts: Vec<usize>,
    pub segments: Vec<Vec<String>>,
    /// Segments whose decoder expansion failed verification and used the canonical expansion.
    pub repairs: usize,
}

/// Two-level generation: the planner walks concept space; each planned concept is expanded into
/// tokens by `decoder` and checked by `verify`; a failed expansion is replaced by the concept's
/// canonical expansion so the plan's structure always survives.
///
/// SECURITY: bounded steps (CWE-400); a concept is never emitted twice in a row unless it is the
/// only candidate, which stops fixed-point loops.
pub fn lcm_generate(
    planner: &ConceptPlanner,
    space: &ConceptSpace,
    start: usize,
    end: usize,
    max_concepts: usize,
    mut decoder: impl FnMut(usize, &[f32]) -> Vec<String>,
    verify: impl Fn(usize, &[String]) -> bool,
) -> Result<LcmOutput> {
    space.validate()?;
    if planner.dim != space.dim
        || start >= space.concepts.len()
        || end >= space.concepts.len()
        || max_concepts == 0
        || max_concepts > 4096
    {
        return Err(bad("lcm: bad arguments"));
    }
    let mut out = LcmOutput {
        concepts: Vec::new(),
        segments: Vec::new(),
        repairs: 0,
    };
    let mut cur = start;
    for _ in 0..max_concepts {
        let mut seg = decoder(cur, &space.concepts[cur]);
        if !verify(cur, &seg) {
            seg = space.expansions[cur].clone();
            out.repairs += 1;
        }
        out.concepts.push(cur);
        out.segments.push(seg);
        if cur == end {
            return Ok(out);
        }
        let pred = planner.next(&space.concepts[cur]);
        let ranked = space.ranked(&pred);
        cur = *ranked.iter().find(|&&c| c != cur).unwrap_or(&ranked[0]);
    }
    Ok(out)
}

// =============================================================================
// CAP-114 Sparse activation (neural firing) telemetry ring + binary frames
// =============================================================================

/// One firing record: (layer, cell, activation norm, surprise gradient). 14 bytes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FiringEvent {
    pub layer: u16,
    pub cell: u32,
    pub norm: f32,
    pub surprise: f32,
}

/// Fixed-capacity overwrite-oldest ring. Pushing never allocates and never blocks.
#[derive(Debug, Clone)]
pub struct FiringRing {
    buf: Vec<FiringEvent>,
    start: usize,
    len: usize,
    /// Events overwritten before anyone drained them.
    pub dropped: u64,
    /// Non-finite events refused.
    pub refused: u64,
    /// Frames emitted so far.
    pub seq: u64,
}

/// Largest ring (events) and largest frame (events) accepted. SECURITY: CWE-400.
pub const MAX_RING_EVENTS: usize = 1 << 20;
pub const MAX_FRAME_EVENTS: usize = 1 << 16;
const FIRING_MAGIC: &[u8; 4] = b"NXFT";

impl FiringRing {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 || capacity > MAX_RING_EVENTS {
            return Err(bad("firing ring: capacity out of range"));
        }
        let zero = FiringEvent {
            layer: 0,
            cell: 0,
            norm: 0.0,
            surprise: 0.0,
        };
        Ok(Self {
            buf: vec![zero; capacity],
            start: 0,
            len: 0,
            dropped: 0,
            refused: 0,
            seq: 0,
        })
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// O(1) push; overwrites the oldest event when full.
    pub fn push(&mut self, ev: FiringEvent) {
        if !ev.norm.is_finite() || !ev.surprise.is_finite() {
            self.refused += 1;
            return;
        }
        let cap = self.buf.len();
        if self.len == cap {
            self.buf[self.start] = ev;
            self.start = (self.start + 1) % cap;
            self.dropped += 1;
        } else {
            self.buf[(self.start + self.len) % cap] = ev;
            self.len += 1;
        }
    }
    /// Records the cells of one layer whose activation norm reaches `threshold` (sparse firing).
    /// `activations` is split into consecutive cells of `cell_size` values.
    pub fn record_layer(
        &mut self,
        layer: u16,
        activations: &[f32],
        cell_size: usize,
        threshold: f32,
        surprise: f32,
    ) -> Result<usize> {
        if cell_size == 0 || !activations.len().is_multiple_of(cell_size) {
            return Err(bad("firing: activations must split into whole cells"));
        }
        let mut fired = 0;
        for (i, cell) in activations.chunks(cell_size).enumerate() {
            let norm = cell.iter().map(|v| v * v).sum::<f32>().sqrt();
            if norm >= threshold {
                self.push(FiringEvent {
                    layer,
                    cell: i as u32,
                    norm,
                    surprise,
                });
                fired += 1;
            }
        }
        Ok(fired)
    }
    /// Removes up to `max` oldest events and encodes them as one frame.
    pub fn drain_frame(&mut self, max: usize) -> Vec<u8> {
        let n = self.len.min(max).min(MAX_FRAME_EVENTS);
        let cap = self.buf.len();
        let evs: Vec<FiringEvent> = (0..n).map(|i| self.buf[(self.start + i) % cap]).collect();
        self.start = (self.start + n) % cap;
        self.len -= n;
        self.seq += 1;
        encode_firing_frame(self.seq, self.dropped, &evs)
    }
}

/// Frame: magic, version (1), seq u64, dropped u64, count u32, 14-byte events, 8-byte SHA-256 tag.
pub fn encode_firing_frame(seq: u64, dropped: u64, events: &[FiringEvent]) -> Vec<u8> {
    let mut b = Vec::with_capacity(25 + events.len() * 14 + 8);
    b.extend_from_slice(FIRING_MAGIC);
    b.push(1);
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&dropped.to_le_bytes());
    b.extend_from_slice(&(events.len() as u32).to_le_bytes());
    for e in events {
        b.extend_from_slice(&e.layer.to_le_bytes());
        b.extend_from_slice(&e.cell.to_le_bytes());
        b.extend_from_slice(&e.norm.to_le_bytes());
        b.extend_from_slice(&e.surprise.to_le_bytes());
    }
    let tag = sha2_tag(&b);
    b.extend_from_slice(&tag);
    b
}

fn sha2_tag(b: &[u8]) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(b);
    let mut t = [0u8; 8];
    t.copy_from_slice(&d[..8]);
    t
}

/// Decodes a frame. SECURITY: exact length, magic, version, count cap and checksum (CWE-20, CWE-345).
pub fn decode_firing_frame(b: &[u8]) -> Result<(u64, u64, Vec<FiringEvent>)> {
    if b.len() < 33 || &b[..4] != FIRING_MAGIC || b[4] != 1 {
        return Err(bad("firing frame: bad header"));
    }
    let count = u32::from_le_bytes(b[21..25].try_into().map_err(|_| bad("frame"))?) as usize;
    if count > MAX_FRAME_EVENTS || b.len() != 25 + count * 14 + 8 {
        return Err(bad("firing frame: bad length"));
    }
    let body = &b[..b.len() - 8];
    if sha2_tag(body)[..] != b[b.len() - 8..] {
        return Err(sec("firing frame: checksum mismatch"));
    }
    let seq = u64::from_le_bytes(b[5..13].try_into().map_err(|_| bad("frame"))?);
    let dropped = u64::from_le_bytes(b[13..21].try_into().map_err(|_| bad("frame"))?);
    let mut evs = Vec::with_capacity(count);
    for c in b[25..25 + count * 14].as_chunks::<14>().0 {
        evs.push(FiringEvent {
            layer: u16::from_le_bytes([c[0], c[1]]),
            cell: u32::from_le_bytes([c[2], c[3], c[4], c[5]]),
            norm: f32::from_le_bytes([c[6], c[7], c[8], c[9]]),
            surprise: f32::from_le_bytes([c[10], c[11], c[12], c[13]]),
        });
    }
    Ok((seq, dropped, evs))
}

/// Frame pacer: at most `fps` frames per second (1..=240).
#[derive(Debug, Clone)]
pub struct FramePacer {
    interval: Duration,
    next: Option<Instant>,
}

impl FramePacer {
    pub fn new(fps: u32) -> Result<Self> {
        if !(1..=240).contains(&fps) {
            return Err(bad("pacer: fps must be 1..=240"));
        }
        Ok(Self {
            interval: Duration::from_nanos(1_000_000_000 / fps as u64),
            next: None,
        })
    }
    /// True when a frame is due at `now`; schedules the next one on a fixed grid (no drift).
    pub fn due(&mut self, now: Instant) -> bool {
        match self.next {
            None => {
                self.next = Some(now + self.interval);
                true
            }
            Some(t) if now >= t => {
                let mut n = t + self.interval;
                while n <= now {
                    n += self.interval;
                }
                self.next = Some(n);
                true
            }
            _ => false,
        }
    }
}

/// One Server-Sent-Events record carrying a frame (base64), for the desktop telemetry stream.
pub fn firing_sse_event(frame: &[u8]) -> String {
    use base64::Engine;
    format!(
        "event: firing\ndata: {}\n\n",
        base64::engine::general_purpose::STANDARD.encode(frame)
    )
}

// =============================================================================
// CAP-142 Idle / AC-power aware background consolidation scheduler
// =============================================================================

/// One reading of the machine's power and input state. `None` = unknown on this OS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PowerSample {
    pub on_ac: Option<bool>,
    pub idle_ms: Option<u64>,
}

/// Source of power/idle readings (the OS, or a test double).
pub trait PowerProbe: Send + Sync {
    fn sample(&self) -> PowerSample;
}

/// Reads the real OS state: Windows `GetSystemPowerStatus` + `GetLastInputInfo`; Linux
/// `/sys/class/power_supply/*/online` for mains (no portable idle source, so idle is unknown).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPowerProbe;

impl PowerProbe for SystemPowerProbe {
    fn sample(&self) -> PowerSample {
        system_power_sample()
    }
}

#[cfg(windows)]
fn system_power_sample() -> PowerSample {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut s = PowerSample::default();
    // SAFETY: plain out-parameter structs owned by this frame; the APIs only write into them.
    unsafe {
        let mut ps: SYSTEM_POWER_STATUS = std::mem::zeroed();
        if GetSystemPowerStatus(&mut ps) != 0 {
            s.on_ac = match ps.ACLineStatus {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            };
        }
        let mut li = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut li) != 0 {
            s.idle_ms = Some(GetTickCount().wrapping_sub(li.dwTime) as u64);
        }
    }
    s
}

#[cfg(not(windows))]
fn system_power_sample() -> PowerSample {
    let mut s = PowerSample::default();
    let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") else {
        return s;
    };
    for e in rd.flatten().take(64) {
        let p = e.path();
        let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
        if kind.trim() == "Mains" {
            if let Ok(v) = std::fs::read_to_string(p.join("online")) {
                let on = v.trim() == "1";
                s.on_ac = Some(s.on_ac.unwrap_or(false) || on);
            }
        }
    }
    s
}

/// When background consolidation may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationPolicy {
    /// Minimum time since the last keyboard/mouse input.
    pub min_idle_ms: u64,
    /// Pause on battery.
    pub require_ac: bool,
    /// What to do when the OS cannot tell (servers, Linux without a session): run or not.
    pub run_when_unknown: bool,
    /// Watcher poll interval in microseconds (500..=5000).
    pub poll_us: u64,
}

impl ConsolidationPolicy {
    /// Decision for one sample. Fail-closed by default: unknown state blocks unless allowed.
    pub fn allows(&self, s: PowerSample) -> bool {
        let ac_ok = match (self.require_ac, s.on_ac) {
            (false, _) => true,
            (true, Some(v)) => v,
            (true, None) => self.run_when_unknown,
        };
        let idle_ok = match s.idle_ms {
            Some(ms) => ms >= self.min_idle_ms,
            None => self.run_when_unknown,
        };
        ac_ok && idle_ok
    }
}

/// Background watcher that flips a pause flag the worker checks between work items.
pub struct ConsolidationScheduler {
    pause: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    changes: Arc<AtomicU64>,
    watcher: Option<std::thread::JoinHandle<()>>,
}

/// What the worker did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsolidationReport {
    pub completed: usize,
    pub pauses: usize,
    /// When the worker observed each pause (to measure pause latency).
    pub paused_at: Vec<Instant>,
}

impl ConsolidationScheduler {
    /// Starts the watcher thread. SECURITY: poll interval is bounded (CWE-400).
    pub fn start(probe: Arc<dyn PowerProbe>, policy: ConsolidationPolicy) -> Result<Self> {
        if !(500..=5000).contains(&policy.poll_us) {
            return Err(bad("scheduler: poll_us must be 500..=5000"));
        }
        let pause = Arc::new(AtomicBool::new(!policy.allows(probe.sample())));
        let stop = Arc::new(AtomicBool::new(false));
        let changes = Arc::new(AtomicU64::new(0));
        let (p, s, c) = (pause.clone(), stop.clone(), changes.clone());
        let watcher = std::thread::Builder::new()
            .name("nx-consolidation-watch".into())
            .spawn(move || {
                while !s.load(Ordering::Acquire) {
                    let want_pause = !policy.allows(probe.sample());
                    if p.swap(want_pause, Ordering::AcqRel) != want_pause {
                        c.fetch_add(1, Ordering::Relaxed);
                    }
                    std::thread::sleep(Duration::from_micros(policy.poll_us));
                }
            })
            .map_err(RuntimeError::Io)?;
        Ok(Self {
            pause,
            stop,
            changes,
            watcher: Some(watcher),
        })
    }
    pub fn paused(&self) -> bool {
        self.pause.load(Ordering::Acquire)
    }
    pub fn state_changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }
    /// Runs items one at a time, waiting while paused. `deadline` bounds the whole run.
    pub fn run<T>(
        &self,
        items: impl IntoIterator<Item = T>,
        mut work: impl FnMut(T),
        deadline: Duration,
    ) -> ConsolidationReport {
        let t0 = Instant::now();
        let mut rep = ConsolidationReport::default();
        for item in items {
            let mut was_paused = false;
            while self.paused() {
                if !was_paused {
                    rep.pauses += 1;
                    rep.paused_at.push(Instant::now());
                    was_paused = true;
                }
                if t0.elapsed() > deadline {
                    return rep;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            if t0.elapsed() > deadline {
                return rep;
            }
            work(item);
            rep.completed += 1;
        }
        rep
    }
}

impl Drop for ConsolidationScheduler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.watcher.take() {
            let _ = h.join();
        }
    }
}

/// Test double / manual probe: state set by the caller.
#[derive(Debug, Default)]
pub struct ManualPowerProbe {
    pub state: Mutex<PowerSample>,
}

impl PowerProbe for ManualPowerProbe {
    fn sample(&self) -> PowerSample {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// =============================================================================
// CAP-155 Repo immersion: call graph, masked-call model, test impact, .nxskill capsule
// =============================================================================

/// Walk limits. SECURITY: bounded work on untrusted trees (CWE-400).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for RepoLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_bytes: 2 << 20,
            max_total_bytes: 512 << 20,
        }
    }
}

/// One function found in the repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFn {
    pub name: String,
    pub file: String,
    pub is_test: bool,
    /// Call sites in body order: (callee, previous two tokens).
    pub calls: Vec<(String, String, String)>,
}

/// The compiled "repo brain" (serialised as a `.nxskill` capsule).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RepoBrain {
    pub fns: Vec<RepoFn>,
    /// (prev2, prev1) -> callee -> count.
    pub context: BTreeMap<String, BTreeMap<String, u32>>,
    /// file -> callee -> count.
    pub file_prior: BTreeMap<String, BTreeMap<String, u32>>,
    /// callee -> count (global prior).
    pub global: BTreeMap<String, u32>,
    /// prev1 -> callee -> count (back-off when the two-token context is unseen).
    pub context1: BTreeMap<String, BTreeMap<String, u32>>,
    /// Per function (same order as `fns`): callee -> count of its visible (not held-out) calls.
    pub fn_prior: Vec<BTreeMap<String, u32>>,
}

const RUST_KW: &[&str] = &[
    "if", "while", "for", "match", "return", "fn", "let", "loop", "Some", "Ok", "Err", "None",
    "as", "in", "move", "unsafe", "impl", "where", "mut", "ref", "pub", "use", "mod", "struct",
    "enum", "type", "const", "static", "self", "Self", "super", "crate", "async", "await", "dyn",
    "else", "true", "false", "break", "continue", "def", "elif", "not", "and", "or", "lambda",
    "with", "assert", "print", "class", "yield", "pass", "raise", "try", "except", "finally", "is",
    "from", "import", "global",
];

/// Tiny lexer: identifiers, numbers and single punctuation; skips comments and string literals.
pub fn lex_source(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/')
            || c == b'#' && b.get(i + 1) != Some(&b'[')
        {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
        } else if c == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
            out.push("\"\"".into());
        } else if c.is_ascii_alphanumeric() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(src[s..i].to_string());
        } else {
            out.push((c as char).to_string());
            i += 1;
        }
    }
    out
}

/// Extracts functions and their call sites from a token stream (Rust `fn` with brace bodies,
/// Python `def` with the body ending at the next top-level `def`).
pub fn extract_functions(file: &str, toks: &[String]) -> Vec<RepoFn> {
    let mut fns = Vec::new();
    let mut i = 0;
    while i + 2 < toks.len() {
        let is_rust = toks[i] == "fn";
        let is_py = toks[i] == "def";
        if (is_rust || is_py)
            && toks[i + 1]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || c == '_')
        {
            let name = toks[i + 1].clone();
            // test marker: `#[test]` just before (lexed as `#`,`[`,`test`,`]`) or python `test_` prefix
            let is_test = (i >= 2 && toks[i.saturating_sub(4)..i].iter().any(|t| t == "test"))
                || (is_py && name.starts_with("test_"));

            let (body_start, body_end) = if is_rust {
                let Some(open) = toks[i..]
                    .iter()
                    .position(|t| t == "{" || t == ";")
                    .map(|p| p + i)
                else {
                    break;
                };
                if toks[open] == ";" {
                    i = open + 1;
                    continue;
                }
                let mut depth = 0i32;
                let mut j = open;
                while j < toks.len() {
                    if toks[j] == "{" {
                        depth += 1;
                    } else if toks[j] == "}" {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                (open + 1, j.min(toks.len()))
            } else {
                (
                    i + 2,
                    toks[i + 2..]
                        .iter()
                        .position(|t| t == "def")
                        .map(|p| p + i + 2)
                        .unwrap_or(toks.len()),
                )
            };
            let mut calls = Vec::new();
            for k in body_start..body_end.saturating_sub(1) {
                let t = &toks[k];
                if toks[k + 1] == "("
                    && t.chars()
                        .next()
                        .is_some_and(|c| c.is_alphabetic() || c == '_')
                    && !RUST_KW.contains(&t.as_str())
                {
                    let p1 = if k >= 1 {
                        toks[k - 1].clone()
                    } else {
                        String::new()
                    };
                    let p2 = if k >= 2 {
                        toks[k - 2].clone()
                    } else {
                        String::new()
                    };
                    calls.push((t.clone(), p2, p1));
                }
            }
            fns.push(RepoFn {
                name,
                file: file.to_string(),
                is_test,
                calls,
            });
            i = if is_rust { body_start } else { i + 2 };
        } else {
            i += 1;
        }
    }
    fns
}

/// Walks `root` (no symlinks), reading files with the given extensions within `limits`.
/// SECURITY: symlinks skipped (CWE-59); every path stays under the canonical root (CWE-22).
pub fn collect_source_files(
    root: &Path,
    exts: &[&str],
    limits: RepoLimits,
) -> Result<Vec<(String, String)>> {
    let root = root.canonicalize()?;
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let ft = e.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let p = e.path();
            if ft.is_dir() {
                let n = e.file_name();
                let n = n.to_string_lossy();
                if n.starts_with('.') || n == "target" || n == "node_modules" {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file()
                && p.extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| exts.contains(&x))
            {
                let len = e.metadata()?.len();
                if len > limits.max_file_bytes {
                    continue;
                }
                total += len;
                if total > limits.max_total_bytes || out.len() >= limits.max_files {
                    return Err(sec("repo immersion: size limits reached"));
                }
                let rel = p
                    .strip_prefix(&root)
                    .map_err(|_| sec("path escaped root"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((
                    rel,
                    String::from_utf8_lossy(&std::fs::read(&p)?).into_owned(),
                ));
            }
        }
    }
    Ok(out)
}

impl RepoBrain {
    /// Builds the brain from (file, source) pairs. `hold_out` call sites (by (fn index, call index))
    /// are excluded from the statistics so they can be used as masked-prediction questions.
    pub fn build(files: &[(String, String)], hold_out: &BTreeSet<(usize, usize)>) -> Self {
        let mut b = RepoBrain::default();
        for (f, src) in files {
            b.fns.extend(extract_functions(f, &lex_source(src)));
        }
        b.fn_prior = vec![BTreeMap::new(); b.fns.len()];
        for (fi, func) in b.fns.iter().enumerate() {
            for (ci, (callee, p2, p1)) in func.calls.iter().enumerate() {
                if hold_out.contains(&(fi, ci)) {
                    continue;
                }
                *b.fn_prior[fi].entry(callee.clone()).or_default() += 1;
                *b.context1
                    .entry(p1.clone())
                    .or_default()
                    .entry(callee.clone())
                    .or_default() += 1;
                *b.context
                    .entry(format!("{p2}\u{1f}{p1}"))
                    .or_default()
                    .entry(callee.clone())
                    .or_default() += 1;
                *b.file_prior
                    .entry(func.file.clone())
                    .or_default()
                    .entry(callee.clone())
                    .or_default() += 1;
                *b.global.entry(callee.clone()).or_default() += 1;
            }
        }
        b
    }

    /// Predicts a masked callee from its two preceding tokens, the file it is in and (when
    /// given) the other visible calls of the same function (`fn_index` into `fns`).
    pub fn predict_masked_call(
        &self,
        file: &str,
        fn_index: Option<usize>,
        p2: &str,
        p1: &str,
    ) -> Option<String> {
        let mut score: BTreeMap<&str, f64> = BTreeMap::new();
        if let Some(m) = self.context.get(&format!("{p2}\u{1f}{p1}")) {
            for (k, v) in m {
                *score.entry(k).or_default() += 10.0 * *v as f64;
            }
        }
        if let Some(m) = self.context1.get(p1) {
            let tot: u32 = m.values().sum();
            for (k, v) in m {
                *score.entry(k).or_default() += 2.0 * *v as f64 / tot.max(1) as f64;
            }
        }
        if let Some(m) = fn_index.and_then(|i| self.fn_prior.get(i)) {
            for (k, v) in m {
                *score.entry(k).or_default() += 2.0 * *v as f64;
            }
        }
        if let Some(m) = self.file_prior.get(file) {
            for (k, v) in m {
                *score.entry(k).or_default() += *v as f64;
            }
        }
        if score.is_empty() {
            return self
                .global
                .iter()
                .max_by_key(|(_, v)| **v)
                .map(|(k, _)| k.clone());
        }
        score
            .into_iter()
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(k, _)| k.to_string())
    }

    /// Tests whose call-graph closure reaches `fn_name` (which tests a change to it can break).
    pub fn tests_affected_by(&self, fn_name: &str) -> BTreeSet<String> {
        let mut callers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for f in &self.fns {
            for (c, _, _) in &f.calls {
                callers
                    .entry(c.as_str())
                    .or_default()
                    .insert(f.name.as_str());
            }
        }
        let tests: BTreeSet<&str> = self
            .fns
            .iter()
            .filter(|f| f.is_test)
            .map(|f| f.name.as_str())
            .collect();
        let mut seen = BTreeSet::new();
        let mut stack = vec![fn_name];
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                continue;
            }
            if let Some(cs) = callers.get(n) {
                stack.extend(cs.iter().copied());
            }
        }
        seen.into_iter()
            .filter(|n| tests.contains(n))
            .map(String::from)
            .collect()
    }

    /// Writes the brain as a `.nxskill` capsule (JSON + SHA-256 header line); returns the digest.
    /// SECURITY: capsule capped at 64 MiB; atomic temp + rename (CWE-400, CWE-367).
    pub fn save_capsule(&self, path: &Path) -> Result<String> {
        let body = serde_json::to_vec(self)?;
        if body.len() > 64 << 20 {
            return Err(sec("repo capsule larger than 64 MiB"));
        }
        let digest = sha_hex("NX-REPO-BRAIN-V1", &[&body]);
        let mut out = format!("nxskill repo-brain v1 sha256={digest}\n").into_bytes();
        out.extend_from_slice(&body);
        let tmp = path.with_extension("partial");
        std::fs::write(&tmp, &out)?;
        std::fs::rename(&tmp, path)?;
        Ok(digest)
    }

    /// Loads and verifies a capsule.
    pub fn load_capsule(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        if bytes.len() > (64 << 20) + 128 {
            return Err(sec("capsule too large"));
        }
        let nl = bytes
            .iter()
            .position(|b| *b == b'\n')
            .ok_or_else(|| bad("capsule header"))?;
        let header = std::str::from_utf8(&bytes[..nl]).map_err(|_| bad("capsule header"))?;
        let want = header
            .strip_prefix("nxskill repo-brain v1 sha256=")
            .ok_or_else(|| bad("capsule header"))?;
        let body = &bytes[nl + 1..];
        if sha_hex("NX-REPO-BRAIN-V1", &[body]) != want {
            return Err(sec("capsule digest mismatch"));
        }
        Ok(serde_json::from_slice(body)?)
    }
}

// =============================================================================
// CAP-166 Recurrent / state-space checkpoint ingestion (Mamba, Mamba-2, RWKV-7, Griffin, Zamba, Jamba)
// =============================================================================

/// Recurrent family recognised from a checkpoint's tensor names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecurrentFamily {
    Mamba1,
    Mamba2,
    Rwkv7,
    Griffin,
    Zamba,
    Jamba,
}

/// Operator a layer maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecurrentOp {
    Mamba1Ssm,
    Mamba2Ssd,
    Rwkv7TimeMix,
    RgLru,
    Attention,
}

/// One layer of the mapped execution plan: operator and role -> tensor name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurrentLayerPlan {
    pub index: usize,
    pub op: RecurrentOp,
    pub tensors: BTreeMap<String, String>,
}

/// Detects the family from tensor names (HF transformers and BlinkDL RWKV layouts).
pub fn detect_recurrent_family(names: &[String]) -> Option<RecurrentFamily> {
    let has = |pat: &str| names.iter().any(|n| n.contains(pat));
    let attention = has("self_attn.q_proj") || has(".attn.q_proj");
    if has("rg_lru.recurrent_param") {
        return Some(RecurrentFamily::Griffin);
    }
    if (has("att.w0") || has("attn.w0")) && (has("att.k_k") || has("attn.k_k")) {
        return Some(RecurrentFamily::Rwkv7);
    }
    let mamba1 = has("x_proj.weight") && has("A_log");
    let mamba2 = has("A_log") && has("dt_bias") && !has("x_proj.weight");
    match (mamba1, mamba2, attention) {
        (true, _, true) => Some(RecurrentFamily::Jamba),
        (_, true, true) => Some(RecurrentFamily::Zamba),
        (true, _, false) => Some(RecurrentFamily::Mamba1),
        (_, true, false) => Some(RecurrentFamily::Mamba2),
        _ => None,
    }
}

fn layer_index(name: &str) -> Option<usize> {
    let parts: Vec<&str> = name.split('.').collect();
    parts
        .windows(2)
        .find(|w| w[0] == "layers" || w[0] == "blocks")
        .and_then(|w| w[1].parse().ok())
}

/// Maps every layer of a recurrent checkpoint to an operator and its tensors.
/// SECURITY: at most 4096 layers; a layer with a mixer but missing tensors is refused (CWE-20).
pub fn plan_recurrent_checkpoint(
    names: &[String],
) -> Result<(RecurrentFamily, Vec<RecurrentLayerPlan>)> {
    let fam = detect_recurrent_family(names)
        .ok_or_else(|| bad("not a recognised recurrent checkpoint"))?;
    let mut layers: BTreeMap<usize, RecurrentLayerPlan> = BTreeMap::new();
    for n in names {
        let Some(i) = layer_index(n) else { continue };
        if i >= 4096 {
            return Err(bad("too many layers"));
        }
        let (op, role) = if let Some(r) = n.split("rg_lru.").nth(1) {
            (RecurrentOp::RgLru, r.to_string())
        } else if n.contains("self_attn.")
            || n.contains(".attn.q_proj")
            || n.contains(".attn.k_proj") && !n.contains("k_k")
        {
            (
                RecurrentOp::Attention,
                n.rsplit("self_attn.").next().unwrap_or(n).to_string(),
            )
        } else if let Some(r) = n
            .split(".att.")
            .nth(1)
            .or_else(|| n.split(".attn.").nth(1))
            .filter(|_| fam == RecurrentFamily::Rwkv7)
        {
            (RecurrentOp::Rwkv7TimeMix, r.to_string())
        } else if let Some(r) = n
            .split(".mixer.")
            .nth(1)
            .or_else(|| n.split(".mamba.").nth(1))
        {
            let op = if names
                .iter()
                .any(|m| layer_index(m) == Some(i) && m.contains("x_proj"))
            {
                RecurrentOp::Mamba1Ssm
            } else {
                RecurrentOp::Mamba2Ssd
            };
            (op, r.to_string())
        } else {
            continue;
        };
        let e = layers.entry(i).or_insert(RecurrentLayerPlan {
            index: i,
            op,
            tensors: BTreeMap::new(),
        });
        if e.op != RecurrentOp::Attention || op == RecurrentOp::Attention {
            e.op = op;
        }
        e.tensors.insert(role, n.clone());
    }
    for l in layers.values() {
        let need: &[&str] = match l.op {
            RecurrentOp::Mamba1Ssm => &[
                "in_proj.weight",
                "conv1d.weight",
                "x_proj.weight",
                "dt_proj.weight",
                "A_log",
                "D",
                "out_proj.weight",
            ],
            RecurrentOp::Mamba2Ssd => &[
                "in_proj.weight",
                "conv1d.weight",
                "dt_bias",
                "A_log",
                "D",
                "norm.weight",
                "out_proj.weight",
            ],
            RecurrentOp::RgLru => &[
                "recurrent_param",
                "input_gate_weight",
                "input_gate_bias",
                "recurrent_gate_weight",
                "recurrent_gate_bias",
            ],
            RecurrentOp::Rwkv7TimeMix => &["w0", "w1", "w2", "a0", "a1", "a2", "k_k", "k_a", "r_k"],
            RecurrentOp::Attention => &[],
        };
        if let Some(m) = need.iter().find(|r| !l.tensors.contains_key(**r)) {
            return Err(bad(format!("layer {}: missing tensor {m}", l.index)));
        }
    }
    Ok((fam, layers.into_values().collect()))
}

fn matvec_rm(w: &[f32], rows: usize, cols: usize, x: &[f32]) -> Vec<f32> {
    (0..rows)
        .map(|r| {
            w[r * cols..(r + 1) * cols]
                .iter()
                .zip(x)
                .map(|(a, b)| a * b)
                .sum()
        })
        .collect()
}

/// A Mamba-1 mixer loaded from HF tensor names, executed with `nexus_ternary_kernels::ssm_step`.
#[derive(Debug, Clone)]
pub struct Mamba1Mixer {
    pub d_model: usize,
    pub d_inner: usize,
    pub d_state: usize,
    pub d_conv: usize,
    pub dt_rank: usize,
    in_proj: Vec<f32>,
    conv_w: Vec<f32>,
    conv_b: Option<Vec<f32>>,
    x_proj: Vec<f32>,
    dt_proj: Vec<f32>,
    dt_bias: Option<Vec<f32>>,
    a_log: Vec<f32>,
    d_skip: Vec<f32>,
    out_proj: Vec<f32>,
}

/// Reads a tensor and checks its shape. SECURITY: shape must match exactly (CWE-20, CWE-125).
fn read_shaped(
    m: &nexus_ollama::safetensors::SafetensorsModel,
    name: &str,
    want: &[usize],
) -> Result<Vec<f32>> {
    let info = m
        .tensor_info(name)
        .ok_or_else(|| bad(format!("missing tensor {name}")))?;
    let flat: Vec<usize> = info.shape.iter().copied().filter(|d| *d != 1).collect();
    let want_flat: Vec<usize> = want.iter().copied().filter(|d| *d != 1).collect();
    if flat != want_flat {
        return Err(bad(format!(
            "tensor {name}: shape {:?}, expected {want:?}",
            info.shape
        )));
    }
    Ok(m.read_tensor_f32(name)?)
}

impl Mamba1Mixer {
    /// Loads layer `prefix` (e.g. `backbone.layers.0.mixer.`); dimensions come from the shapes.
    pub fn load(m: &nexus_ollama::safetensors::SafetensorsModel, prefix: &str) -> Result<Self> {
        let ip = m
            .tensor_info(&format!("{prefix}in_proj.weight"))
            .ok_or_else(|| bad("in_proj missing"))?;
        let al = m
            .tensor_info(&format!("{prefix}A_log"))
            .ok_or_else(|| bad("A_log missing"))?;
        let dp = m
            .tensor_info(&format!("{prefix}dt_proj.weight"))
            .ok_or_else(|| bad("dt_proj missing"))?;
        let cw = m
            .tensor_info(&format!("{prefix}conv1d.weight"))
            .ok_or_else(|| bad("conv1d missing"))?;
        if ip.shape.len() != 2 || al.shape.len() != 2 || dp.shape.len() != 2 {
            return Err(bad("mamba1: bad ranks"));
        }
        let (d_inner, d_state, dt_rank, d_model) =
            (al.shape[0], al.shape[1], dp.shape[1], ip.shape[1]);
        let d_conv = *cw.shape.last().unwrap_or(&0);
        if ip.shape[0] != 2 * d_inner
            || d_inner == 0
            || d_state == 0
            || d_conv == 0
            || d_inner > 1 << 16
            || d_model > 1 << 16
        {
            return Err(bad("mamba1: inconsistent dimensions"));
        }
        let opt = |n: &str, want: &[usize]| -> Result<Option<Vec<f32>>> {
            if m.tensor_info(&format!("{prefix}{n}")).is_some() {
                Ok(Some(read_shaped(m, &format!("{prefix}{n}"), want)?))
            } else {
                Ok(None)
            }
        };
        Ok(Self {
            d_model,
            d_inner,
            d_state,
            d_conv,
            dt_rank,
            in_proj: read_shaped(
                m,
                &format!("{prefix}in_proj.weight"),
                &[2 * d_inner, d_model],
            )?,
            conv_w: read_shaped(m, &format!("{prefix}conv1d.weight"), &[d_inner, 1, d_conv])?,
            conv_b: opt("conv1d.bias", &[d_inner])?,
            x_proj: read_shaped(
                m,
                &format!("{prefix}x_proj.weight"),
                &[dt_rank + 2 * d_state, d_inner],
            )?,
            dt_proj: read_shaped(m, &format!("{prefix}dt_proj.weight"), &[d_inner, dt_rank])?,
            dt_bias: opt("dt_proj.bias", &[d_inner])?,
            a_log: read_shaped(m, &format!("{prefix}A_log"), &[d_inner, d_state])?,
            d_skip: read_shaped(m, &format!("{prefix}D"), &[d_inner])?,
            out_proj: read_shaped(m, &format!("{prefix}out_proj.weight"), &[d_model, d_inner])?,
        })
    }

    /// Runs a token sequence through the mixer (O(1) state per step).
    pub fn forward_seq(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let mut st = nexus_ternary_kernels::ssm::SsmLayerState::new(
            self.d_inner,
            self.d_conv,
            self.d_state,
        )?;
        let w = nexus_ternary_kernels::ssm::SsmWeights {
            conv_weight: &self.conv_w,
            conv_bias: self.conv_b.as_deref(),
            x_proj_weight: &self.x_proj,
            dt_proj_weight: &self.dt_proj,
            dt_proj_bias: self.dt_bias.as_deref(),
            a_log: &self.a_log,
            d_skip: &self.d_skip,
            dt_rank: self.dt_rank,
        };
        let mut outs = Vec::with_capacity(xs.len());
        for x in xs {
            if x.len() != self.d_model {
                return Err(bad("mamba1: token width"));
            }
            let xz = matvec_rm(&self.in_proj, 2 * self.d_inner, self.d_model, x);
            let mut y = vec![0.0f32; self.d_inner];
            nexus_ternary_kernels::ssm::ssm_step(
                &xz[..self.d_inner],
                &xz[self.d_inner..],
                &w,
                &mut st,
                &mut y,
            )?;
            outs.push(matvec_rm(&self.out_proj, self.d_model, self.d_inner, &y));
        }
        Ok(outs)
    }
}

/// A Mamba-2 mixer from HF tensor names, executed with `nexus_ternary_kernels::mamba2_step`.
#[derive(Debug, Clone)]
pub struct Mamba2Mixer {
    pub d_model: usize,
    pub d_inner: usize,
    pub d_state: usize,
    pub d_conv: usize,
    pub n_head: usize,
    pub n_group: usize,
    in_proj: Vec<f32>,
    conv_w: Vec<f32>,
    conv_b: Option<Vec<f32>>,
    dt_bias: Vec<f32>,
    a: Vec<f32>,
    d_skip: Vec<f32>,
    norm: Vec<f32>,
    out_proj: Vec<f32>,
    eps: f32,
}

impl Mamba2Mixer {
    /// Loads a Mamba-2 mixer; `n_group` and `eps` come from the model config.
    pub fn load(
        m: &nexus_ollama::safetensors::SafetensorsModel,
        prefix: &str,
        n_group: usize,
        eps: f32,
    ) -> Result<Self> {
        let ip = m
            .tensor_info(&format!("{prefix}in_proj.weight"))
            .ok_or_else(|| bad("in_proj missing"))?
            .shape
            .clone();
        let n_head = m
            .tensor_info(&format!("{prefix}A_log"))
            .ok_or_else(|| bad("A_log missing"))?
            .shape[0];
        let d_inner = m
            .tensor_info(&format!("{prefix}norm.weight"))
            .ok_or_else(|| bad("norm missing"))?
            .shape[0];
        let cw = m
            .tensor_info(&format!("{prefix}conv1d.weight"))
            .ok_or_else(|| bad("conv missing"))?
            .shape
            .clone();
        let (conv_ch, d_conv) = (cw[0], *cw.last().unwrap_or(&0));
        if n_group == 0
            || ip.len() != 2
            || conv_ch < d_inner
            || (conv_ch - d_inner) % (2 * n_group) != 0
        {
            return Err(bad("mamba2: inconsistent dimensions"));
        }
        let d_state = (conv_ch - d_inner) / (2 * n_group);
        let d_model = ip[1];
        if ip[0] != d_inner + conv_ch + n_head || d_state == 0 || d_model > 1 << 16 {
            return Err(bad("mamba2: in_proj rows do not match z|xBC|dt"));
        }
        let a_log = read_shaped(m, &format!("{prefix}A_log"), &[n_head])?;
        Ok(Self {
            d_model,
            d_inner,
            d_state,
            d_conv,
            n_head,
            n_group,
            in_proj: read_shaped(m, &format!("{prefix}in_proj.weight"), &ip)?,
            conv_w: read_shaped(m, &format!("{prefix}conv1d.weight"), &[conv_ch, 1, d_conv])?,
            conv_b: if m.tensor_info(&format!("{prefix}conv1d.bias")).is_some() {
                Some(read_shaped(m, &format!("{prefix}conv1d.bias"), &[conv_ch])?)
            } else {
                None
            },
            dt_bias: read_shaped(m, &format!("{prefix}dt_bias"), &[n_head])?,
            // HF stores A_log; the kernel takes A = -exp(A_log) (the GGUF convention).
            a: a_log.iter().map(|v| -v.exp()).collect(),
            d_skip: read_shaped(m, &format!("{prefix}D"), &[n_head])?,
            norm: read_shaped(m, &format!("{prefix}norm.weight"), &[d_inner])?,
            out_proj: read_shaped(m, &format!("{prefix}out_proj.weight"), &[d_model, d_inner])?,
            eps,
        })
    }

    pub fn forward_seq(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let conv_ch = self.d_inner + 2 * self.n_group * self.d_state;
        let mut st = nexus_ternary_kernels::ssm::SsmLayerState::new_mamba2(
            self.d_inner,
            conv_ch,
            self.d_conv,
            self.d_state,
        )?;
        let w = nexus_ternary_kernels::ssm::Mamba2Weights {
            conv_weight: &self.conv_w,
            conv_bias: self.conv_b.as_deref(),
            dt_bias: &self.dt_bias,
            a: &self.a,
            d_skip: &self.d_skip,
            norm_weight: &self.norm,
            n_head: self.n_head,
            n_group: self.n_group,
            eps: self.eps,
        };
        let rows = self.d_inner + conv_ch + self.n_head;
        let mut outs = Vec::new();
        for x in xs {
            if x.len() != self.d_model {
                return Err(bad("mamba2: token width"));
            }
            let zx = matvec_rm(&self.in_proj, rows, self.d_model, x);
            let mut y = vec![0.0f32; self.d_inner];
            nexus_ternary_kernels::ssm::mamba2_step(&zx, &w, &mut st, &mut y)?;
            outs.push(matvec_rm(&self.out_proj, self.d_model, self.d_inner, &y));
        }
        Ok(outs)
    }
}

fn sigmoid(x: f32) -> f32 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let e = x.exp();
        e / (1.0 + e)
    }
}
fn softplus(x: f32) -> f32 {
    if x > 20.0 {
        x
    } else {
        x.exp().ln_1p()
    }
}

/// Griffin / RecurrentGemma RG-LRU (HF `RecurrentGemmaRglru`): block-diagonal input and recurrence
/// gates per head, `log a = -8 * r * softplus(recurrent_param)`, `h = a*h + sqrt(1-a^2) * (i*x)`
/// (the multiplier is 1 on the first token).
#[derive(Debug, Clone)]
pub struct RgLru {
    pub width: usize,
    pub heads: usize,
    recurrent_param: Vec<f32>,
    in_w: Vec<f32>,
    in_b: Vec<f32>,
    rec_w: Vec<f32>,
    rec_b: Vec<f32>,
}

impl RgLru {
    pub fn load(m: &nexus_ollama::safetensors::SafetensorsModel, prefix: &str) -> Result<Self> {
        let rp = m
            .tensor_info(&format!("{prefix}recurrent_param"))
            .ok_or_else(|| bad("recurrent_param missing"))?
            .shape
            .clone();
        let ig = m
            .tensor_info(&format!("{prefix}input_gate_weight"))
            .ok_or_else(|| bad("input gate missing"))?
            .shape
            .clone();
        if rp.len() != 1 || ig.len() != 3 || ig[1] != ig[2] || ig[0] * ig[1] != rp[0] {
            return Err(bad("rg-lru: gate weights must be [heads, block, block]"));
        }
        let (width, heads, bw) = (rp[0], ig[0], ig[1]);
        Ok(Self {
            width,
            heads,
            recurrent_param: read_shaped(m, &format!("{prefix}recurrent_param"), &[width])?,
            in_w: read_shaped(m, &format!("{prefix}input_gate_weight"), &[heads, bw, bw])?,
            in_b: read_shaped(m, &format!("{prefix}input_gate_bias"), &[heads, bw])?,
            rec_w: read_shaped(
                m,
                &format!("{prefix}recurrent_gate_weight"),
                &[heads, bw, bw],
            )?,
            rec_b: read_shaped(m, &format!("{prefix}recurrent_gate_bias"), &[heads, bw])?,
        })
    }
    fn block_gate(&self, w: &[f32], b: &[f32], x: &[f32]) -> Vec<f32> {
        let bw = self.width / self.heads;
        let mut out = vec![0.0f32; self.width];
        for h in 0..self.heads {
            for j in 0..bw {
                // HF: einsum("... h i, h i j -> ... h j", x, w) + b
                let mut acc = b[h * bw + j];
                for i in 0..bw {
                    acc += x[h * bw + i] * w[h * bw * bw + i * bw + j];
                }
                out[h * bw + j] = sigmoid(acc);
            }
        }
        out
    }
    pub fn forward_seq(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let mut h = vec![0.0f32; self.width];
        let mut outs = Vec::new();
        for (t, x) in xs.iter().enumerate() {
            if x.len() != self.width {
                return Err(bad("rg-lru: token width"));
            }
            let ig = self.block_gate(&self.in_w, &self.in_b, x);
            let rg = self.block_gate(&self.rec_w, &self.rec_b, x);
            for c in 0..self.width {
                let log_a = -8.0 * rg[c] * softplus(self.recurrent_param[c]);
                let a = log_a.exp();
                let mult = if t == 0 {
                    1.0
                } else {
                    (1.0 - (2.0 * log_a).exp()).max(0.0).sqrt()
                };
                h[c] = a * h[c] + mult * (x[c] * ig[c]);
            }
            outs.push(h.clone());
        }
        Ok(outs)
    }
}

/// RWKV-7 time-mix WKV core of one head group (BlinkDL layout, layer 0, so no value residual):
/// token shift, decay `w = exp(-exp(-softplus(-(w0 + tanh(xw W1) W2)) - 0.5))`, in-context
/// learning rate `a = sigmoid(a0 + xa A1 A2)`, `kk = normalize(k*k_k)`, `k = k*(1+(a-1)*k_a)`,
/// state `S = S*diag(w) - (S kk)(kk*a)^T + v k^T`, `y = S r + ((r*k*r_k).sum) v` per head.
/// The output projection, group norm and gate are left to the caller.
#[derive(Debug, Clone)]
pub struct Rwkv7TimeMix {
    pub c: usize,
    pub head: usize,
    t: BTreeMap<String, (Vec<usize>, Vec<f32>)>,
}

impl Rwkv7TimeMix {
    pub fn load(
        m: &nexus_ollama::safetensors::SafetensorsModel,
        prefix: &str,
        head: usize,
    ) -> Result<Self> {
        let mut t = BTreeMap::new();
        for n in [
            "receptance.weight",
            "key.weight",
            "value.weight",
            "w0",
            "w1",
            "w2",
            "a0",
            "a1",
            "a2",
            "k_k",
            "k_a",
            "r_k",
            "x_r",
            "x_w",
            "x_k",
            "x_v",
            "x_a",
        ] {
            let name = format!("{prefix}{n}");
            let info = m
                .tensor_info(&name)
                .ok_or_else(|| bad(format!("rwkv7: missing {name}")))?;
            if info.num_elements > 1 << 24 {
                return Err(sec("rwkv7: tensor too large"));
            }
            t.insert(
                n.to_string(),
                (info.shape.clone(), m.read_tensor_f32(&name)?),
            );
        }
        let c = t["receptance.weight"].0[0];
        if head == 0 || c % head != 0 || t["k_k"].1.len() != c || t["r_k"].1.len() != c {
            return Err(bad("rwkv7: channel/head mismatch"));
        }
        Ok(Self { c, head, t })
    }
    fn v(&self, n: &str) -> &[f32] {
        &self.t[n].1
    }
    fn lora(&self, x: &[f32], w1: &str, w2: &str, act_tanh: bool) -> Vec<f32> {
        let (s1, a) = (&self.t[w1].0, self.v(w1));
        let (d, c) = (s1[1], self.c);
        // x @ w1  ([C] x [C, D])
        let mut mid = vec![0.0f32; d];
        for (j, m) in mid.iter_mut().enumerate() {
            *m = (0..c).map(|i| x[i] * a[i * d + j]).sum();
            if act_tanh {
                *m = m.tanh();
            }
        }
        let b = self.v(w2);
        (0..c)
            .map(|o| (0..d).map(|j| mid[j] * b[j * c + o]).sum())
            .collect()
    }
    pub fn forward_seq(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let (c, n) = (self.c, self.head);
        let hcount = c / n;
        let mut state = vec![0.0f32; hcount * n * n];
        let mut prev = vec![0.0f32; c];
        let mut outs = Vec::new();
        for x in xs {
            if x.len() != c {
                return Err(bad("rwkv7: token width"));
            }
            let mix = |name: &str| -> Vec<f32> {
                (0..c)
                    .map(|i| x[i] + (prev[i] - x[i]) * self.v(name)[i])
                    .collect()
            };
            let (xr, xw, xk, xv, xa) = (mix("x_r"), mix("x_w"), mix("x_k"), mix("x_v"), mix("x_a"));
            let r = matvec_rm(self.v("receptance.weight"), c, c, &xr);
            let mut k = matvec_rm(self.v("key.weight"), c, c, &xk);
            let v = matvec_rm(self.v("value.weight"), c, c, &xv);
            let wl = self.lora(&xw, "w1", "w2", true);
            let w: Vec<f32> = (0..c)
                .map(|i| (-(-softplus(-(self.v("w0")[i] + wl[i])) - 0.5).exp()).exp())
                .collect();
            let al = self.lora(&xa, "a1", "a2", false);
            let a: Vec<f32> = (0..c).map(|i| sigmoid(self.v("a0")[i] + al[i])).collect();
            let mut kk: Vec<f32> = (0..c).map(|i| k[i] * self.v("k_k")[i]).collect();
            for h in 0..hcount {
                let nrm = kk[h * n..(h + 1) * n]
                    .iter()
                    .map(|z| z * z)
                    .sum::<f32>()
                    .sqrt()
                    .max(1e-12);
                kk[h * n..(h + 1) * n].iter_mut().for_each(|z| *z /= nrm);
            }
            for i in 0..c {
                k[i] *= 1.0 + (a[i] - 1.0) * self.v("k_a")[i];
            }
            let mut y = vec![0.0f32; c];
            for h in 0..hcount {
                let s = &mut state[h * n * n..(h + 1) * n * n];
                let o = h * n;
                for i in 0..n {
                    // row i (value index): sa = S_i . kk
                    let sa: f32 = (0..n).map(|j| s[i * n + j] * kk[o + j]).sum();
                    for j in 0..n {
                        s[i * n + j] = s[i * n + j] * w[o + j] - sa * kk[o + j] * a[o + j]
                            + v[o + i] * k[o + j];
                    }
                    y[o + i] = (0..n).map(|j| s[i * n + j] * r[o + j]).sum();
                }
                let bonus: f32 = (0..n)
                    .map(|j| r[o + j] * k[o + j] * self.v("r_k")[o + j])
                    .sum();
                for i in 0..n {
                    y[o + i] += bonus * v[o + i];
                }
            }
            prev = x.clone();
            outs.push(y);
        }
        Ok(outs)
    }
}

// =============================================================================
// CAP-177 Vision / audio encoders compiled into SEG 6 (page-aligned codec pack)
// =============================================================================

/// Page size every codec tensor is aligned to.
pub const CODEC_PAGE: usize = 4096;
const SEG6_MAGIC: &[u8; 8] = b"NXSEG6\0\x01";

/// One tensor inside the SEG 6 pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecTensor {
    pub name: String,
    pub shape: Vec<usize>,
    /// Byte offset from the start of the SEG 6 payload (multiple of 4096).
    pub offset: u64,
    pub len: u64,
    pub sha256: String,
}

/// One encoder (vision tower or audio encoder) and its config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodecEncoder {
    pub name: String,
    /// `vision` or `audio`.
    pub kind: String,
    pub config: BTreeMap<String, f64>,
    pub tensors: Vec<CodecTensor>,
}

/// Header of the SEG 6 payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodecHeader {
    pub encoders: Vec<CodecEncoder>,
}

/// Picks the encoder tensors of a checkpoint: vision tower (`vision_model.`, `vision_tower.`,
/// `visual.`) or audio encoder (Whisper `model.encoder.` / `encoder.`).
pub fn select_encoder_tensors(names: &[String], kind: &str) -> Vec<String> {
    let pats: &[&str] = match kind {
        "vision" => &[
            "vision_model.",
            "vision_tower.",
            "visual.",
            "multi_modal_projector.",
        ],
        "audio" => &["model.encoder.", "audio_tower.", "audio_encoder."],
        _ => &[],
    };
    names
        .iter()
        .filter(|n| {
            pats.iter()
                .any(|p| n.starts_with(p) || n.contains(&format!(".{p}")))
        })
        .cloned()
        .collect()
}

/// One SEG 6 encoder: (name, kind, scalar parameters, tensors as (shape, little-endian f32 values)).
pub type Seg6Encoder = (
    String,
    String,
    BTreeMap<String, f64>,
    BTreeMap<String, (Vec<usize>, Vec<f32>)>,
);

/// Packs encoders into a SEG 6 payload: magic, u64 header length, JSON header, then each tensor
/// (little-endian f32) at a 4096-byte aligned offset.
/// SECURITY: name/shape validation and a 4 GiB cap (CWE-20, CWE-400).
pub fn pack_seg6_codecs(encoders: &[Seg6Encoder]) -> Result<Vec<u8>> {
    let mut header = CodecHeader {
        encoders: Vec::new(),
    };
    let mut payload: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cursor = 0u64;
    for (name, kind, config, tensors) in encoders {
        if kind != "vision" && kind != "audio" {
            return Err(bad("codec kind must be vision or audio"));
        }
        let mut enc = CodecEncoder {
            name: name.clone(),
            kind: kind.clone(),
            config: config.clone(),
            tensors: Vec::new(),
        };
        for (tn, (shape, vals)) in tensors {
            if shape.iter().product::<usize>() != vals.len() || tn.is_empty() || tn.len() > 512 {
                return Err(bad(format!("codec tensor {tn}: shape/size mismatch")));
            }
            let bytes: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
            let sha = sha_hex("NX-SEG6-TENSOR", &[&bytes]);
            enc.tensors.push(CodecTensor {
                name: tn.clone(),
                shape: shape.clone(),
                offset: cursor,
                len: bytes.len() as u64,
                sha256: sha,
            });
            cursor += (bytes.len() as u64).div_ceil(CODEC_PAGE as u64) * CODEC_PAGE as u64;
            if cursor > 4 << 30 {
                return Err(sec("SEG 6 pack larger than 4 GiB"));
            }
            payload.push((enc.tensors.last().map(|t| t.offset).unwrap_or(0), bytes));
        }
        header.encoders.push(enc);
    }
    let hj = serde_json::to_vec(&header)?;
    let data_start = (16 + hj.len()).div_ceil(CODEC_PAGE) * CODEC_PAGE;
    // Tensor offsets are relative to data_start; fold that in so offsets are payload-absolute.
    for e in &mut header.encoders {
        for t in &mut e.tensors {
            t.offset += data_start as u64;
        }
    }
    let hj = serde_json::to_vec(&header)?;
    let data_start2 = (16 + hj.len()).div_ceil(CODEC_PAGE) * CODEC_PAGE;
    if data_start2 != data_start {
        // header grew past a page boundary when offsets got longer: shift once more
        for e in &mut header.encoders {
            for t in &mut e.tensors {
                t.offset += (data_start2 - data_start) as u64;
            }
        }
    }
    let hj = serde_json::to_vec(&header)?;
    let data_start = (16 + hj.len()).div_ceil(CODEC_PAGE) * CODEC_PAGE;
    let mut out = Vec::with_capacity(data_start + cursor as usize);
    out.extend_from_slice(SEG6_MAGIC);
    out.extend_from_slice(&(hj.len() as u64).to_le_bytes());
    out.extend_from_slice(&hj);
    out.resize(data_start, 0);
    for (rel, bytes) in payload {
        let at = data_start + rel as usize;
        out.resize(at, 0);
        out.extend_from_slice(&bytes);
    }
    out.resize(out.len().div_ceil(CODEC_PAGE) * CODEC_PAGE, 0);
    Ok(out)
}

/// Parsed SEG 6 payload.
#[derive(Debug, Clone)]
pub struct Seg6Codecs<'a> {
    pub header: CodecHeader,
    bytes: &'a [u8],
}

impl<'a> Seg6Codecs<'a> {
    /// Parses and checks a SEG 6 payload. SECURITY: bounds, alignment and per-tensor SHA-256 are
    /// all checked before any tensor is used (CWE-125, CWE-345).
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 16 || &bytes[..8] != SEG6_MAGIC {
            return Err(bad("SEG 6: bad magic"));
        }
        let hl = u64::from_le_bytes(bytes[8..16].try_into().map_err(|_| bad("SEG 6"))?) as usize;
        if hl > 16 << 20 || 16 + hl > bytes.len() {
            return Err(bad("SEG 6: bad header length"));
        }
        let header: CodecHeader = serde_json::from_slice(&bytes[16..16 + hl])?;
        for e in &header.encoders {
            for t in &e.tensors {
                let end = t
                    .offset
                    .checked_add(t.len)
                    .ok_or_else(|| bad("SEG 6: offset overflow"))?;
                if !(t.offset as usize).is_multiple_of(CODEC_PAGE)
                    || end as usize > bytes.len()
                    || t.offset < (16 + hl) as u64
                {
                    return Err(sec(format!(
                        "SEG 6: tensor {} out of bounds or unaligned",
                        t.name
                    )));
                }
                if t.shape.iter().product::<usize>() * 4 != t.len as usize {
                    return Err(bad(format!("SEG 6: tensor {} size/shape mismatch", t.name)));
                }
                if sha_hex("NX-SEG6-TENSOR", &[&bytes[t.offset as usize..end as usize]]) != t.sha256
                {
                    return Err(sec(format!("SEG 6: tensor {} digest mismatch", t.name)));
                }
            }
        }
        Ok(Self { header, bytes })
    }
    /// Zero-copy view of a tensor's bytes plus decoded values.
    pub fn tensor(&self, encoder: &str, name: &str) -> Result<(Vec<usize>, Vec<f32>)> {
        let t = self
            .header
            .encoders
            .iter()
            .filter(|e| e.name == encoder)
            .flat_map(|e| &e.tensors)
            .find(|t| t.name == name)
            .ok_or_else(|| bad(format!("SEG 6: no tensor {name}")))?;
        let raw = &self.bytes[t.offset as usize..(t.offset + t.len) as usize];
        Ok((
            t.shape.clone(),
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
        ))
    }
}

/// ViT patch embedding (conv with kernel = stride = patch) on a CHW image; returns one row per patch.
pub fn vit_patch_embed(
    img: &[f32],
    c: usize,
    h: usize,
    w: usize,
    weight: &[f32],
    bias: Option<&[f32]>,
    d: usize,
    patch: usize,
) -> Result<Vec<Vec<f32>>> {
    if patch == 0
        || !h.is_multiple_of(patch)
        || !w.is_multiple_of(patch)
        || img.len() != c * h * w
        || weight.len() != d * c * patch * patch
    {
        return Err(bad("patch embed: shapes"));
    }
    let mut out = Vec::new();
    for py in 0..h / patch {
        for px in 0..w / patch {
            let mut row = vec![0.0f32; d];
            for (o, r) in row.iter_mut().enumerate() {
                let mut acc = bias.map(|b| b[o]).unwrap_or(0.0);
                for ch in 0..c {
                    for ky in 0..patch {
                        for kx in 0..patch {
                            acc += weight[((o * c + ch) * patch + ky) * patch + kx]
                                * img[(ch * h + py * patch + ky) * w + px * patch + kx];
                        }
                    }
                }
                *r = acc;
            }
            out.push(row);
        }
    }
    Ok(out)
}

fn gelu(x: f32) -> f32 {
    0.5 * x * (1.0 + (0.797_884_6 * (x + 0.044_715 * x * x * x)).tanh())
}

/// 1-D conv (kernel 3, padding 1) over `[cin, t]`, then GELU; returns `[cout, t_out]`.
fn conv1d_k3(
    x: &[f32],
    cin: usize,
    t: usize,
    w: &[f32],
    b: &[f32],
    cout: usize,
    stride: usize,
) -> Vec<f32> {
    let t_out = (t + 2 - 3) / stride + 1;
    let mut out = vec![0.0f32; cout * t_out];
    for o in 0..cout {
        for to in 0..t_out {
            let mut acc = b[o];
            for i in 0..cin {
                for k in 0..3 {
                    let pos = (to * stride + k) as isize - 1;
                    if pos >= 0 && (pos as usize) < t {
                        acc += w[(o * cin + i) * 3 + k] * x[i * t + pos as usize];
                    }
                }
            }
            out[o * t_out + to] = gelu(acc);
        }
    }
    out
}

/// Whisper encoder front end: conv1 (stride 1) + GELU, conv2 (stride 2) + GELU. Input `[n_mels, t]`;
/// returns `[t/2]` frames of width `d` (time-major).
pub fn whisper_conv_frontend(
    mel: &[f32],
    n_mels: usize,
    t: usize,
    w1: &[f32],
    b1: &[f32],
    w2: &[f32],
    b2: &[f32],
    d: usize,
) -> Result<Vec<Vec<f32>>> {
    if mel.len() != n_mels * t
        || w1.len() != d * n_mels * 3
        || w2.len() != d * d * 3
        || b1.len() != d
        || b2.len() != d
        || t == 0
    {
        return Err(bad("whisper front end: shapes"));
    }
    let h1 = conv1d_k3(mel, n_mels, t, w1, b1, d, 1);
    let h2 = conv1d_k3(&h1, d, t, w2, b2, d, 2);
    let t2 = (t - 1) / 2 + 1;
    Ok((0..t2)
        .map(|ti| (0..d).map(|o| h2[o * t2 + ti]).collect())
        .collect())
}

// =============================================================================
// CAP-178 Chat template -> canonical SEG 5 formatter (compiled and verified against Jinja)
// =============================================================================

/// Compiled, self-contained chat formatter (no template engine needed at run time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFormatter {
    /// Text before the first user message when there is no system message (may hold a default system prompt).
    pub lead_without_system: String,
    /// Text before the system message; `None` when the template refuses system messages.
    pub lead_with_system: Option<String>,
    /// Text between the system content and the first user content.
    pub system_to_user: String,
    pub user_suffix: String,
    pub assistant_prefix: String,
    pub assistant_suffix: String,
    /// Text between an assistant turn's suffix and the next user content.
    pub user_prefix: String,
    pub generation_prompt: String,
    /// Text appended at the end when no generation prompt is requested (Phi-3 appends its EOS).
    #[serde(default)]
    pub closing: String,
    pub trims_content: bool,
    /// SHA-256 of the template it was compiled from.
    pub template_sha256: String,
}

/// Largest template accepted. SECURITY: CWE-400.
pub const MAX_TEMPLATE_BYTES: usize = 64 << 10;

/// Renders a chat template in minijinja's sandbox (no loader, no filesystem, fuel-limited).
pub fn render_chat_template(
    template: &str,
    messages: &[(String, String)],
    add_generation_prompt: bool,
    bos: &str,
    eos: &str,
) -> Result<String> {
    if template.len() > MAX_TEMPLATE_BYTES {
        return Err(sec("chat template too large"));
    }
    let mut env = minijinja::Environment::new();
    // SECURITY: bounded evaluation so a hostile template cannot spin forever (CWE-400, CWE-835).
    env.set_fuel(Some(200_000));
    env.add_function(
        "raise_exception",
        |msg: String| -> std::result::Result<String, minijinja::Error> {
            Err(minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                msg,
            ))
        },
    );
    let tmpl = env
        .template_from_str(template)
        .map_err(|e| bad(format!("chat template: {e}")))?;
    let msgs: Vec<BTreeMap<String, String>> = messages
        .iter()
        .map(|(r, c)| {
            BTreeMap::from([
                ("role".to_string(), r.clone()),
                ("content".to_string(), c.clone()),
            ])
        })
        .collect();
    tmpl.render(minijinja::context! { messages => msgs, add_generation_prompt => add_generation_prompt, bos_token => bos, eos_token => eos })
        .map_err(|e| bad(format!("chat template render: {e}")))
}

fn split_around<'a>(text: &'a str, marker: &str) -> Result<(&'a str, &'a str)> {
    let i = text
        .find(marker)
        .ok_or_else(|| bad(format!("template dropped content {marker}")))?;
    if text[i + marker.len()..].contains(marker) {
        return Err(bad("template repeats message content"));
    }
    Ok((&text[..i], &text[i + marker.len()..]))
}

impl ChatFormatter {
    /// Compiles a Jinja chat template by probing it with marker conversations, then verifies the
    /// compiled formatter against the template on `verify_conversations` (fail closed on any
    /// difference).
    pub fn compile(
        template: &str,
        bos: &str,
        eos: &str,
        verify_conversations: &[Vec<(String, String)>],
    ) -> Result<Self> {
        let r = |m: &[(&str, &str)], g: bool| {
            render_chat_template(
                template,
                &m.iter()
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .collect::<Vec<_>>(),
                g,
                bos,
                eos,
            )
        };
        let (u1, a1, u2, s1) = ("QXUSERONEQX", "QXASSTONEQX", "QXUSERTWOQX", "QXSYSONEQX");
        let one = r(&[("user", u1)], false)?;
        let gen = r(&[("user", u1)], true)?;
        // The two endings (closing text vs generation prompt) start where the renderings diverge.
        let mut cp = one
            .bytes()
            .zip(gen.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        while !one.is_char_boundary(cp) || !gen.is_char_boundary(cp) {
            cp -= 1;
        }
        let closing = one[cp..].to_string();
        let generation_prompt = gen[cp..].to_string();
        let (lead_without_system, user_suffix_closed) = split_around(&one, u1)?;
        let user_suffix = user_suffix_closed
            .strip_suffix(closing.as_str())
            .ok_or_else(|| bad("closing text not at the end"))?;
        let trims_content =
            !r(&[("user", &format!("  {u1}  "))], false)?.contains(&format!("  {u1}  "));
        let ua = r(&[("user", u1), ("assistant", a1)], false)?;
        let (_, after_u1) = split_around(&ua, u1)?;
        let (between, assistant_suffix_closed) = split_around(after_u1, a1)?;
        let assistant_suffix = assistant_suffix_closed
            .strip_suffix(closing.as_str())
            .ok_or_else(|| bad("closing text not at the end"))?;
        let assistant_prefix = between
            .strip_prefix(user_suffix)
            .ok_or_else(|| bad("user suffix not stable"))?
            .to_string();
        let uau = r(&[("user", u1), ("assistant", a1), ("user", u2)], false)?;
        let (_, after_a1) = split_around(&uau, a1)?;
        let (gap2, _) = split_around(after_a1, u2)?;
        let user_prefix = gap2
            .strip_prefix(assistant_suffix)
            .ok_or_else(|| bad("assistant suffix not stable"))?
            .to_string();
        let (lead_with_system, system_to_user) = match r(&[("system", s1), ("user", u1)], false) {
            Ok(t) => {
                let (lead, rest) = split_around(&t, s1)?;
                let (gap, _) = split_around(rest, u1)?;
                (Some(lead.to_string()), gap.to_string())
            }
            Err(_) => (None, String::new()),
        };
        let f = Self {
            lead_without_system: lead_without_system.to_string(),
            lead_with_system,
            system_to_user,
            user_suffix: user_suffix.to_string(),
            assistant_prefix,
            assistant_suffix: assistant_suffix.to_string(),
            user_prefix,
            generation_prompt,
            closing,
            trims_content,
            template_sha256: sha_hex("NX-CHAT-TEMPLATE", &[template.as_bytes()]),
        };
        for conv in verify_conversations {
            for gen in [false, true] {
                let want = render_chat_template(template, conv, gen, bos, eos)?;
                let got = f.format(conv, gen)?;
                if got != want {
                    return Err(bad(format!("compiled formatter differs from the template on a verification conversation (gen={gen})")));
                }
            }
        }
        Ok(f)
    }

    /// Formats a conversation: optional leading system message, then strictly alternating
    /// user/assistant turns starting with user (the state machine of the compiled formatter).
    pub fn format(
        &self,
        messages: &[(String, String)],
        add_generation_prompt: bool,
    ) -> Result<String> {
        let mut out = String::new();
        let mut it = messages.iter().peekable();
        let content = |c: &str| {
            if self.trims_content {
                c.trim().to_string()
            } else {
                c.to_string()
            }
        };
        match it.peek() {
            Some((r, c)) if r == "system" => {
                let lead = self
                    .lead_with_system
                    .as_ref()
                    .ok_or_else(|| bad("this template has no system role"))?;
                out.push_str(lead);
                out.push_str(&content(c));
                out.push_str(&self.system_to_user);
                it.next();
                match it.next() {
                    Some((r, c)) if r == "user" => {
                        out.push_str(&content(c));
                        out.push_str(&self.user_suffix);
                    }
                    _ => return Err(bad("system must be followed by user")),
                }
            }
            Some((r, c)) if r == "user" => {
                out.push_str(&self.lead_without_system);
                out.push_str(&content(c));
                out.push_str(&self.user_suffix);
                it.next();
            }
            _ => return Err(bad("conversation must start with system or user")),
        }
        let mut expect_assistant = true;
        for (r, c) in it {
            match (expect_assistant, r.as_str()) {
                (true, "assistant") => {
                    out.push_str(&self.assistant_prefix);
                    out.push_str(&content(c));
                    out.push_str(&self.assistant_suffix);
                }
                (false, "user") => {
                    out.push_str(&self.user_prefix);
                    out.push_str(&content(c));
                    out.push_str(&self.user_suffix);
                }
                _ => return Err(bad("roles must alternate user/assistant")),
            }
            expect_assistant = !expect_assistant;
        }
        if add_generation_prompt {
            out.push_str(&self.generation_prompt);
        } else {
            out.push_str(&self.closing);
        }
        Ok(out)
    }

    /// Serialises the formatter as a SEG 5 contract record.
    pub fn to_seg5(&self) -> Result<Vec<u8>> {
        let mut v = b"NXSEG5-CHATFMT-V1\n".to_vec();
        v.extend_from_slice(&serde_json::to_vec(self)?);
        Ok(v)
    }
    pub fn from_seg5(b: &[u8]) -> Result<Self> {
        let body = b
            .strip_prefix(b"NXSEG5-CHATFMT-V1\n")
            .ok_or_else(|| bad("SEG 5: not a chat formatter"))?;
        if body.len() > 1 << 20 {
            return Err(sec("SEG 5 formatter too large"));
        }
        Ok(serde_json::from_slice(body)?)
    }
}

// =============================================================================
// CAP-183 Architecture detection from the tensor shape graph (names ignored)
// =============================================================================

/// A tensor as seen without its name: storage order and shape only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonTensor {
    pub order: usize,
    pub shape: Vec<usize>,
}

/// Role assigned by shape matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShapeRole {
    Embedding,
    LmHead,
    FinalNorm,
    AttnNorm,
    FfnNorm,
    Q,
    K,
    V,
    O,
    Gate,
    Up,
    Down,
}

/// Detected decoder layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeLayout {
    pub d_model: usize,
    pub vocab: usize,
    pub d_ff: usize,
    pub kv_dim: usize,
    pub n_layers: usize,
    /// order -> (layer, role); layer is `None` for embedding, final norm and head.
    pub roles: BTreeMap<usize, (Option<usize>, ShapeRole)>,
}

/// Maps an unnamed llama-family checkpoint (tensors in GGUF/llama storage order: embedding,
/// per layer `attn_norm, q, k, v, o, ffn_norm, gate, up, down`, then final norm and head, the
/// layer-internal order being free) to roles from shapes alone:
/// - `d_model` = the length of the 1-D tensors; `vocab` = the other dim of the largest `[*, d]` tensor;
/// - `d_ff` = the other dim of `[x, d]` tensors that come in pairs with a matching `[d, x]`;
/// - `kv_dim` = the row count of the `[r, d]` tensors with `r < d` (GQA) or `d` (MHA);
/// - inside a layer: the first 1-D is the attention norm, the second the FFN norm; among `[d, d]`
///   tensors before the FFN norm the first is Q and the last is O; K precedes V; Gate precedes Up.
pub fn detect_layout_by_shapes(ts: &[AnonTensor]) -> Result<ShapeLayout> {
    if ts.len() < 4 || ts.len() > 1 << 20 {
        return Err(bad("shape detection: tensor count out of range"));
    }
    let mut ts = ts.to_vec();
    ts.sort_by_key(|t| t.order);
    let ones: Vec<usize> = ts
        .iter()
        .filter(|t| t.shape.len() == 1)
        .map(|t| t.shape[0])
        .collect();
    let d = *ones.first().ok_or_else(|| bad("no 1-D tensors (norms)"))?;
    if ones.iter().any(|x| *x != d) {
        return Err(bad("1-D tensors disagree on d_model"));
    }
    let mats: Vec<&AnonTensor> = ts.iter().filter(|t| t.shape.len() == 2).collect();
    // The embedding comes first in storage order, so it fixes the vocabulary even when
    // vocab == d_ff (tiny models). d_ff = the x of `[d, x]` down projections whose `[x, d]`
    // gate/up partners occur at least twice as often.
    let vocab = ts
        .iter()
        .min_by_key(|t| t.order)
        .filter(|t| t.shape.len() == 2 && t.shape[1] == d)
        .map(|t| t.shape[0])
        .ok_or_else(|| bad("first tensor is not a [vocab, d] embedding"))?;
    let count = |s: [usize; 2]| mats.iter().filter(|t| t.shape[..] == s[..]).count();
    let d_ff = mats
        .iter()
        .filter(|t| t.shape[0] == d && t.shape[1] != d)
        .map(|t| t.shape[1])
        .find(|&x| count([x, d]) >= 2 * count([d, x]))
        .ok_or_else(|| bad("no FFN down projection"))?;
    if !mats.iter().any(|t| t.shape == vec![d_ff, d]) {
        return Err(bad("FFN in/out shapes do not pair"));
    }
    let kv_dim = mats
        .iter()
        .filter(|t| t.shape[1] == d && t.shape[0] < d)
        .map(|t| t.shape[0])
        .min()
        .unwrap_or(d);
    let mut roles = BTreeMap::new();
    let first = ts.first().ok_or_else(|| bad("empty"))?;
    if first.shape != vec![vocab, d] {
        return Err(bad("first tensor is not the embedding"));
    }
    roles.insert(first.order, (None, ShapeRole::Embedding));
    let mut i = 1;
    let mut layer = 0;
    while i < ts.len() {
        // a layer runs from an attention norm to the down projection
        if ts[i].shape == vec![d]
            && ts
                .get(i + 1)
                .is_some_and(|t| t.shape.len() == 2 && t.shape != vec![vocab, d])
        {
            let start = i;
            let end = (i..ts.len())
                .find(|&j| ts[j].shape == vec![d, d_ff])
                .ok_or_else(|| bad(format!("layer {layer}: no down projection")))?;
            let block = &ts[start..=end];
            let norms: Vec<usize> = block
                .iter()
                .enumerate()
                .filter(|(_, t)| t.shape.len() == 1)
                .map(|(k, _)| k)
                .collect();
            if norms.len() != 2 {
                return Err(bad(format!("layer {layer}: expected 2 norms")));
            }
            let squares: Vec<usize> = block[..norms[1]]
                .iter()
                .enumerate()
                .filter(|(_, t)| t.shape == vec![d, d])
                .map(|(k, _)| k)
                .collect();
            let kvs: Vec<usize> = if kv_dim < d {
                block[..norms[1]]
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.shape == vec![kv_dim, d])
                    .map(|(k, _)| k)
                    .collect()
            } else {
                squares[1..squares.len().saturating_sub(1)].to_vec()
            };
            let ins: Vec<usize> = block
                .iter()
                .enumerate()
                .filter(|(_, t)| t.shape == vec![d_ff, d])
                .map(|(k, _)| k)
                .collect();
            if squares.len() < 2 || kvs.len() != 2 || ins.len() != 2 {
                return Err(bad(format!(
                    "layer {layer}: attention/FFN shapes do not match a llama block"
                )));
            }
            let mut put = |k: usize, r: ShapeRole| {
                roles.insert(block[k].order, (Some(layer), r));
            };
            put(norms[0], ShapeRole::AttnNorm);
            put(norms[1], ShapeRole::FfnNorm);
            put(squares[0], ShapeRole::Q);
            put(*squares.last().unwrap_or(&0), ShapeRole::O);
            put(kvs[0], ShapeRole::K);
            put(kvs[1], ShapeRole::V);
            put(ins[0], ShapeRole::Gate);
            put(ins[1], ShapeRole::Up);
            put(end - start, ShapeRole::Down);
            layer += 1;
            i = end + 1;
        } else if ts[i].shape == vec![d] {
            roles.insert(ts[i].order, (None, ShapeRole::FinalNorm));
            i += 1;
        } else if ts[i].shape == vec![vocab, d] {
            roles.insert(ts[i].order, (None, ShapeRole::LmHead));
            i += 1;
        } else {
            return Err(bad(format!(
                "unexpected tensor shape {:?} at order {}",
                ts[i].shape, ts[i].order
            )));
        }
    }
    if layer == 0 {
        return Err(bad("no decoder layers found"));
    }
    Ok(ShapeLayout {
        d_model: d,
        vocab,
        d_ff,
        kv_dim,
        n_layers: layer,
        roles,
    })
}

// =============================================================================
// CAP-184 Offload factual key -> value circuits from the FFN into a SEG 4 engram index
// =============================================================================

/// SwiGLU FFN `y = Wd (silu(Wg x) * (Wu x))`, row-major: `wg`/`wu` are `[d_ff, d]`, `wd` is `[d, d_ff]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SwigluFfn {
    pub d: usize,
    pub d_ff: usize,
    pub wg: Vec<f32>,
    pub wu: Vec<f32>,
    pub wd: Vec<f32>,
}

fn silu(x: f32) -> f32 {
    x * sigmoid(x)
}

impl SwigluFfn {
    pub fn validate(&self) -> Result<()> {
        if self.d == 0
            || self.d_ff == 0
            || self.wg.len() != self.d * self.d_ff
            || self.wu.len() != self.wg.len()
            || self.wd.len() != self.wg.len()
        {
            return Err(bad("ffn: shapes"));
        }
        Ok(())
    }
    /// Per-neuron activations `silu(g) * u`.
    pub fn activations(&self, x: &[f32]) -> Vec<f32> {
        let g = matvec_rm(&self.wg, self.d_ff, self.d, x);
        let u = matvec_rm(&self.wu, self.d_ff, self.d, x);
        g.iter().zip(&u).map(|(a, b)| silu(*a) * b).collect()
    }
    pub fn forward(&self, x: &[f32]) -> Vec<f32> {
        let a = self.activations(x);
        (0..self.d)
            .map(|o| {
                (0..self.d_ff)
                    .map(|n| self.wd[o * self.d_ff + n] * a[n])
                    .sum()
            })
            .collect()
    }
    /// Keeps only the listed neurons.
    pub fn keep(&self, neurons: &[usize]) -> Self {
        let mut f = Self {
            d: self.d,
            d_ff: neurons.len(),
            wg: Vec::new(),
            wu: Vec::new(),
            wd: vec![0.0; self.d * neurons.len()],
        };
        for &n in neurons {
            f.wg.extend_from_slice(&self.wg[n * self.d..(n + 1) * self.d]);
            f.wu.extend_from_slice(&self.wu[n * self.d..(n + 1) * self.d]);
        }
        for o in 0..self.d {
            for (k, &n) in neurons.iter().enumerate() {
                f.wd[o * neurons.len() + k] = self.wd[o * self.d_ff + n];
            }
        }
        f
    }
}

/// Memory-mapped-friendly engram index: sorted 64-bit key hashes, each with a `d`-float value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngramIndex {
    pub d: usize,
    pub keys: Vec<u64>,
    pub values: Vec<f32>,
}

/// Stable 64-bit key hash of a key (token sequence).
pub fn engram_key(tokens: &[u32]) -> u64 {
    let b: Vec<u8> = tokens.iter().flat_map(|t| t.to_le_bytes()).collect();
    let h = sha_hex("NX-ENGRAM-KEY", &[&b]);
    u64::from_str_radix(&h[..16], 16).unwrap_or(0)
}

impl EngramIndex {
    /// O(log n) lookup.
    pub fn get(&self, key: u64) -> Option<&[f32]> {
        self.keys
            .binary_search(&key)
            .ok()
            .map(|i| &self.values[i * self.d..(i + 1) * self.d])
    }
    /// SEG 4 bytes: magic, d u32, n u64, keys, values (little endian).
    pub fn to_seg4(&self) -> Vec<u8> {
        let mut b = b"NXSEG4E1".to_vec();
        b.extend_from_slice(&(self.d as u32).to_le_bytes());
        b.extend_from_slice(&(self.keys.len() as u64).to_le_bytes());
        for k in &self.keys {
            b.extend_from_slice(&k.to_le_bytes());
        }
        for v in &self.values {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    }
    /// SECURITY: exact length check and sorted, unique keys (CWE-20, CWE-125).
    pub fn from_seg4(b: &[u8]) -> Result<Self> {
        if b.len() < 20 || &b[..8] != b"NXSEG4E1" {
            return Err(bad("SEG 4: bad magic"));
        }
        let d = u32::from_le_bytes(b[8..12].try_into().map_err(|_| bad("seg4"))?) as usize;
        let n = u64::from_le_bytes(b[12..20].try_into().map_err(|_| bad("seg4"))?) as usize;
        if d == 0 || d > 1 << 16 || n > 1 << 26 || b.len() != 20 + n * 8 + n * d * 4 {
            return Err(bad("SEG 4: bad length"));
        }
        let keys: Vec<u64> = b[20..20 + n * 8]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        if keys.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad("SEG 4: keys must be sorted and unique"));
        }
        let values = b[20 + n * 8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Self { d, keys, values })
    }
}

/// Result of fact offloading.
#[derive(Debug, Clone, PartialEq)]
pub struct FactOffload {
    pub pruned: SwigluFfn,
    pub engrams: EngramIndex,
    pub offloaded_neurons: Vec<usize>,
}

/// Finds neurons that fire for exactly one fact key (normalised activation entropy over the fact
/// probes below `max_entropy`, and below `general_eps` on every general probe), stores each key's
/// contribution of those neurons as an engram, and prunes them from the FFN.
pub fn offload_fact_circuits(
    ffn: &SwigluFfn,
    facts: &[(Vec<u32>, Vec<f32>)],
    general: &[Vec<f32>],
    max_entropy: f32,
    general_eps: f32,
) -> Result<FactOffload> {
    ffn.validate()?;
    if facts.is_empty()
        || facts.len() > 1 << 20
        || facts.iter().any(|(_, x)| x.len() != ffn.d)
        || general.iter().any(|x| x.len() != ffn.d)
    {
        return Err(bad("fact offload: probe shapes"));
    }
    let fact_acts: Vec<Vec<f32>> = facts.iter().map(|(_, x)| ffn.activations(x)).collect();
    let gen_acts: Vec<Vec<f32>> = general.iter().map(|x| ffn.activations(x)).collect();
    let mut offload = Vec::new();
    let mut owner: BTreeMap<usize, usize> = BTreeMap::new();
    for n in 0..ffn.d_ff {
        let mags: Vec<f32> = fact_acts.iter().map(|a| a[n].abs()).collect();
        let total: f32 = mags.iter().sum();
        if total <= 1e-6 {
            continue;
        }
        let ent: f32 = mags
            .iter()
            .filter(|m| **m > 0.0)
            .map(|m| {
                let p = m / total;
                -p * p.ln()
            })
            .sum::<f32>()
            / (facts.len() as f32).ln().max(1e-6);
        let quiet = gen_acts.iter().all(|a| a[n].abs() <= general_eps);
        if ent <= max_entropy && quiet {
            let best = mags
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
                .map(|x| x.0)
                .unwrap_or(0);
            offload.push(n);
            owner.insert(n, best);
        }
    }
    let keep: Vec<usize> = (0..ffn.d_ff).filter(|n| !owner.contains_key(n)).collect();
    let mut entries: BTreeMap<u64, Vec<f32>> = BTreeMap::new();
    for (fi, (key, _)) in facts.iter().enumerate() {
        let mut v = vec![0.0f32; ffn.d];
        let mut any = false;
        for (&n, &o) in &owner {
            if o == fi {
                any = true;
                for (r, vr) in v.iter_mut().enumerate() {
                    *vr += ffn.wd[r * ffn.d_ff + n] * fact_acts[fi][n];
                }
            }
        }
        if any && entries.insert(engram_key(key), v).is_some() {
            return Err(bad("fact offload: duplicate fact key"));
        }
    }
    let engrams = EngramIndex {
        d: ffn.d,
        keys: entries.keys().copied().collect(),
        values: entries.values().flatten().copied().collect(),
    };
    Ok(FactOffload {
        pruned: ffn.keep(&keep),
        engrams,
        offloaded_neurons: offload,
    })
}

/// Forward with the engram path: pruned FFN plus the looked-up engram for `key` (if any).
pub fn forward_with_engrams(off: &FactOffload, key: &[u32], x: &[f32]) -> Vec<f32> {
    let mut y = off.pruned.forward(x);
    if let Some(v) = off.engrams.get(engram_key(key)) {
        for (a, b) in y.iter_mut().zip(v) {
            *a += b;
        }
    }
    y
}

// =============================================================================
// CAP-190 Signed compile-time capability scorecard written into SEG 0
// =============================================================================

/// How a probe's answer is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeCheck {
    /// First integer in the answer equals this.
    Integer(i64),
    /// Answer contains a JSON object with exactly these keys (any order).
    JsonKeys(Vec<String>),
    /// Answer contains a JSON tool call `{"name": .., "arguments": {..}}` with this name and argument keys.
    ToolCall { name: String, args: Vec<String> },
    /// Answer contains every one of these substrings (code completion probes).
    Contains(Vec<String>),
}

/// One built-in micro-probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroProbe {
    pub category: String,
    pub prompt: String,
    pub check: ProbeCheck,
}

/// The built-in probe set (math, JSON schema, tool calling, code completion).
pub fn builtin_micro_probes() -> Vec<MicroProbe> {
    let mut v = Vec::new();
    for (a, b) in [
        (17i64, 25i64),
        (123, 456),
        (999, 1),
        (-40, 72),
        (12, 12),
        (7, 8),
    ] {
        v.push(MicroProbe {
            category: "math".into(),
            prompt: format!("What is {a} + {b}? Answer with the number only."),
            check: ProbeCheck::Integer(a + b),
        });
    }
    for (a, b) in [(6i64, 7i64), (12, 11)] {
        v.push(MicroProbe {
            category: "math".into(),
            prompt: format!("What is {a} * {b}? Answer with the number only."),
            check: ProbeCheck::Integer(a * b),
        });
    }
    for keys in [
        vec!["name", "age"],
        vec!["city"],
        vec!["id", "tags", "score"],
        vec!["ok"],
    ] {
        v.push(MicroProbe {
            category: "json_schema".into(),
            prompt: format!(
                "Return a JSON object with exactly the keys {}.",
                keys.join(", ")
            ),
            check: ProbeCheck::JsonKeys(keys.iter().map(|s| s.to_string()).collect()),
        });
    }
    for (name, args) in [
        ("get_weather", vec!["city"]),
        ("add", vec!["a", "b"]),
        ("search", vec!["query", "limit"]),
        ("now", vec![]),
    ] {
        v.push(MicroProbe {
            category: "tool_call".into(),
            prompt: format!("Call the tool {name} with arguments {}.", args.join(", ")),
            check: ProbeCheck::ToolCall {
                name: name.into(),
                args: args.iter().map(|s| s.to_string()).collect(),
            },
        });
    }
    for (p, c) in [
        (
            "Complete: fn add(a: i32, b: i32) -> i32 {",
            vec!["a + b", "}"],
        ),
        ("Complete: def square(x):\n    return", vec!["x * x"]),
        ("Complete: for i in 0..", vec!["{"]),
        ("Complete: let v: Vec<u8> = Vec::", vec!["new()"]),
    ] {
        v.push(MicroProbe {
            category: "code".into(),
            prompt: p.into(),
            check: ProbeCheck::Contains(c.iter().map(|s| s.to_string()).collect()),
        });
    }
    v
}

fn first_json_object(s: &str) -> Option<serde_json::Value> {
    let start = s.find('{')?;
    let mut depth = 0i32;
    for (i, ch) in s[start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&s[start..start + i + 1]).ok();
                }
            }
            _ => {}
        }
    }
    None
}

impl ProbeCheck {
    /// Deterministic check of an answer. SECURITY: answers are bounded to 64 KiB (CWE-400).
    pub fn passes(&self, answer: &str) -> bool {
        if answer.len() > 64 << 10 {
            return false;
        }
        match self {
            ProbeCheck::Integer(want) => {
                let t: String = answer
                    .chars()
                    .skip_while(|c| !(c.is_ascii_digit() || *c == '-'))
                    .take_while(|c| c.is_ascii_digit() || *c == '-')
                    .collect();
                t.parse::<i64>().ok() == Some(*want)
            }
            ProbeCheck::JsonKeys(keys) => first_json_object(answer)
                .and_then(|v| {
                    v.as_object().map(|o| {
                        let have: BTreeSet<&str> = o.keys().map(|k| k.as_str()).collect();
                        have == keys.iter().map(|k| k.as_str()).collect()
                    })
                })
                .unwrap_or(false),
            ProbeCheck::ToolCall { name, args } => first_json_object(answer)
                .map(|v| {
                    v.get("name").and_then(|n| n.as_str()) == Some(name.as_str())
                        && v.get("arguments")
                            .and_then(|a| a.as_object())
                            .map(|o| {
                                o.keys().map(|k| k.as_str()).collect::<BTreeSet<_>>()
                                    == args.iter().map(|k| k.as_str()).collect()
                            })
                            .unwrap_or(false)
                })
                .unwrap_or(false),
            ProbeCheck::Contains(parts) => parts.iter().all(|p| answer.contains(p.as_str())),
        }
    }
}

/// Signed scorecard: pass counts per category, bound to the model's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityScorecard {
    pub model_sha256: String,
    pub probe_set_sha256: String,
    /// category -> (passed, total)
    pub results: BTreeMap<String, (usize, usize)>,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl CapabilityScorecard {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            &self.model_sha256,
            &self.probe_set_sha256,
            &self.results,
        ))?)
    }
}

/// Runs every probe through `generate` and signs the result (Ed25519, PKCS#8 key).
pub fn run_capability_scorecard(
    model_sha256: &str,
    probes: &[MicroProbe],
    mut generate: impl FnMut(&str) -> String,
    pkcs8: &[u8],
) -> Result<CapabilityScorecard> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    if probes.is_empty() || probes.len() > 10_000 || model_sha256.len() != 64 {
        return Err(bad("scorecard: bad probes or model digest"));
    }
    let mut results: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for p in probes {
        let ans = generate(&p.prompt);
        let e = results.entry(p.category.clone()).or_default();
        e.1 += 1;
        if p.check.passes(&ans) {
            e.0 += 1;
        }
    }
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| sec("bad Ed25519 key"))?;
    let mut sc = CapabilityScorecard {
        model_sha256: model_sha256.into(),
        probe_set_sha256: sha_hex("NX-PROBES", &[&serde_json::to_vec(probes)?]),
        results,
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: String::new(),
    };
    sc.signature_hex = hex::encode(kp.sign(&sc.message()?).as_ref());
    Ok(sc)
}

/// Verifies a scorecard against a trusted key and the model digest. SECURITY: CWE-347.
pub fn verify_capability_scorecard(
    sc: &CapabilityScorecard,
    trusted_public_key_hex: &str,
    model_sha256: &str,
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    if sc.public_key_hex != trusted_public_key_hex || sc.model_sha256 != model_sha256 {
        return Err(sec("scorecard: untrusted key or different model"));
    }
    let pk = hex::decode(&sc.public_key_hex).map_err(|_| sec("scorecard key"))?;
    let sig = hex::decode(&sc.signature_hex).map_err(|_| sec("scorecard signature"))?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(&sc.message()?, &sig)
        .map_err(|_| sec("scorecard signature invalid"))
}

/// Writes the scorecard into SEG 0 of a `.nxm` v2 container (key `capability_scorecard`) and
/// recomputes the container's Merkle root. The model digest is over SEG 1..=7 (everything but SEG 0).
pub fn stamp_scorecard(
    c: &mut nexus_ollama::safetensors_nx::NxmV2Container,
    sc: &CapabilityScorecard,
) -> Result<()> {
    let mut seg0: serde_json::Value = if c.seg0_superblock_json.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(&c.seg0_superblock_json)?
    };
    seg0.as_object_mut()
        .ok_or_else(|| bad("SEG 0 is not a JSON object"))?
        .insert("capability_scorecard".into(), serde_json::to_value(sc)?);
    c.seg0_superblock_json = serde_json::to_string(&seg0)?;
    c.global_merkle_root = c.compute_global_merkle_root();
    Ok(())
}

/// Digest of a container's model content (SEG 1..=7), what a scorecard binds to.
pub fn nxm_model_digest(c: &nexus_ollama::safetensors_nx::NxmV2Container) -> String {
    sha_hex(
        "NX-NXM-MODEL",
        &[
            c.seg1_execution_dag_json.as_bytes(),
            &c.seg2_tiled_weights,
            &c.seg3_ssm_state_templates,
            &c.seg4_spatial_engram_index,
            &c.seg5_verifier_grammar_contracts,
            &c.seg6_multimodal_codecs,
            &c.seg7_cow_episodic_adapter_ring,
        ],
    )
}

/// Reads and verifies the scorecard of a container.
pub fn read_verified_scorecard(
    c: &nexus_ollama::safetensors_nx::NxmV2Container,
    trusted_public_key_hex: &str,
) -> Result<CapabilityScorecard> {
    if !c.verify_global_merkle_root() {
        return Err(sec("container Merkle root mismatch"));
    }
    let seg0: serde_json::Value = serde_json::from_str(&c.seg0_superblock_json)?;
    let sc: CapabilityScorecard = serde_json::from_value(
        seg0.get("capability_scorecard")
            .cloned()
            .ok_or_else(|| bad("no scorecard in SEG 0"))?,
    )?;
    verify_capability_scorecard(&sc, trusted_public_key_hex, &nxm_model_digest(c))?;
    Ok(sc)
}

// =============================================================================
// CAP-191 Ledger-verified distillation of a MoE teacher into an SSM + sparse-attention student
// =============================================================================

/// Top-1 MoE teacher over a sequence with one step of memory:
/// `y_t = E_{route(x_t)} x_t + mem * E_{route(x_{t-1})} x_{t-1}` (experts are `[dout, din]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MoeTeacher {
    pub din: usize,
    pub dout: usize,
    pub router: Vec<f32>,
    pub experts: Vec<Vec<f32>>,
    pub mem: f32,
}

impl MoeTeacher {
    fn expert_out(&self, x: &[f32]) -> Vec<f32> {
        let scores = matvec_rm(&self.router, self.experts.len(), self.din, x);
        let e = scores
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|x| x.0)
            .unwrap_or(0);
        matvec_rm(&self.experts[e], self.dout, self.din, x)
    }
    pub fn run(&self, xs: &[Vec<f32>]) -> Vec<Vec<f32>> {
        let mut prev: Option<Vec<f32>> = None;
        xs.iter()
            .map(|x| {
                let mut y = self.expert_out(x);
                if let Some(p) = &prev {
                    for (a, b) in y.iter_mut().zip(p) {
                        *a += self.mem * b;
                    }
                }
                prev = Some(self.expert_out(x));
                y
            })
            .collect()
    }
}

/// Student: per-channel scalar-decay SSM state (Mamba-2 style) over a fixed random lift of the
/// input, plus a native-sparse-attention read over the past inputs; a ridge readout is trained on
/// `[x_t, h_t, attn_t, 1]` features.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HybridStudent {
    pub din: usize,
    pub dstate: usize,
    pub dout: usize,
    pub lift: Vec<f32>,
    pub decay: Vec<f32>,
    pub readout: Vec<Vec<f64>>,
}

impl HybridStudent {
    pub fn new(din: usize, dstate: usize, dout: usize, seed: u64) -> Self {
        let lift =
            crate::fourth_mode_backbones::seeded_vec(seed, dstate * din, 1.0 / (din as f32).sqrt());
        let decay = (0..dstate)
            .map(|i| 0.2 + 0.7 * (i as f32 / dstate.max(1) as f32))
            .collect();
        Self {
            din,
            dstate,
            dout,
            lift,
            decay,
            readout: Vec::new(),
        }
    }
    fn features(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let mut h = vec![0.0f32; self.dstate];
        let mut feats = Vec::new();
        let cfg = crate::fourth_mode_backbones::NsaConfig {
            block: 4,
            top_blocks: 2,
            window: 4,
            gates: [0.0, 0.5, 0.5],
        };
        for t in 0..xs.len() {
            let u = matvec_rm(&self.lift, self.dstate, self.din, &xs[t]);
            for i in 0..self.dstate {
                h[i] = self.decay[i] * h[i] + u[i];
            }
            let attn = crate::fourth_mode_backbones::native_sparse_attention(
                &xs[t],
                &xs[..=t],
                &xs[..=t],
                &cfg,
            )?
            .out;
            let mut f = xs[t].clone();
            f.extend_from_slice(&h);
            // Rectified lifts of the input and of the state: piecewise-linear features that let the
            // linear readout follow the teacher's top-1 routing (a pure linear readout cannot).
            f.extend(u.iter().map(|v| v.max(0.0)));
            f.extend(h.iter().map(|v| v.max(0.0)));
            f.extend_from_slice(&attn);
            feats.push(f);
        }
        Ok(feats)
    }
    /// Fits the readout on trajectories (inputs, teacher outputs).
    pub fn fit(
        &mut self,
        trajectories: &[(Vec<Vec<f32>>, Vec<Vec<f32>>)],
        lambda: f64,
    ) -> Result<()> {
        let mut fx = Vec::new();
        let mut fy: Vec<Vec<f32>> = Vec::new();
        for (xs, ys) in trajectories {
            fx.extend(self.features(xs)?);
            fy.extend(ys.iter().cloned());
        }
        if fx.is_empty() {
            return Err(bad("student: no training rows"));
        }
        self.readout = (0..self.dout)
            .map(|o| ridge_fit(&fx, &fy.iter().map(|y| y[o]).collect::<Vec<f32>>(), lambda))
            .collect::<Result<_>>()?;
        Ok(())
    }
    pub fn run(&self, xs: &[Vec<f32>]) -> Result<Vec<Vec<f32>>> {
        let feats = self.features(xs)?;
        Ok(feats
            .iter()
            .map(|f| {
                self.readout
                    .iter()
                    .map(|w| {
                        let n = f.len();
                        (f.iter().zip(w).map(|(a, b)| *a as f64 * b).sum::<f64>()
                            + w.get(n).copied().unwrap_or(0.0)) as f32
                    })
                    .collect()
            })
            .collect())
    }
}

/// Distils only the trajectories whose ledger row verifies (`verified[i]`): the bridge refuses to
/// learn from unverified sweep output.
pub fn distill_through_ledger(
    student: &mut HybridStudent,
    trajectories: &[(Vec<Vec<f32>>, Vec<Vec<f32>>)],
    verified: &[bool],
    lambda: f64,
) -> Result<usize> {
    if verified.len() != trajectories.len() {
        return Err(bad("bridge: one verification flag per trajectory"));
    }
    let keep: Vec<_> = trajectories
        .iter()
        .zip(verified)
        .filter(|(_, v)| **v)
        .map(|(t, _)| t.clone())
        .collect();
    student.fit(&keep, lambda)?;
    Ok(keep.len())
}

// =============================================================================
// CAP-193 RoPE base-frequency harmonisation of Q/K weights for merged cells
// =============================================================================

/// Frequencies of a head: `theta^(-2i/dh)` for `i < dh/2`.
pub fn rope_freqs(theta: f64, dh: usize) -> Vec<f64> {
    (0..dh / 2)
        .map(|i| theta.powf(-2.0 * i as f64 / dh as f64))
        .collect()
}

/// Harmonisation of one merged cell onto a shared RoPE base: per-dimension rescale factors (the
/// LongRoPE / Phi-3 `long_factor` representation), so the cell's rotation under the shared base
/// `theta_dst` equals its original rotation under `theta_src` at every distance.
///
/// Why not re-permute Q/K rows: with the same head dimension both models have `dh/2` pairs, so the
/// only order-preserving one-to-one slot map is the identity, and a position-independent weight
/// transform cannot change a rotation frequency. The exact fix lives in the frequency table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RopeHarmonization {
    pub theta_dst: f64,
    pub dh: usize,
    /// `freq_used[i] = theta_dst^(-2i/dh) * factors[i]`.
    pub factors: Vec<f64>,
}

/// Computes the factors that make base `theta_dst` reproduce base `theta_src` for a head of `dh`.
pub fn harmonize_rope(theta_src: f64, theta_dst: f64, dh: usize) -> Result<RopeHarmonization> {
    if dh == 0
        || !dh.is_multiple_of(2)
        || dh > 4096
        || !(theta_src > 1.0)
        || !(theta_dst > 1.0)
        || !theta_src.is_finite()
        || !theta_dst.is_finite()
    {
        return Err(bad("rope harmonise: bad base or head size"));
    }
    let fs = rope_freqs(theta_src, dh);
    let fd = rope_freqs(theta_dst, dh);
    Ok(RopeHarmonization {
        theta_dst,
        dh,
        factors: fs.iter().zip(&fd).map(|(a, b)| a / b).collect(),
    })
}

/// Frequencies a harmonised cell uses.
pub fn harmonized_freqs(h: &RopeHarmonization) -> Vec<f64> {
    rope_freqs(h.theta_dst, h.dh)
        .iter()
        .zip(&h.factors)
        .map(|(f, s)| f * s)
        .collect()
}

/// Attention logit with an explicit frequency table (NeoX half-split pairs).
pub fn rope_score_with_freqs(q: &[f32], k: &[f32], m: usize, n: usize, freqs: &[f64]) -> f64 {
    let half = q.len() / 2;
    let mut s = 0.0f64;
    for i in 0..half.min(freqs.len()) {
        let ang = freqs[i] * (m as f64 - n as f64);
        let (c, sn) = (ang.cos(), ang.sin());
        let (q1, q2, k1, k2) = (
            q[i] as f64,
            q[i + half] as f64,
            k[i] as f64,
            k[i + half] as f64,
        );
        // rot(q, m) . rot(k, n) = (q1 k1 + q2 k2) cos(d) + (q1 k2 - q2 k1) sin(d), d = f (m - n).
        s += (q1 * k1 + q2 * k2) * c + (q1 * k2 - q2 * k1) * sn;
    }
    s
}

/// Attention logit between query (at position m) and key (at position n) for one head under
/// NeoX RoPE with base `theta` (q, k are the head's `dh` pre-rotation values).
pub fn rope_score(q: &[f32], k: &[f32], m: usize, n: usize, theta: f64) -> f64 {
    let half = q.len() / 2;
    let f = rope_freqs(theta, q.len());
    let mut s = 0.0f64;
    for i in 0..half {
        let ang = f[i] * (m as f64 - n as f64);
        let (c, sn) = (ang.cos(), ang.sin());
        let (q1, q2, k1, k2) = (
            q[i] as f64,
            q[i + half] as f64,
            k[i] as f64,
            k[i + half] as f64,
        );
        // rot(q, m) . rot(k, n) = (q1 k1 + q2 k2) cos(d) + (q1 k2 - q2 k1) sin(d), d = f (m - n).
        s += (q1 * k1 + q2 * k2) * c + (q1 * k2 - q2 * k1) * sn;
    }
    s
}

// =============================================================================
// CAP-196 Pull-and-transcode pipe (HuggingFace safetensors / Ollama GGUF -> ternary cells)
// =============================================================================

/// Source container format of a streamed model file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamFormat {
    Safetensors,
    Gguf,
}

#[derive(Debug, Clone)]
struct PlanTensor {
    name: String,
    ty: nexus_ollama::quant::GgmlType,
    shape: Vec<usize>,
    start: u64,
    end: u64,
}

/// One transcoded tensor in the output index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscodedTensor {
    pub name: String,
    pub shape: Vec<usize>,
    pub cells: usize,
    pub offset: u64,
    pub len: u64,
}

/// What a streamed transcode produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushReport {
    pub tensors: Vec<TranscodedTensor>,
    pub bytes_in: u64,
    pub input_sha256: String,
    pub output_bytes: u64,
    /// Largest number of input bytes held in memory at once.
    pub peak_buffered_bytes: usize,
}

/// Push-based transcoder: feed it the source file's bytes in any chunking; it parses the header,
/// then decodes each tensor (F32/F16/BF16 or any GGML quant type) and writes ternary cell records.
/// Only the header and one tensor are ever held in memory; the source is never written to disk.
pub struct PushTranscoder<W: std::io::Write> {
    fmt: StreamFormat,
    out: W,
    cell_values: usize,
    ceiling: usize,
    head: Vec<u8>,
    plan: Option<Vec<PlanTensor>>,
    cur: usize,
    pos: u64,
    tbuf: Vec<u8>,
    written: u64,
    index: Vec<TranscodedTensor>,
    peak: usize,
    sha_in: sha2::Sha256,
}

const MAX_HEADER_BYTES: usize = 64 << 20;

fn st_dtype(s: &str) -> Option<nexus_ollama::quant::GgmlType> {
    use nexus_ollama::quant::GgmlType as G;
    match s {
        "F32" => Some(G::F32),
        "F16" => Some(G::F16),
        "BF16" => Some(G::BF16),
        _ => None,
    }
}

/// Parses a safetensors header from the start of a stream; `Ok(None)` = need more bytes.
fn parse_st_head(b: &[u8]) -> Result<Option<Vec<PlanTensor>>> {
    if b.len() < 8 {
        return Ok(None);
    }
    let hl = u64::from_le_bytes(b[..8].try_into().map_err(|_| bad("st"))?) as usize;
    if hl > MAX_HEADER_BYTES {
        return Err(sec("safetensors header too large"));
    }
    if b.len() < 8 + hl {
        return Ok(None);
    }
    let v: serde_json::Value = serde_json::from_slice(&b[8..8 + hl])?;
    let obj = v
        .as_object()
        .ok_or_else(|| bad("safetensors header is not an object"))?;
    let base = (8 + hl) as u64;
    let mut ts = Vec::new();
    for (name, t) in obj {
        if name == "__metadata__" {
            continue;
        }
        let dt = t["dtype"].as_str().ok_or_else(|| bad("dtype"))?;
        let ty = st_dtype(dt).ok_or_else(|| bad(format!("unsupported safetensors dtype {dt}")))?;
        let shape: Vec<usize> = t["shape"]
            .as_array()
            .ok_or_else(|| bad("shape"))?
            .iter()
            .map(|x| x.as_u64().map(|v| v as usize).ok_or_else(|| bad("shape")))
            .collect::<Result<_>>()?;
        let off = t["data_offsets"].as_array().ok_or_else(|| bad("offsets"))?;
        let (s, e) = (
            off.first()
                .and_then(|x| x.as_u64())
                .ok_or_else(|| bad("offsets"))?,
            off.get(1)
                .and_then(|x| x.as_u64())
                .ok_or_else(|| bad("offsets"))?,
        );
        let n: usize = shape
            .iter()
            .try_fold(1usize, |a, d| a.checked_mul(*d))
            .ok_or_else(|| bad("shape overflow"))?;
        if e < s || ty.byte_size(n)? as u64 != e - s {
            return Err(bad(format!("tensor {name}: offsets do not match shape")));
        }
        ts.push(PlanTensor {
            name: name.clone(),
            ty,
            shape,
            start: base + s,
            end: base + e,
        });
    }
    ts.sort_by_key(|t| t.start);
    if ts.windows(2).any(|w| w[1].start < w[0].end) {
        return Err(bad("safetensors tensors overlap"));
    }
    Ok(Some(ts))
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}
impl Cur<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])))
    }
    fn string(&mut self) -> Option<std::result::Result<String, ()>> {
        let n = self.u64()?;
        if n > 1 << 20 {
            return Some(Err(()));
        }
        // Not enough bytes yet = None (wait for the next chunk), never "malformed".
        let s = self.take(n as usize)?;
        Some(Ok(String::from_utf8_lossy(s).into_owned()))
    }
}

/// Skips one GGUF metadata value of type `t`; `None` = need more bytes, `Some(Err)` = malformed.
fn gguf_skip_value(
    c: &mut Cur<'_>,
    t: u32,
    depth: u32,
) -> Option<std::result::Result<Option<u64>, ()>> {
    let fixed = match t {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4..=6 => 4,
        10..=12 => 8,
        _ => 0,
    };
    if fixed > 0 {
        let s = c.take(fixed)?;
        let v = match fixed {
            4 => u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64,
            8 => u64::from_le_bytes(s.try_into().unwrap_or([0; 8])),
            _ => 0,
        };
        return Some(Ok(Some(v)));
    }
    match t {
        8 => {
            let n = c.u64()?;
            if n > 1 << 24 {
                return Some(Err(()));
            }
            c.take(n as usize)?;
            Some(Ok(None))
        }
        9 => {
            if depth > 2 {
                return Some(Err(()));
            }
            let et = c.u32()?;
            let n = c.u64()?;
            if n > 1 << 24 {
                return Some(Err(()));
            }
            for _ in 0..n {
                match gguf_skip_value(c, et, depth + 1)? {
                    Ok(_) => {}
                    Err(()) => return Some(Err(())),
                }
            }
            Some(Ok(None))
        }
        _ => Some(Err(())),
    }
}

/// Parses a GGUF (v2/v3) header from the start of a stream; `Ok(None)` = need more bytes.
fn parse_gguf_head(b: &[u8]) -> Result<Option<Vec<PlanTensor>>> {
    let mut c = Cur { b, p: 0 };
    let Some(magic) = c.take(4) else {
        return Ok(None);
    };
    if magic != b"GGUF" {
        return Err(bad("not a GGUF stream"));
    }
    let Some(ver) = c.u32() else { return Ok(None) };
    if !(2..=3).contains(&ver) {
        return Err(bad("unsupported GGUF version"));
    }
    let (Some(nt), Some(nkv)) = (c.u64(), c.u64()) else {
        return Ok(None);
    };
    if nt > 1 << 20 || nkv > 1 << 20 {
        return Err(sec("GGUF counts too large"));
    }
    let mut align = 32u64;
    for _ in 0..nkv {
        let key = match c.string() {
            None => return Ok(None),
            Some(Err(())) => return Err(bad("GGUF key")),
            Some(Ok(k)) => k,
        };
        let Some(t) = c.u32() else { return Ok(None) };
        match gguf_skip_value(&mut c, t, 0) {
            None => return Ok(None),
            Some(Err(())) => return Err(bad("GGUF metadata value")),
            Some(Ok(v)) => {
                if key == "general.alignment" {
                    align = v.unwrap_or(32).clamp(1, 1 << 16);
                }
            }
        }
    }
    let mut ts = Vec::new();
    for _ in 0..nt {
        let name = match c.string() {
            None => return Ok(None),
            Some(Err(())) => return Err(bad("GGUF tensor name")),
            Some(Ok(n)) => n,
        };
        let Some(nd) = c.u32() else { return Ok(None) };
        if nd == 0 || nd > 8 {
            return Err(bad("GGUF tensor rank"));
        }
        let mut ne = Vec::new();
        for _ in 0..nd {
            let Some(d) = c.u64() else { return Ok(None) };
            ne.push(d as usize);
        }
        let (Some(ty), Some(off)) = (c.u32(), c.u64()) else {
            return Ok(None);
        };
        let ty = nexus_ollama::quant::GgmlType::from_id(ty)?;
        let n: usize = ne
            .iter()
            .try_fold(1usize, |a, d| a.checked_mul(*d))
            .ok_or_else(|| bad("GGUF shape overflow"))?;
        let size = ty.byte_size(n)? as u64;
        ne.reverse(); // GGUF ne[0] is the innermost dimension; report row-major shape
        ts.push(PlanTensor {
            name,
            ty,
            shape: ne,
            start: off,
            end: off + size,
        });
    }
    let data_start = (c.p as u64).div_ceil(align) * align;
    for t in &mut ts {
        t.start += data_start;
        t.end += data_start;
    }
    ts.sort_by_key(|t| t.start);
    if ts.windows(2).any(|w| w[1].start < w[0].end) {
        return Err(bad("GGUF tensors overlap"));
    }
    Ok(Some(ts))
}

impl<W: std::io::Write> PushTranscoder<W> {
    /// `ceiling` bounds the bytes of one tensor held in memory (and the header). SECURITY: CWE-400.
    pub fn new(fmt: StreamFormat, out: W, cell_values: usize, ceiling: usize) -> Result<Self> {
        use sha2::Digest;
        if cell_values == 0 || !cell_values.is_multiple_of(4) || ceiling < 4096 {
            return Err(bad("push transcoder: bad cell size or ceiling"));
        }
        Ok(Self {
            fmt,
            out,
            cell_values,
            ceiling,
            head: Vec::new(),
            plan: None,
            cur: 0,
            pos: 0,
            tbuf: Vec::new(),
            written: 0,
            index: Vec::new(),
            peak: 0,
            sha_in: sha2::Sha256::new(),
        })
    }

    fn flush_tensor(&mut self) -> Result<()> {
        let plan = self.plan.as_ref().ok_or_else(|| bad("no plan"))?;
        let t = &plan[self.cur];
        let n: usize = t.shape.iter().product();
        let vals = nexus_ollama::quant::dequantize(t.ty, &self.tbuf, n)?;
        let offset = self.written;
        let mut cells = 0;
        for chunk in vals.chunks(self.cell_values) {
            let rec = crate::fourth_mode_assimilation::encode_ternary_record(chunk)?;
            self.out.write_all(&rec)?;
            self.written += rec.len() as u64;
            cells += 1;
        }
        self.index.push(TranscodedTensor {
            name: t.name.clone(),
            shape: t.shape.clone(),
            cells,
            offset,
            len: self.written - offset,
        });
        self.tbuf.clear();
        self.cur += 1;
        Ok(())
    }

    /// Feeds the next bytes of the source.
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<()> {
        use sha2::Digest;
        self.sha_in.update(chunk);
        while !chunk.is_empty() {
            if self.plan.is_none() {
                let take = chunk
                    .len()
                    .min(MAX_HEADER_BYTES + 8 - self.head.len().min(MAX_HEADER_BYTES + 8));
                if take == 0 {
                    return Err(sec("header larger than 64 MiB"));
                }
                self.head.extend_from_slice(&chunk[..take]);
                self.peak = self.peak.max(self.head.len());
                let parsed = match self.fmt {
                    StreamFormat::Safetensors => parse_st_head(&self.head)?,
                    StreamFormat::Gguf => parse_gguf_head(&self.head)?,
                };
                match parsed {
                    None => {
                        chunk = &chunk[take..];
                        self.pos += take as u64;
                        continue;
                    }
                    Some(plan) => {
                        if let Some(big) = plan
                            .iter()
                            .find(|t| (t.end - t.start) as usize > self.ceiling)
                        {
                            return Err(sec(format!(
                                "tensor {} is larger than the RAM ceiling",
                                big.name
                            )));
                        }
                        // bytes of this chunk past what the header consumed belong to the data area:
                        // rewind to the stream position right after `head`, then replay the remainder.
                        let head_end = self.pos + take as u64;
                        let replay = std::mem::take(&mut self.head);
                        self.plan = Some(plan);
                        self.pos = 0;
                        chunk = &chunk[take..];
                        // re-run the accumulated head bytes through the data path (they include any data prefix)
                        self.consume_data(&replay)?;
                        debug_assert_eq!(self.pos, head_end);
                        continue;
                    }
                }
            }
            let c = chunk;
            chunk = &[];
            self.consume_data(c)?;
        }
        Ok(())
    }

    fn consume_data(&mut self, mut c: &[u8]) -> Result<()> {
        while !c.is_empty() {
            let Some(plan) = self.plan.as_ref() else {
                return Err(bad("no plan"));
            };
            if self.cur >= plan.len() {
                // trailing bytes after the last tensor are ignored (padding)
                self.pos += c.len() as u64;
                return Ok(());
            }
            let t = &plan[self.cur];
            if self.pos < t.start {
                let skip = ((t.start - self.pos) as usize).min(c.len());
                self.pos += skip as u64;
                c = &c[skip..];
                continue;
            }
            let need = (t.end - self.pos) as usize;
            let take = need.min(c.len());
            self.tbuf.extend_from_slice(&c[..take]);
            self.peak = self.peak.max(self.tbuf.len());
            self.pos += take as u64;
            c = &c[take..];
            if self.pos == t.end {
                self.flush_tensor()?;
            }
        }
        Ok(())
    }

    /// Ends the stream: every tensor must be complete. Writes the index trailer
    /// (`index JSON`, u64 length, `NXTI`) and returns the report.
    pub fn finish(mut self) -> Result<(W, PushReport)> {
        use sha2::Digest;
        let plan = self
            .plan
            .as_ref()
            .ok_or_else(|| bad("stream ended inside the header"))?;
        if self.cur != plan.len() {
            return Err(bad(format!(
                "stream ended inside tensor {}",
                plan.get(self.cur).map(|t| t.name.as_str()).unwrap_or("?")
            )));
        }
        let idx = serde_json::to_vec(&self.index)?;
        self.out.write_all(&idx)?;
        self.out.write_all(&(idx.len() as u64).to_le_bytes())?;
        self.out.write_all(b"NXTI")?;
        self.out.flush()?;
        let report = PushReport {
            tensors: self.index,
            bytes_in: self.pos,
            input_sha256: hex::encode(self.sha_in.finalize()),
            output_bytes: self.written + idx.len() as u64 + 12,
            peak_buffered_bytes: self.peak,
        };
        Ok((self.out, report))
    }
}

/// Where a pull may go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullPolicy {
    /// Host suffixes allowed for https (and for redirects).
    pub allowed_host_suffixes: Vec<String>,
    /// Test-only: allow plain http to 127.0.0.1 / ::1.
    pub allow_loopback_http: bool,
    pub max_bytes: u64,
}

impl Default for PullPolicy {
    fn default() -> Self {
        Self {
            allowed_host_suffixes: [
                "huggingface.co",
                "hf.co",
                "ollama.ai",
                "ollama.com",
                "r2.cloudflarestorage.com",
                "xethub.hf.co",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            allow_loopback_http: false,
            max_bytes: 512 << 30,
        }
    }
}

/// SECURITY: https only to allow-listed hosts; plain http only to loopback when the policy says so
/// (SSRF, CWE-918).
pub fn check_pull_url(url: &str, p: &PullPolicy) -> Result<reqwest::Url> {
    let u = reqwest::Url::parse(url).map_err(|_| sec("pull: bad URL"))?;
    let host = u
        .host_str()
        .ok_or_else(|| sec("pull: URL has no host"))?
        .to_ascii_lowercase();
    let loopback = host == "127.0.0.1" || host == "[::1]" || host == "::1";
    match u.scheme() {
        "https"
            if p.allowed_host_suffixes
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}"))) =>
        {
            Ok(u)
        }
        "http" if p.allow_loopback_http && loopback => Ok(u),
        _ => Err(sec(format!(
            "pull: host {host} / scheme {} not allowed",
            u.scheme()
        ))),
    }
}

/// Streams `url` through the transcoder into `out_path` (temp file + rename). The source bytes are
/// hashed as they pass; when `expected_sha256` is given and differs, nothing is kept.
pub async fn pull_and_transcode(
    url: &str,
    expected_sha256: Option<&str>,
    fmt: StreamFormat,
    out_path: &Path,
    cell_values: usize,
    ceiling: usize,
    policy: &PullPolicy,
) -> Result<PushReport> {
    use futures_util::StreamExt;
    let u = check_pull_url(url, policy)?;
    let pol = policy.clone();
    let client = nexus_tls::http_client_builder()
        .redirect(reqwest::redirect::Policy::custom(move |a| {
            if a.previous().len() >= 5 || check_pull_url(a.url().as_str(), &pol).is_err() {
                a.error("redirect to a host outside the pull policy")
            } else {
                a.follow()
            }
        }))
        .connect_timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| bad(format!("http client: {e}")))?;
    let resp = client
        .get(u)
        .send()
        .await
        .map_err(|e| bad(format!("pull: {e}")))?;
    if !resp.status().is_success() {
        return Err(bad(format!("pull: HTTP {}", resp.status())));
    }
    let tmp = out_path.with_extension("partial");
    let result = async {
        let f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
        let mut tx = PushTranscoder::new(fmt, f, cell_values, ceiling)?;
        let mut stream = resp.bytes_stream();
        let mut total = 0u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| bad(format!("pull stream: {e}")))?;
            total += chunk.len() as u64;
            if total > policy.max_bytes {
                return Err(sec("pull: larger than max_bytes"));
            }
            tx.feed(&chunk)?;
        }
        let (_, rep) = tx.finish()?;
        if let Some(want) = expected_sha256 {
            if !rep.input_sha256.eq_ignore_ascii_case(want) {
                return Err(sec(
                    "pull: source sha256 does not match the expected digest",
                ));
            }
        }
        Ok(rep)
    }
    .await;
    match result {
        Ok(rep) => {
            std::fs::rename(&tmp, out_path)?;
            Ok(rep)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn valid_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
        && !s.contains("..")
        && !s.starts_with('/')
}

/// Resolves an Ollama registry model to its GGUF blob URL, digest and size.
pub async fn ollama_registry_blob(
    model: &str,
    tag: &str,
    policy: &PullPolicy,
) -> Result<(String, String, u64)> {
    if !valid_ref(model) || !valid_ref(tag) || tag.contains('/') {
        return Err(sec("ollama ref: invalid characters"));
    }
    let ns = if model.contains('/') {
        model.to_string()
    } else {
        format!("library/{model}")
    };
    let url = format!("https://registry.ollama.ai/v2/{ns}/manifests/{tag}");
    check_pull_url(&url, policy)?;
    let client = nexus_tls::http_client_builder()
        .connect_timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| bad(format!("http client: {e}")))?;
    let v: serde_json::Value = client
        .get(&url)
        .header(
            "Accept",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
        .send()
        .await
        .map_err(|e| bad(format!("manifest: {e}")))?
        .json()
        .await
        .map_err(|e| bad(format!("manifest: {e}")))?;
    let layer = v["layers"]
        .as_array()
        .and_then(|ls| {
            ls.iter()
                .find(|l| l["mediaType"] == "application/vnd.ollama.image.model")
        })
        .ok_or_else(|| bad("manifest has no model layer"))?;
    let digest = layer["digest"].as_str().ok_or_else(|| bad("digest"))?;
    let hexd = digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| sec("bad digest"))?;
    Ok((
        format!("https://registry.ollama.ai/v2/{ns}/blobs/{digest}"),
        hexd.to_string(),
        layer["size"].as_u64().unwrap_or(0),
    ))
}

/// Resolves a HuggingFace file to its download URL, LFS sha256 and size.
pub async fn huggingface_file(
    repo: &str,
    file: &str,
    policy: &PullPolicy,
) -> Result<(String, String, u64)> {
    if !valid_ref(repo) || !valid_ref(file) {
        return Err(sec("hf ref: invalid characters"));
    }
    let api = format!("https://huggingface.co/api/models/{repo}?blobs=true");
    check_pull_url(&api, policy)?;
    let client = nexus_tls::http_client_builder()
        .connect_timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| bad(format!("http client: {e}")))?;
    let v: serde_json::Value = client
        .get(&api)
        .send()
        .await
        .map_err(|e| bad(format!("hf api: {e}")))?
        .json()
        .await
        .map_err(|e| bad(format!("hf api: {e}")))?;
    let s = v["siblings"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["rfilename"] == file))
        .ok_or_else(|| bad("file not in repo"))?;
    let sha = s["lfs"]["sha256"]
        .as_str()
        .ok_or_else(|| bad("file is not an LFS file (no sha256)"))?;
    Ok((
        format!("https://huggingface.co/{repo}/resolve/main/{file}"),
        sha.to_string(),
        s["lfs"]["size"].as_u64().unwrap_or(0),
    ))
}

// =============================================================================
// CAP-200 Legacy-format projection: expose a .nxm v2 as a virtual .safetensors / .gguf
// =============================================================================

/// Tensor table entry kept in SEG 0 (`nx_tensors`), pointing into SEG 2 (little-endian f32).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxTensorEntry {
    pub name: String,
    pub shape: Vec<usize>,
    pub offset: u64,
    pub len: u64,
}

/// Builds a `.nxm` v2 container holding f32 tensors (SEG 2) with their table in SEG 0.
pub fn build_tensor_nxm(
    tensors: &BTreeMap<String, (Vec<usize>, Vec<f32>)>,
    arch: &str,
) -> Result<nexus_ollama::safetensors_nx::NxmV2Container> {
    let mut seg2 = Vec::new();
    let mut table = Vec::new();
    for (name, (shape, vals)) in tensors {
        if shape.iter().product::<usize>() != vals.len() || name.is_empty() || name.len() > 512 {
            return Err(bad(format!("tensor {name}: shape mismatch")));
        }
        seg2.resize(seg2.len().div_ceil(64) * 64, 0);
        let off = seg2.len() as u64;
        seg2.extend(vals.iter().flat_map(|v| v.to_le_bytes()));
        table.push(NxTensorEntry {
            name: name.clone(),
            shape: shape.clone(),
            offset: off,
            len: vals.len() as u64 * 4,
        });
    }
    let seg0 = serde_json::json!({ "format": "nxm-v2", "architecture": arch, "nx_tensors": table });
    let mut c = nexus_ollama::safetensors_nx::NxmV2Container {
        seg0_superblock_json: seg0.to_string(),
        seg1_execution_dag_json: "{}".into(),
        seg2_tiled_weights: seg2,
        seg3_ssm_state_templates: Vec::new(),
        seg4_spatial_engram_index: Vec::new(),
        seg5_verifier_grammar_contracts: Vec::new(),
        seg6_multimodal_codecs: Vec::new(),
        seg7_cow_episodic_adapter_ring: Vec::new(),
        encrypted_segments_mask: 0,
        global_merkle_root: [0; 32],
    };
    c.global_merkle_root = c.compute_global_merkle_root();
    Ok(c)
}

/// Reads and validates the tensor table. SECURITY: every entry must lie inside SEG 2 (CWE-125).
pub fn nxm_tensor_table(
    c: &nexus_ollama::safetensors_nx::NxmV2Container,
) -> Result<(String, Vec<NxTensorEntry>)> {
    let v: serde_json::Value = serde_json::from_str(&c.seg0_superblock_json)?;
    let arch = v["architecture"].as_str().unwrap_or("unknown").to_string();
    let t: Vec<NxTensorEntry> = serde_json::from_value(
        v.get("nx_tensors")
            .cloned()
            .ok_or_else(|| bad("SEG 0 has no nx_tensors table"))?,
    )?;
    for e in &t {
        let n = e
            .shape
            .iter()
            .try_fold(1u64, |a, d| a.checked_mul(*d as u64))
            .ok_or_else(|| bad("shape overflow"))?;
        if n * 4 != e.len
            || e.offset
                .checked_add(e.len)
                .is_none_or(|end| end > c.seg2_tiled_weights.len() as u64)
        {
            return Err(sec(format!("tensor {} outside SEG 2", e.name)));
        }
    }
    Ok((arch, t))
}

#[derive(Debug, Clone)]
enum Piece {
    Owned(Arc<Vec<u8>>),
    Seg2 { offset: u64 },
    Zero,
}

/// A virtual file assembled from owned header bytes and slices of SEG 2: nothing is copied or
/// written to disk; reads are served piecewise.
#[derive(Debug, Clone)]
pub struct LegacyProjection {
    pieces: Vec<(u64, u64, Piece)>,
    seg2: Arc<Vec<u8>>,
    total: u64,
}

impl LegacyProjection {
    fn push(&mut self, len: u64, p: Piece) {
        if len > 0 {
            self.pieces.push((self.total, len, p));
            self.total += len;
        }
    }
    pub fn len(&self) -> u64 {
        self.total
    }
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Projects the container as a `.safetensors` file (F32 tensors).
    pub fn safetensors(c: &nexus_ollama::safetensors_nx::NxmV2Container) -> Result<Self> {
        if !c.verify_global_merkle_root() {
            return Err(sec("container Merkle root mismatch"));
        }
        let (arch, mut table) = nxm_tensor_table(c)?;
        // one order for both the header offsets and the data pieces
        table.sort_by(|a, b| a.name.cmp(&b.name));
        let mut hdr = serde_json::Map::new();
        hdr.insert("__metadata__".into(), serde_json::json!({ "format": "pt", "source": "nxm-v2 projection", "architecture": arch }));
        let mut cur = 0u64;
        for e in &table {
            hdr.insert(e.name.clone(), serde_json::json!({ "dtype": "F32", "shape": e.shape, "data_offsets": [cur, cur + e.len] }));
            cur += e.len;
        }
        let mut hj = serde_json::to_vec(&serde_json::Value::Object(hdr))?;
        hj.resize(hj.len().div_ceil(8) * 8, b' ');
        let mut head = (hj.len() as u64).to_le_bytes().to_vec();
        head.extend_from_slice(&hj);
        let mut p = Self {
            pieces: Vec::new(),
            seg2: Arc::new(c.seg2_tiled_weights.clone()),
            total: 0,
        };
        p.push(head.len() as u64, Piece::Owned(Arc::new(head)));
        for e in &table {
            p.push(e.len, Piece::Seg2 { offset: e.offset });
        }
        Ok(p)
    }

    /// Projects the container as a GGUF v3 file (F32 tensors, 32-byte alignment).
    pub fn gguf(c: &nexus_ollama::safetensors_nx::NxmV2Container) -> Result<Self> {
        if !c.verify_global_merkle_root() {
            return Err(sec("container Merkle root mismatch"));
        }
        let (arch, table) = nxm_tensor_table(c)?;
        let mut h = b"GGUF".to_vec();
        h.extend_from_slice(&3u32.to_le_bytes());
        h.extend_from_slice(&(table.len() as u64).to_le_bytes());
        h.extend_from_slice(&2u64.to_le_bytes());
        let gstr = |h: &mut Vec<u8>, s: &str| {
            h.extend_from_slice(&(s.len() as u64).to_le_bytes());
            h.extend_from_slice(s.as_bytes());
        };
        gstr(&mut h, "general.architecture");
        h.extend_from_slice(&8u32.to_le_bytes());
        gstr(&mut h, &arch);
        gstr(&mut h, "general.alignment");
        h.extend_from_slice(&4u32.to_le_bytes());
        h.extend_from_slice(&32u32.to_le_bytes());
        let mut off = 0u64;
        let mut layout = Vec::new();
        for e in &table {
            gstr(&mut h, &e.name);
            h.extend_from_slice(&(e.shape.len() as u32).to_le_bytes());
            for d in e.shape.iter().rev() {
                h.extend_from_slice(&(*d as u64).to_le_bytes());
            }
            h.extend_from_slice(&0u32.to_le_bytes()); // GGML_TYPE_F32
            h.extend_from_slice(&off.to_le_bytes());
            layout.push((off, e));
            off = (off + e.len).div_ceil(32) * 32;
        }
        h.resize(h.len().div_ceil(32) * 32, 0);
        let mut p = Self {
            pieces: Vec::new(),
            seg2: Arc::new(c.seg2_tiled_weights.clone()),
            total: 0,
        };
        p.push(h.len() as u64, Piece::Owned(Arc::new(h)));
        let mut pos = 0u64;
        for (o, e) in layout {
            p.push(o - pos, Piece::Zero);
            p.push(e.len, Piece::Seg2 { offset: e.offset });
            pos = o + e.len;
        }
        Ok(p)
    }

    /// Copies bytes `[at, at + buf.len())` of the virtual file into `buf`; returns the count.
    pub fn read_at(&self, at: u64, buf: &mut [u8]) -> usize {
        let mut done = 0usize;
        let mut pos = at;
        let i0 = self.pieces.partition_point(|(s, l, _)| s + l <= at);
        for (s, l, piece) in &self.pieces[i0..] {
            if done == buf.len() || pos >= self.total {
                break;
            }
            let within = pos - s;
            let n = ((l - within) as usize).min(buf.len() - done);
            let dst = &mut buf[done..done + n];
            match piece {
                Piece::Owned(b) => dst.copy_from_slice(&b[within as usize..within as usize + n]),
                Piece::Seg2 { offset } => {
                    let o = (*offset + within) as usize;
                    dst.copy_from_slice(&self.seg2[o..o + n]);
                }
                Piece::Zero => dst.fill(0),
            }
            done += n;
            pos += n as u64;
        }
        done
    }

    /// `Read + Seek` view over the projection.
    pub fn reader(&self) -> ProjectionReader<'_> {
        ProjectionReader { p: self, pos: 0 }
    }
}

/// Cursor over a [`LegacyProjection`].
pub struct ProjectionReader<'a> {
    p: &'a LegacyProjection,
    pos: u64,
}

impl std::io::Read for ProjectionReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.p.read_at(self.pos, buf);
        self.pos += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for ProjectionReader<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let new = match to {
            std::io::SeekFrom::Start(o) => o as i128,
            std::io::SeekFrom::End(o) => self.p.total as i128 + o as i128,
            std::io::SeekFrom::Current(o) => self.pos as i128 + o as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// Serves projections over HTTP/1.1 (`GET`/`HEAD`, single `Range: bytes=a-b`), one thread per
/// connection, until `stop` is set.
/// SECURITY: loopback-only listener unless `allow_non_loopback`; request head capped at 8 KiB;
/// 5 s read timeout; at most 16 concurrent connections; names are exact-match only (no paths,
/// CWE-22, CWE-400).
pub fn serve_projections(
    listener: std::net::TcpListener,
    files: Arc<BTreeMap<String, Arc<LegacyProjection>>>,
    stop: Arc<AtomicBool>,
    allow_non_loopback: bool,
) -> Result<()> {
    if !allow_non_loopback && !listener.local_addr()?.ip().is_loopback() {
        return Err(sec("projection server must bind to loopback"));
    }
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicU64::new(0));
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::Acquire) >= 16 {
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::AcqRel);
                let (files, active) = (files.clone(), active.clone());
                std::thread::spawn(move || {
                    let _ = handle_projection_conn(stream, &files);
                    active.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn handle_projection_conn(
    mut s: std::net::TcpStream,
    files: &BTreeMap<String, Arc<LegacyProjection>>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut head = Vec::new();
    let mut b = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut b)?;
        if n == 0 || head.len() > 8192 {
            return Ok(());
        }
        head.extend_from_slice(&b[..n]);
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let req: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    let (method, path) = (
        req.first().copied().unwrap_or(""),
        req.get(1).copied().unwrap_or(""),
    );
    let range = lines
        .find_map(|l| {
            l.strip_prefix("Range: ")
                .or_else(|| l.strip_prefix("range: "))
        })
        .map(|r| r.trim().to_string());
    let reply = |s: &mut std::net::TcpStream, code: &str, hdrs: &str| {
        s.write_all(format!("HTTP/1.1 {code}\r\n{hdrs}Connection: close\r\n\r\n").as_bytes())
    };
    if method != "GET" && method != "HEAD" {
        return reply(&mut s, "405 Method Not Allowed", "Content-Length: 0\r\n");
    }
    let Some(p) = path.strip_prefix('/').and_then(|n| files.get(n)) else {
        return reply(&mut s, "404 Not Found", "Content-Length: 0\r\n");
    };
    let total = p.len();
    let (start, end, partial) = match range.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
        Some(r) => {
            let (a, z) = r.split_once('-').unwrap_or(("", ""));
            let a: u64 = match a.parse() {
                Ok(v) => v,
                Err(_) => {
                    return reply(
                        &mut s,
                        "416 Range Not Satisfiable",
                        &format!("Content-Range: bytes */{total}\r\nContent-Length: 0\r\n"),
                    )
                }
            };
            let z: u64 = if z.is_empty() {
                total.saturating_sub(1)
            } else {
                z.parse().unwrap_or(u64::MAX)
            };
            if a >= total || z < a {
                return reply(
                    &mut s,
                    "416 Range Not Satisfiable",
                    &format!("Content-Range: bytes */{total}\r\nContent-Length: 0\r\n"),
                );
            }
            (a, z.min(total - 1) + 1, true)
        }
        None => (0, total, false),
    };
    let hdrs = if partial {
        format!("Content-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n", end - 1, end - start)
    } else {
        format!("Content-Length: {total}\r\nAccept-Ranges: bytes\r\n")
    };
    reply(
        &mut s,
        if partial {
            "206 Partial Content"
        } else {
            "200 OK"
        },
        &hdrs,
    )?;
    if method == "HEAD" {
        return Ok(());
    }
    let mut pos = start;
    let mut buf = vec![0u8; 64 << 10];
    while pos < end {
        let n = ((end - pos) as usize).min(buf.len());
        let got = p.read_at(pos, &mut buf[..n]);
        if got == 0 {
            break;
        }
        s.write_all(&buf[..got])?;
        pos += got as u64;
    }
    Ok(())
}

/// Read-only FUSE mount of legacy-format projections (opt-in feature `fuse-mount`, Unix only).
/// SECURITY: read-only mount (`ro`), regular files only, no write/create/unlink handlers; reads are
/// bounded by the projection length (CWE-125).
#[cfg(all(unix, feature = "fuse-mount"))]
pub mod legacy_fuse {
    use super::LegacyProjection;
    use fuser::{
        Config, Errno, FileAttr, FileHandle, FileType, Filesystem, Generation, INodeNo, LockOwner,
        MountOption, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, Request,
    };
    use std::ffi::OsStr;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    const TTL: Duration = Duration::from_secs(1);

    /// The filesystem: a root directory with one file per projection (inode 2..).
    pub struct ProjectionFs {
        files: Vec<(String, Arc<LegacyProjection>)>,
    }

    fn attr(ino: u64, kind: FileType, size: u64) -> FileAttr {
        FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: size.div_ceil(512),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind,
            perm: if kind == FileType::Directory {
                0o555
            } else {
                0o444
            },
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        }
    }

    impl ProjectionFs {
        fn file(&self, ino: INodeNo) -> Option<&(String, Arc<LegacyProjection>)> {
            let i = u64::from(ino);
            if i < 2 {
                return None;
            }
            self.files.get((i - 2) as usize)
        }
    }

    impl Filesystem for ProjectionFs {
        fn lookup(&self, _r: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
            if u64::from(parent) != 1 {
                return reply.error(Errno::ENOENT);
            }
            match self.files.iter().position(|(n, _)| OsStr::new(n) == name) {
                Some(i) => reply.entry(
                    &TTL,
                    &attr(i as u64 + 2, FileType::RegularFile, self.files[i].1.len()),
                    Generation(0),
                ),
                None => reply.error(Errno::ENOENT),
            }
        }
        fn getattr(&self, _r: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
            if u64::from(ino) == 1 {
                return reply.attr(&TTL, &attr(1, FileType::Directory, 0));
            }
            match self.file(ino) {
                Some((_, p)) => {
                    reply.attr(&TTL, &attr(u64::from(ino), FileType::RegularFile, p.len()))
                }
                None => reply.error(Errno::ENOENT),
            }
        }
        fn read(
            &self,
            _r: &Request,
            ino: INodeNo,
            _fh: FileHandle,
            offset: u64,
            size: u32,
            _f: OpenFlags,
            _l: Option<LockOwner>,
            reply: ReplyData,
        ) {
            match self.file(ino) {
                Some((_, p)) => {
                    let n = (size as u64)
                        .min(p.len().saturating_sub(offset))
                        .min(16 << 20) as usize;
                    let mut buf = vec![0u8; n];
                    let got = p.read_at(offset, &mut buf);
                    reply.data(&buf[..got]);
                }
                None => reply.error(Errno::ENOENT),
            }
        }
        fn readdir(
            &self,
            _r: &Request,
            ino: INodeNo,
            _fh: FileHandle,
            offset: u64,
            mut reply: ReplyDirectory,
        ) {
            if u64::from(ino) != 1 {
                return reply.error(Errno::ENOENT);
            }
            let mut entries = vec![
                (1u64, FileType::Directory, ".".to_string()),
                (1, FileType::Directory, "..".to_string()),
            ];
            entries.extend(
                self.files
                    .iter()
                    .enumerate()
                    .map(|(i, (n, _))| (i as u64 + 2, FileType::RegularFile, n.clone())),
            );
            for (i, (ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
                if reply.add(INodeNo(ino), (i + 1) as u64, kind, name) {
                    break;
                }
            }
            reply.ok();
        }
    }

    /// Mounts the projections read-only at `mountpoint`; unmounts when the session is dropped.
    /// SECURITY: file names must be single path components (CWE-22).
    pub fn mount_projections(
        files: Vec<(String, Arc<LegacyProjection>)>,
        mountpoint: &std::path::Path,
    ) -> crate::error::Result<fuser::BackgroundSession> {
        for (n, _) in &files {
            crate::fourth_mode_assimilation::safe_component(n)?;
        }
        let mut cfg = Config::default();
        cfg.mount_options.push(MountOption::RO);
        cfg.mount_options
            .push(MountOption::FSName("nexus-nxm".into()));
        fuser::spawn_mount(ProjectionFs { files }, mountpoint, &cfg)
            .map_err(crate::error::RuntimeError::Io)
    }
}

// =============================================================================
// Grid topic V-2 (CAP-1094 row): dense FFN -> balanced k-means 4 KB micro-cell sparse decomposer
// =============================================================================

/// A dense SwiGLU FFN split into equal-size neuron clusters (balanced k-means over the gate rows),
/// each compiled into Cell-Major 4 KB micro-cells, with a centroid router for sparse execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FfnDecomposition {
    pub d: usize,
    pub d_ff: usize,
    /// Neuron ids of each cluster (every cluster has exactly `d_ff / k` neurons).
    pub clusters: Vec<Vec<usize>>,
    /// Router centroid of each cluster (mean of its normalised gate rows), `[k][d]`.
    pub centroids: Vec<Vec<f32>>,
    /// Bytes of one compiled micro-cell group (one cluster), page-rounded.
    pub cell_bytes: Vec<usize>,
    pub iterations: usize,
}

fn normalise(v: &[f32]) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
    v.iter().map(|x| x / n).collect()
}

/// Balanced k-means of the FFN's gate rows into `k` clusters of exactly `d_ff / k` neurons.
/// Assignment is a greedy capacity-constrained matching by cosine (largest similarities first),
/// so balance is exact; `iters` Lloyd rounds refine the centroids. Deterministic (seeded init).
pub fn balanced_kmeans_decompose(
    ffn: &SwigluFfn,
    k: usize,
    iters: usize,
    seed: u64,
) -> Result<FfnDecomposition> {
    ffn.validate()?;
    if k == 0 || !ffn.d_ff.is_multiple_of(k) || k > 4096 || iters > 100 {
        return Err(bad(
            "k-means decompose: k must divide d_ff (<= 4096 clusters, <= 100 iterations)",
        ));
    }
    let cap = ffn.d_ff / k;
    let rows: Vec<Vec<f32>> = (0..ffn.d_ff)
        .map(|n| normalise(&ffn.wg[n * ffn.d..(n + 1) * ffn.d]))
        .collect();
    // Seeded init: k distinct rows chosen by a stride walk.
    let stride = (seed as usize % ffn.d_ff).max(1) | 1;
    let mut centroids: Vec<Vec<f32>> = (0..k)
        .map(|i| rows[(i * stride * cap + seed as usize) % ffn.d_ff].clone())
        .collect();
    let mut clusters = vec![Vec::new(); k];
    let mut done = 0;
    for it in 0..=iters {
        let mut pairs: Vec<(f32, usize, usize)> = Vec::with_capacity(ffn.d_ff * k);
        for (n, r) in rows.iter().enumerate() {
            for (c, cen) in centroids.iter().enumerate() {
                pairs.push((cosine(r, cen), n, c));
            }
        }
        pairs.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.1.cmp(&b.1))
                .then(a.2.cmp(&b.2))
        });
        let mut owner = vec![usize::MAX; ffn.d_ff];
        let mut fill = vec![0usize; k];
        for (_, n, c) in pairs {
            if owner[n] == usize::MAX && fill[c] < cap {
                owner[n] = c;
                fill[c] += 1;
            }
        }
        let mut next = vec![Vec::new(); k];
        for (n, &c) in owner.iter().enumerate() {
            next[c].push(n);
        }
        let stable = next == clusters;
        clusters = next;
        done = it;
        centroids = clusters
            .iter()
            .map(|ns| {
                normalise(
                    &(0..ffn.d)
                        .map(|j| ns.iter().map(|&n| rows[n][j]).sum::<f32>())
                        .collect::<Vec<f32>>(),
                )
            })
            .collect();
        if stable {
            break;
        }
    }
    // Compile every cluster into Cell-Major 4 KB micro-cells (gate/up rows + down columns).
    let mut cell_bytes = Vec::with_capacity(k);
    for ns in &clusters {
        let sub = ffn.keep(ns);
        let cells = nexus_ollama::safetensors_nx::compile_ffn_to_cell_major(
            0,
            sub.d,
            sub.d_ff,
            sub.d_ff,
            &sub.wg,
            &sub.wu,
            &sub.wd,
            "kmeans-decompose",
            "Apache-2.0",
        )
        .map_err(|e| bad(format!("cell compile: {e}")))?;
        let raw: usize = cells
            .iter()
            .map(|c| {
                c.gate_packed.len()
                    + c.up_packed.len()
                    + c.down_transposed_packed.len()
                    + 4 * (c.gate_scales.len() + c.up_scales.len() + c.down_scales.len())
            })
            .sum();
        cell_bytes.push(raw.div_ceil(CODEC_PAGE) * CODEC_PAGE);
    }
    Ok(FfnDecomposition {
        d: ffn.d,
        d_ff: ffn.d_ff,
        clusters,
        centroids,
        cell_bytes,
        iterations: done,
    })
}

impl FfnDecomposition {
    /// Clusters chosen for `x`: the `top` largest centroid scores.
    pub fn route(&self, x: &[f32], top: usize) -> Vec<usize> {
        let mut s: Vec<(f32, usize)> = self
            .centroids
            .iter()
            .enumerate()
            .map(|(c, cen)| (cen.iter().zip(x).map(|(a, b)| a * b).sum::<f32>(), c))
            .collect();
        s.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.1.cmp(&b.1))
        });
        s.into_iter().take(top).map(|p| p.1).collect()
    }
    /// Sparse forward: only the routed clusters' neurons run.
    pub fn forward(&self, ffn: &SwigluFfn, x: &[f32], top: usize) -> Vec<f32> {
        let mut keep: Vec<usize> = self
            .route(x, top)
            .into_iter()
            .flat_map(|c| self.clusters[c].iter().copied())
            .collect();
        keep.sort_unstable();
        ffn.keep(&keep).forward(x)
    }
    /// Checks exact balance and that clusters partition the neurons.
    pub fn validate(&self) -> Result<()> {
        let cap = self.d_ff / self.clusters.len().max(1);
        let mut seen = vec![false; self.d_ff];
        for ns in &self.clusters {
            if ns.len() != cap {
                return Err(bad("decomposition: unbalanced cluster"));
            }
            for &n in ns {
                if n >= self.d_ff || std::mem::replace(&mut seen[n], true) {
                    return Err(bad("decomposition: clusters do not partition the neurons"));
                }
            }
        }
        if seen.iter().any(|s| !s)
            || self.centroids.len() != self.clusters.len()
            || self
                .centroids
                .iter()
                .any(|c| c.len() != self.d || c.iter().any(|v| !v.is_finite()))
        {
            return Err(bad("decomposition: centroids"));
        }
        Ok(())
    }
}

// =============================================================================
// Grid topic V-7 (CAP-1099 row): live Mode-1 chat while background workers compile Cell-Major tiles
// =============================================================================

/// Resumable background compile of a dense FFN into Cell-Major tiles, one tile per step, while the
/// foreground keeps answering through the dense (Mode-1) path. State is plain data so it can be
/// framed, saved, rolled back and sealed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackgroundTileCompile {
    pub ffn: SwigluFfn,
    pub neurons_per_tile: usize,
    /// SHA-256 of each compiled tile, in order.
    pub tile_digests: Vec<String>,
}

impl BackgroundTileCompile {
    pub fn new(ffn: SwigluFfn, neurons_per_tile: usize) -> Result<Self> {
        ffn.validate()?;
        if neurons_per_tile == 0 || !ffn.d_ff.is_multiple_of(neurons_per_tile) {
            return Err(bad("tile compile: tile size must divide d_ff"));
        }
        Ok(Self {
            ffn,
            neurons_per_tile,
            tile_digests: Vec::new(),
        })
    }
    pub fn total_tiles(&self) -> usize {
        self.ffn.d_ff / self.neurons_per_tile
    }
    pub fn is_done(&self) -> bool {
        self.tile_digests.len() == self.total_tiles()
    }
    fn tile_digest(&self, t: usize) -> Result<String> {
        let ns: Vec<usize> = (t * self.neurons_per_tile..(t + 1) * self.neurons_per_tile).collect();
        let sub = self.ffn.keep(&ns);
        let cells = nexus_ollama::safetensors_nx::compile_ffn_to_cell_major(
            0,
            sub.d,
            sub.d_ff,
            sub.d_ff,
            &sub.wg,
            &sub.wu,
            &sub.wd,
            "bg-compile",
            "Apache-2.0",
        )
        .map_err(|e| bad(format!("cell compile: {e}")))?;
        Ok(hex::encode(
            cells
                .first()
                .map(|c| c.merkle_leaf_sha256)
                .unwrap_or([0; 32]),
        ))
    }
    /// Compiles the next tile (no-op when done). Returns true when a tile was compiled.
    pub fn step(&mut self) -> Result<bool> {
        if self.is_done() {
            return Ok(false);
        }
        let d = self.tile_digest(self.tile_digests.len())?;
        self.tile_digests.push(d);
        Ok(true)
    }
    /// Mode-1 answer during compilation: the dense path, independent of compile progress.
    pub fn chat(&self, x: &[f32]) -> Vec<f32> {
        self.ffn.forward(x)
    }
    /// Every recorded digest equals a fresh compile of that tile.
    pub fn verify(&self) -> Result<()> {
        if self.tile_digests.len() > self.total_tiles() {
            return Err(bad("tile compile: too many tiles"));
        }
        for (t, d) in self.tile_digests.iter().enumerate() {
            if *d != self.tile_digest(t)? {
                return Err(sec(format!("tile {t} digest mismatch")));
            }
        }
        Ok(())
    }
}
