// =============================================================================
// Security references in this file: NIST AC-3, CWE-862, NIST SC-39, CWE-250, CWE-636, NIST SI-7, CWE-345, CWE-400 (cited in the comments below).
//
// File: crates/nexus-runtime/src/dreaming.rs
// Purpose: Sleep-cycle counterfactual dreaming (fourth mode CAP-410, Domain XI topic 6, 2026-12-08).
//          During an AUTHORIZED idle window the runtime:
//            1. replays the hardest stored episodes (highest loss under the current micro-cell),
//            2. generates counterfactual variations of each (seeded input perturbations that must
//               keep the same target),
//            3. builds one candidate fix: a ternary (1.58-bit) weight delta {-1, 0, +1} x scale,
//            4. tests the candidate in an isolated verifier: a child process of this binary started
//               with `--dream-verify-v1`, which reads its input, installs the CPU-parser seccomp
//               filter (an allow-list: no files, no network, no exec), and only then computes the losses,
//            5. consolidates a winner (hard-episode loss down, canary loss not up) into an append-only
//               `.nxdelta` overlay: the updated weights plus the packed ternary codes (5 trits/byte).
//          Work runs in the QoS `Dream` lane and checks the layer boundary between phases, so an
//          interactive request preempts it.
//
// Inputs:  a `MicroCell` (trusted, owned by the runtime), episodes and canaries (data from the
//          owner's datasets; validated: finite numbers, matching shapes, size caps), the policy.
//          The verifier child reads one JSON request from stdin (untrusted at that boundary: capped
//          at 64 MiB and validated).
// Outputs: `DreamReport`; on acceptance, new records in the caller's `NxDeltaOverlay` (the base
//          weights are never rewritten).
// Security controls:
//   - Authorization (NIST AC-3, CWE-862): nothing runs unless `DreamPolicy::authorized` is true
//     (owner opt-in) AND the machine has been idle at least `min_idle` AND no interactive request is
//     in flight.
//   - Isolation (NIST SC-39, CWE-250): verification runs in a separate process with an empty
//     environment, fixed argv, rlimits and a seccomp filter installed before input is parsed. On
//     builds that cannot enforce the filter, verification is REFUSED (fail closed, CWE-636): no
//     candidate is consolidated.
//   - Integrity (NIST SI-7, CWE-345): consolidation appends to the hash-chained `.nxdelta` overlay.
//   - Resource limits (CWE-400): episode, variant, dimension and wall-time caps; verifier timeout
//     with kill.
//   - CWE-20 / CWE-682: NaN/inf anywhere refuses the cycle.
// Dependencies: std, serde/serde_json (already used); in-crate `qos`, `idle_suspend`, `isolation`,
//   `fourth_mode_core::NxDeltaOverlay`, `telemetry_bus`.
// =============================================================================

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_core::NxDeltaOverlay;

/// argv flag of the verifier child.
pub const DREAM_VERIFY_FLAG: &str = "--dream-verify-v1";
/// Largest verifier request (bytes).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
/// Largest micro-cell (rows x cols).
pub const MAX_CELL: usize = 1 << 20;
/// Most episodes stored for one cell.
pub const MAX_EPISODES: usize = 4096;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("dreaming: {m}"))
}

/// A linear micro-cell `y = W x` (row-major `rows x cols`), stored as the f32 LE tensor `name`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MicroCell {
    pub name: String,
    pub rows: usize,
    pub cols: usize,
    pub weights: Vec<f32>,
}

/// One stored episode: input and the verified target output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Episode {
    pub input: Vec<f32>,
    pub target: Vec<f32>,
}

impl MicroCell {
    /// Validates shape and values.
    pub fn validate(&self) -> Result<()> {
        let n = self
            .rows
            .checked_mul(self.cols)
            .ok_or_else(|| bad("cell size overflow"))?;
        if n == 0 || n > MAX_CELL || self.weights.len() != n {
            return Err(bad("cell shape"));
        }
        if self.weights.iter().any(|w| !w.is_finite()) {
            return Err(bad("non-finite weight"));
        }
        Ok(())
    }

    /// `W x`.
    pub fn apply(&self, x: &[f32]) -> Vec<f32> {
        apply(&self.weights, self.rows, self.cols, x)
    }

    /// Weights as the f32 little-endian tensor bytes.
    pub fn tensor_bytes(&self) -> Vec<u8> {
        self.weights.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// The cell with every overlay write for its tensor applied (the base is not changed).
    pub fn with_overlay(&self, overlay: &NxDeltaOverlay) -> Result<MicroCell> {
        let bytes = overlay.read_tensor(&self.name, &self.tensor_bytes())?;
        let weights: Vec<f32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let out = MicroCell {
            weights,
            ..self.clone()
        };
        out.validate()?;
        Ok(out)
    }
}

fn apply(w: &[f32], rows: usize, cols: usize, x: &[f32]) -> Vec<f32> {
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

/// Mean squared error of `w` over `eps`.
pub fn loss(w: &[f32], rows: usize, cols: usize, eps: &[Episode]) -> f64 {
    if eps.is_empty() {
        return 0.0;
    }
    let mut s = 0f64;
    for e in eps {
        let y = apply(w, rows, cols, &e.input);
        s += y
            .iter()
            .zip(&e.target)
            .map(|(a, b)| ((a - b) as f64).powi(2))
            .sum::<f64>()
            / rows as f64;
    }
    s / eps.len() as f64
}

fn check_episodes(cell: &MicroCell, eps: &[Episode]) -> Result<()> {
    if eps.len() > MAX_EPISODES {
        return Err(bad("too many episodes"));
    }
    for e in eps {
        if e.input.len() != cell.cols || e.target.len() != cell.rows {
            return Err(bad("episode shape does not match the cell"));
        }
        if e.input.iter().chain(&e.target).any(|v| !v.is_finite()) {
            return Err(bad("non-finite episode value"));
        }
    }
    Ok(())
}

/// When and how much to dream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DreamPolicy {
    /// Owner opt-in. Default false: dreaming never starts on its own.
    pub authorized: bool,
    /// Idle time required before a cycle starts.
    pub min_idle_ms: u64,
    /// Hard episodes replayed per cycle (1..=256).
    pub max_episodes: usize,
    /// Counterfactual variants per episode (0..=32).
    pub variants: usize,
    /// Perturbation amplitude (relative to each input's RMS), 0..=0.5.
    pub perturb: f32,
    /// Ternary step scale candidates are tried at (largest first), each in (0, 1].
    pub scales: Vec<f32>,
    /// Allowed relative canary loss increase (0..=0.1).
    pub canary_tolerance: f64,
    /// Wall-time cap for one cycle.
    pub max_wall_ms: u64,
    /// Seed of the perturbation stream (deterministic replay).
    pub seed: u64,
}

impl Default for DreamPolicy {
    fn default() -> Self {
        Self {
            authorized: false,
            min_idle_ms: 60_000,
            max_episodes: 32,
            variants: 4,
            perturb: 0.05,
            scales: vec![0.05, 0.02, 0.01, 0.005],
            canary_tolerance: 0.0,
            max_wall_ms: 30_000,
            seed: 0x4452_4541_4d31,
        }
    }
}

impl DreamPolicy {
    fn validate(&self) -> Result<()> {
        if !(1..=256).contains(&self.max_episodes)
            || self.variants > 32
            || !(0.0..=0.5).contains(&self.perturb)
            || !(0.0..=0.1).contains(&self.canary_tolerance)
        {
            return Err(bad("policy out of range"));
        }
        if self.scales.is_empty()
            || self.scales.len() > 16
            || self
                .scales
                .iter()
                .any(|s| !s.is_finite() || *s <= 0.0 || *s > 1.0)
        {
            return Err(bad("scales must be 1..=16 values in (0, 1]"));
        }
        if self.max_wall_ms == 0 || self.max_wall_ms > 3_600_000 {
            return Err(bad("max_wall_ms must be 1..=3600000"));
        }
        Ok(())
    }
}

/// What the verifier child is asked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub rows: usize,
    pub cols: usize,
    pub current: Vec<f32>,
    pub candidate: Vec<f32>,
    pub hard: Vec<Episode>,
    pub canaries: Vec<Episode>,
}

/// The verifier child's answer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VerifyResult {
    pub hard_before: f64,
    pub hard_after: f64,
    pub canary_before: f64,
    pub canary_after: f64,
    /// True when the child ran with its seccomp filter installed.
    pub imprisoned: bool,
}

/// Pure evaluation (what the child computes).
pub fn evaluate(req: &VerifyRequest) -> Result<VerifyResult> {
    let n = req.rows.checked_mul(req.cols).ok_or_else(|| bad("size"))?;
    if n == 0 || n > MAX_CELL || req.current.len() != n || req.candidate.len() != n {
        return Err(bad("verify request shape"));
    }
    let cell = MicroCell {
        name: "verify".into(),
        rows: req.rows,
        cols: req.cols,
        weights: req.current.clone(),
    };
    cell.validate()?;
    if req.candidate.iter().any(|v| !v.is_finite()) {
        return Err(bad("non-finite candidate"));
    }
    check_episodes(&cell, &req.hard)?;
    check_episodes(&cell, &req.canaries)?;
    Ok(VerifyResult {
        hard_before: loss(&req.current, req.rows, req.cols, &req.hard),
        hard_after: loss(&req.candidate, req.rows, req.cols, &req.hard),
        canary_before: loss(&req.current, req.rows, req.cols, &req.canaries),
        canary_after: loss(&req.candidate, req.rows, req.cols, &req.canaries),
        imprisoned: false,
    })
}

/// Entry point of the verifier child (`nexus-runtime --dream-verify-v1`). Returns the exit code:
/// 0 ok, 2 refused input, 3 I/O.
///
/// Security: stdin is read (capped) BEFORE the seccomp filter goes on, then the filter is installed
/// (Linux x86_64; other builds abort, and the parent never spawns there), and only then is the
/// untrusted JSON parsed. No file is opened and no thread is started.
pub fn run_verify_main() -> i32 {
    let mut buf = Vec::new();
    // SECURITY: one byte over the cap means refuse (CWE-400).
    if std::io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return 3;
    }
    if buf.len() > MAX_REQUEST_BYTES {
        eprintln!("refused: request too large");
        return 2;
    }
    // SECURITY: from here on only memory, threads, clocks and the open pipes work (CWE-250, syscall_policy.rs).
    crate::isolation::self_imprison(crate::isolation::IsolationTarget::CpuParser);
    // Observed, not assumed: a file open must now fail. The answer reports it, and the parent
    // refuses an answer from a child that could still open files.
    let imprisoned = std::fs::File::open("/proc/self/status").is_err();
    let req: VerifyRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("refused: malformed request");
            return 2;
        }
    };
    match evaluate(&req) {
        Ok(mut r) => {
            r.imprisoned = imprisoned;
            let out = serde_json::to_vec(&r).unwrap_or_default();
            let mut so = std::io::stdout().lock();
            if so.write_all(&out).and_then(|_| so.flush()).is_err() {
                return 3;
            }
            0
        }
        Err(e) => {
            eprintln!("refused: {e}");
            2
        }
    }
}

/// Runs a verification in the isolated child.
pub trait DreamVerifier {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult>;
}

/// Spawns `exe --dream-verify-v1` with an empty environment, rlimits and the CPU-parser profile.
pub struct SandboxVerifier {
    pub exe: PathBuf,
    pub timeout: Duration,
}

impl SandboxVerifier {
    /// Uses the running binary (the runtime server) as the verifier.
    pub fn current_exe() -> Result<Self> {
        Ok(Self {
            exe: std::env::current_exe().map_err(|_| bad("cannot locate the runtime binary"))?,
            timeout: Duration::from_secs(60),
        })
    }

    pub fn new(exe: &Path, timeout: Duration) -> Self {
        Self {
            exe: exe.to_path_buf(),
            timeout,
        }
    }
}

impl DreamVerifier for SandboxVerifier {
    fn verify(&self, req: &VerifyRequest) -> Result<VerifyResult> {
        // SECURITY: fail closed where the filter cannot be enforced (CWE-636, NIST SC-39).
        crate::isolation::require_spawn_hardening(Some(
            crate::isolation::IsolationTarget::CpuParser,
        ))
        .map_err(|e| bad(&format!("verifier sandbox unavailable: {e}")))?;
        let body = serde_json::to_vec(req)?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(bad("verify request too large"));
        }
        let mut cmd = std::process::Command::new(&self.exe);
        // SECURITY: fixed argv, empty environment, no inherited working state (CWE-78, CWE-214).
        cmd.arg(DREAM_VERIFY_FLAG)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let plan =
                crate::isolation::pre_exec_plan(crate::isolation::IsolationTarget::CpuParser);
            // SAFETY: the closure only makes async-signal-safe syscalls on data built before fork.
            unsafe {
                cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
            }
        }
        let mut child = cmd.spawn().map_err(|_| bad("verifier did not start"))?;
        let mut stdin = child.stdin.take().ok_or_else(|| bad("verifier stdin"))?;
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&body);
        });
        let mut stdout = child.stdout.take().ok_or_else(|| bad("verifier stdout"))?;
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = (&mut stdout).take(1 << 20).read_to_end(&mut out);
            out
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if start.elapsed() > self.timeout => {
                    // SECURITY: a hung verifier is killed, never waited on forever (CWE-400).
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(bad("verifier timed out"));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return Err(bad("verifier wait failed")),
            }
        };
        let _ = writer.join();
        let out = reader.join().map_err(|_| bad("verifier output"))?;
        if !status.success() {
            return Err(bad("verifier refused the request"));
        }
        let r: VerifyResult =
            serde_json::from_slice(&out).map_err(|_| bad("verifier answer malformed"))?;
        if !r.imprisoned {
            return Err(bad("verifier ran without its sandbox; answer refused"));
        }
        if ![r.hard_before, r.hard_after, r.canary_before, r.canary_after]
            .iter()
            .all(|v| v.is_finite() && *v >= 0.0)
        {
            return Err(bad("verifier answer out of range"));
        }
        Ok(r)
    }
}

/// SHA-256 (hex) of the base tensor bytes.
pub fn base_digest(cell: &MicroCell) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(cell.tensor_bytes()))
}

/// Topic state of dreaming: a base micro-cell, its digest, the append-only overlay of consolidated
/// steps, and the stored episodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DreamStore {
    pub cell: MicroCell,
    pub base_sha256: String,
    pub overlay: NxDeltaOverlay,
    pub episodes: Vec<Episode>,
}

impl DreamStore {
    /// New store; the digest is SHA-256 of the base tensor bytes.
    pub fn new(cell: MicroCell, episodes: Vec<Episode>) -> Result<Self> {
        cell.validate()?;
        check_episodes(&cell, &episodes)?;
        let base_sha256 = base_digest(&cell);
        let overlay = NxDeltaOverlay::new(base_sha256.clone());
        Ok(Self {
            cell,
            base_sha256,
            overlay,
            episodes,
        })
    }

    /// Invariant: cell valid, digest matches the base bytes, overlay chain intact and bound to the
    /// base, effective weights finite, episodes match the cell.
    pub fn check(&self) -> Result<()> {
        self.cell.validate()?;
        if base_digest(&self.cell) != self.base_sha256 {
            return Err(bad("base digest mismatch"));
        }
        self.overlay.verify(&self.base_sha256)?;
        self.cell.with_overlay(&self.overlay)?;
        check_episodes(&self.cell, &self.episodes)
    }

    /// Effective cell (base + consolidated steps).
    pub fn effective(&self) -> Result<MicroCell> {
        self.cell.with_overlay(&self.overlay)
    }

    /// Runs one cycle on this store.
    pub fn dream(
        &mut self,
        canaries: &[Episode],
        policy: &DreamPolicy,
        idle: Duration,
        verifier: &dyn DreamVerifier,
    ) -> Result<DreamReport> {
        let eps = self.episodes.clone();
        dream_cycle(
            &self.cell,
            &mut self.overlay,
            &eps,
            canaries,
            policy,
            idle,
            verifier,
        )
    }
}

/// Why a cycle did not consolidate anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DreamOutcome {
    NotAuthorized,
    NotIdle,
    InteractiveBusy,
    NothingHard,
    Rejected,
    TimedOut,
    Consolidated,
}

/// What one cycle did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DreamReport {
    pub outcome: DreamOutcome,
    pub replayed: usize,
    pub variants: usize,
    /// Scale of the accepted step (0 when none).
    pub scale: f32,
    /// Non-zero ternary codes in the accepted step.
    pub nonzero: usize,
    pub verify: Option<VerifyResult>,
    /// Overlay records appended.
    pub records: usize,
}

impl DreamReport {
    fn empty(outcome: DreamOutcome) -> Self {
        Self {
            outcome,
            replayed: 0,
            variants: 0,
            scale: 0.0,
            nonzero: 0,
            verify: None,
            records: 0,
        }
    }
}

fn splitmix(seed: &mut u64) -> f32 {
    *seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    ((z >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32
}

/// Counterfactual variants of `e`: input + seeded noise of `amp` x RMS(input), same target.
pub fn counterfactuals(e: &Episode, n: usize, amp: f32, seed: u64) -> Vec<Episode> {
    let rms = (e.input.iter().map(|v| v * v).sum::<f32>() / e.input.len().max(1) as f32).sqrt();
    let mut s = seed;
    (0..n)
        .map(|_| Episode {
            input: e
                .input
                .iter()
                .map(|v| v + amp * rms * splitmix(&mut s))
                .collect(),
            target: e.target.clone(),
        })
        .collect()
}

/// Ternary codes of the loss gradient: sign(-grad) where |grad| >= mean |grad|, else 0.
pub fn ternary_step(cell: &MicroCell, eps: &[Episode]) -> Vec<i8> {
    let (r, c) = (cell.rows, cell.cols);
    let mut g = vec![0f64; r * c];
    for e in eps {
        let y = cell.apply(&e.input);
        for i in 0..r {
            let res = (y[i] - e.target[i]) as f64;
            for j in 0..c {
                g[i * c + j] += res * e.input[j] as f64;
            }
        }
    }
    let mean = g.iter().map(|v| v.abs()).sum::<f64>() / g.len() as f64;
    g.iter()
        .map(|v| {
            if mean > 0.0 && v.abs() >= mean {
                if *v > 0.0 {
                    -1
                } else {
                    1
                }
            } else {
                0
            }
        })
        .collect()
}

/// Packs ternary codes 5 per byte (base 3, 1.6 bits per weight).
pub fn pack_trits(codes: &[i8]) -> Vec<u8> {
    codes
        .chunks(5)
        .map(|ch| ch.iter().rev().fold(0u8, |acc, &t| acc * 3 + (t + 1) as u8))
        .collect()
}

/// Unpacks `n` ternary codes.
pub fn unpack_trits(bytes: &[u8], n: usize) -> Result<Vec<i8>> {
    if bytes.len() != n.div_ceil(5) {
        return Err(bad("packed trit length"));
    }
    let mut out = Vec::with_capacity(n);
    for &b in bytes {
        if b >= 243 {
            return Err(bad("packed trit byte out of range"));
        }
        let mut v = b;
        for _ in 0..5 {
            if out.len() == n {
                break;
            }
            out.push((v % 3) as i8 - 1);
            v /= 3;
        }
    }
    Ok(out)
}

/// Gate check: authorized, idle long enough, no interactive request in flight.
pub fn gate(policy: &DreamPolicy, idle: Duration) -> Option<DreamOutcome> {
    if !policy.authorized {
        return Some(DreamOutcome::NotAuthorized);
    }
    if idle < Duration::from_millis(policy.min_idle_ms) {
        return Some(DreamOutcome::NotIdle);
    }
    if crate::qos::interactive_in_flight() > 0 {
        return Some(DreamOutcome::InteractiveBusy);
    }
    None
}

/// One sleep cycle on `cell` (base) + `overlay`. `idle` is the measured idle time
/// (`idle_suspend::idle_for()` in the server). On acceptance appends two records to `overlay`:
/// the updated weights for `cell.name` and the packed step for `cell.name + ".dream.t158"`
/// (4-byte LE scale + packed codes).
pub fn dream_cycle(
    cell: &MicroCell,
    overlay: &mut NxDeltaOverlay,
    episodes: &[Episode],
    canaries: &[Episode],
    policy: &DreamPolicy,
    idle: Duration,
    verifier: &dyn DreamVerifier,
) -> Result<DreamReport> {
    policy.validate()?;
    cell.validate()?;
    check_episodes(cell, episodes)?;
    check_episodes(cell, canaries)?;
    if let Some(o) = gate(policy, idle) {
        return Ok(DreamReport::empty(o));
    }
    let start = Instant::now();
    let deadline = Duration::from_millis(policy.max_wall_ms);
    // SECURITY/QoS: background lane; interactive requests preempt at each boundary (CAP-424).
    let _lane = crate::qos::enter_lane(crate::qos::Lane::Dream);
    let cur = cell.with_overlay(overlay)?;
    // 1. Replay: hardest episodes first.
    let mut scored: Vec<(f64, usize)> = episodes
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                loss(&cur.weights, cur.rows, cur.cols, std::slice::from_ref(e)),
                i,
            )
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let hard: Vec<Episode> = scored
        .iter()
        .filter(|(l, _)| *l > 1e-12)
        .take(policy.max_episodes)
        .map(|(_, i)| episodes[*i].clone())
        .collect();
    if hard.is_empty() {
        return Ok(DreamReport::empty(DreamOutcome::NothingHard));
    }
    crate::qos::layer_boundary();
    // 2. Counterfactual variants.
    let mut all = hard.clone();
    for (k, e) in hard.iter().enumerate() {
        all.extend(counterfactuals(
            e,
            policy.variants,
            policy.perturb,
            policy.seed ^ (k as u64).wrapping_mul(0x1000_0001),
        ));
    }
    let n_var = all.len() - hard.len();
    crate::qos::layer_boundary();
    // 3. Ternary candidate; 4. sandbox verification at each scale, largest first.
    let codes = ternary_step(&cur, &all);
    let nonzero = codes.iter().filter(|c| **c != 0).count();
    for (si, &scale) in policy.scales.iter().enumerate() {
        if start.elapsed() > deadline {
            return Ok(DreamReport {
                outcome: DreamOutcome::TimedOut,
                replayed: hard.len(),
                variants: n_var,
                ..DreamReport::empty(DreamOutcome::TimedOut)
            });
        }
        crate::qos::layer_boundary();
        let candidate: Vec<f32> = cur
            .weights
            .iter()
            .zip(&codes)
            .map(|(w, c)| w + scale * *c as f32)
            .collect();
        let req = VerifyRequest {
            rows: cur.rows,
            cols: cur.cols,
            current: cur.weights.clone(),
            candidate: candidate.clone(),
            hard: all.clone(),
            canaries: canaries.to_vec(),
        };
        let r = verifier.verify(&req)?;
        crate::telemetry_bus::publish(
            "dreaming.cycle",
            &crate::telemetry_bus::id_of(&cell.name),
            crate::telemetry_bus::TelemetryKind::Progress,
            (si + 1) as f64,
            Some(policy.scales.len() as f64),
            false,
        );
        let improved = r.hard_after < r.hard_before;
        let canary_ok = r.canary_after <= r.canary_before * (1.0 + policy.canary_tolerance) + 1e-12;
        if improved && canary_ok {
            // 5. Consolidate into the append-only overlay.
            let bytes: Vec<u8> = candidate.iter().flat_map(|w| w.to_le_bytes()).collect();
            overlay.append(&cell.name, 0, &bytes)?;
            let mut packed = scale.to_le_bytes().to_vec();
            packed.extend(pack_trits(&codes));
            overlay.append(&format!("{}.dream.t158", cell.name), 0, &packed)?;
            crate::telemetry_bus::publish(
                "dreaming.cycle",
                &crate::telemetry_bus::id_of(&cell.name),
                crate::telemetry_bus::TelemetryKind::Progress,
                policy.scales.len() as f64,
                Some(policy.scales.len() as f64),
                true,
            );
            return Ok(DreamReport {
                outcome: DreamOutcome::Consolidated,
                replayed: hard.len(),
                variants: n_var,
                scale,
                nonzero,
                verify: Some(r),
                records: 2,
            });
        }
    }
    Ok(DreamReport {
        outcome: DreamOutcome::Rejected,
        replayed: hard.len(),
        variants: n_var,
        scale: 0.0,
        nonzero,
        verify: None,
        records: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trits_round_trip() {
        let codes: Vec<i8> = (0..23).map(|i| (i % 3) as i8 - 1).collect();
        let p = pack_trits(&codes);
        assert_eq!(p.len(), 5);
        assert_eq!(unpack_trits(&p, 23).unwrap(), codes);
        assert!(unpack_trits(&[243], 1).is_err());
    }

    #[test]
    fn unauthorized_never_runs() {
        let cell = MicroCell {
            name: "c".into(),
            rows: 1,
            cols: 1,
            weights: vec![0.0],
        };
        let mut o = NxDeltaOverlay::new("00");
        struct Never;
        impl DreamVerifier for Never {
            fn verify(&self, _: &VerifyRequest) -> Result<VerifyResult> {
                panic!("must not verify")
            }
        }
        let r = dream_cycle(
            &cell,
            &mut o,
            &[],
            &[],
            &DreamPolicy::default(),
            Duration::from_secs(3600),
            &Never,
        )
        .unwrap();
        assert_eq!(r.outcome, DreamOutcome::NotAuthorized);
        assert!(o.records.is_empty());
    }
}
