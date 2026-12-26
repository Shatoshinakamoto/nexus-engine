// =============================================================================
// File: crates/nexus-runtime/src/passive_train.rs
// Purpose: Passive (background) training, roadmap NT-03a, design
//          docs/architecture/network-training-design.md section 4. A per-model,
//          off-by-default policy says which models may train on which local
//          dataset; `gate` decides whether a scheduled run may start now
//          (idle, mains power, daily budget); `run_once` trains one candidate
//          adapter under the growth caps, keeps it ONLY when it beats the base
//          and the best kept generation on held-out data, and stores a kept
//          adapter as a signed, verified `.nxu` generation. The base model is
//          never modified. This step has no scheduler loop and no network code:
//          the server loop is NT-03b; sharing is NT-08.
// Inputs:  `passive-training.json` (user-written policy, untrusted bytes),
//          the base model and dataset files it names (untrusted bytes, local
//          paths chosen by the user), the growth limits policy, the update
//          signing key, and gate inputs measured by the caller.
// Outputs: `<state>/<model id>/gen-NNNN.nxu`, `<state>/<model id>/state.json`,
//          a `PassiveReport` with measured numbers.
// Trust boundary: the policy, dataset and base are local but untrusted
//          (CWE-20); the output folder is the user's own state folder.
// Security controls:
//   - Deny by default (NIST AC-3, CISA Secure by Design): no model trains
//     unless the user listed it AND set `enabled`; an empty policy is the
//     default; a broken policy file is an error, never "train everything".
//   - Resource limits (CWE-400, CWE-770, NIST SC-5): growth caps checked
//     before training (`check_training_disk`, `check_live_b`), the free-space
//     floor polled during training (`DiskWatch`), a daily minutes budget, a
//     wall-time stop, a generation count limit, and the trainer's own compute
//     cap (`train_native::MAX_MULTIPLY_ADDS`).
//   - Model integrity (NIST SI-7): measured held-out gate (the trainer never
//     sees the validation rows); kept adapters are signed `.nxu` files that
//     must pass the full verifier (including the relative-norm cap) before
//     they are stored; the base file is opened read-only.
//   - CWE-22 / CWE-59: every path in the policy goes through
//     `native_io::validate_input_file` (absolute, no `..`, regular file, no
//     symlink, extension and size cap); model ids are `[a-z0-9._-]`, so the
//     per-model state folder cannot escape the state root; outputs are written
//     with `create_new` and the policy and state atomically.
//   - CWE-502: only `.safetensors`, `.jsonl` and `.nxu` are read or written.
//   - CWE-209: refusal texts are fixed and path-free.
// Dependencies: serde / serde_json (policy and state), `train_native`,
//          `nxu`, `growth_limits`, `media_signing`, `native_io`,
//          `nexus-fm-sys` (power state on Windows). No new crate.
// =============================================================================

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::auto_tune::{self, ModelKind, Outcome, Profile, Trial};
use crate::growth_limits::{free_disk_bytes, DiskWatch, GrowthLimits};
use crate::media_signing::SigningKey;
use crate::native_io::{sha256_file, validate_input_file, StSource};
use crate::nxu;
use crate::train_native::{run_finetune, TrainParams, MAX_DATASET_BYTES};

/// Environment variable naming the policy file.
pub const ENV_POLICY_FILE: &str = "NEXUS_PASSIVE_TRAINING";
/// Largest policy or state file (bytes).
const MAX_FILE_BYTES: u64 = 256 * 1024;
/// Largest base model the native MLP job will open.
const MAX_BASE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Most models in one policy.
const MAX_MODELS: usize = 64;
/// Relative held-out loss improvement a candidate must show (1 %).
pub const MIN_REL_LOSS_GAIN: f64 = 0.01;

fn d_idle() -> u32 {
    10
}
fn d_true() -> bool {
    true
}
fn d_minutes() -> u32 {
    120
}
fn d_gens() -> u32 {
    8
}
fn d_norm() -> u32 {
    250
}
fn d_rank() -> usize {
    4
}
fn d_alpha() -> f32 {
    8.0
}
fn d_epochs() -> usize {
    20
}
fn d_lr() -> f32 {
    0.05
}
fn d_batch() -> usize {
    32
}

/// The passive training policy (`passive-training.json`). Every key is
/// documented in docs/configuration/passive-training.md.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassivePolicy {
    /// Minutes the runtime must have been idle before a scheduled run.
    #[serde(default = "d_idle")]
    pub idle_minutes: u32,
    /// Only run on mains power. Unknown power state counts as "not on mains";
    /// `false` allows runs on battery and when the power state is unknown.
    #[serde(default = "d_true")]
    pub require_ac_power: bool,
    /// Training minutes allowed per model per UTC day.
    #[serde(default = "d_minutes")]
    pub max_minutes_per_day: u32,
    /// Most kept generations per model; new runs are refused at the limit.
    #[serde(default = "d_gens")]
    pub max_generations: u32,
    /// Local relative-norm cap × 1000 for kept adapters (network sharing uses
    /// the stricter verifier default of 50).
    #[serde(default = "d_norm")]
    pub local_max_rel_norm_milli: u32,
    /// Models allowed to train. Empty by default.
    #[serde(default)]
    pub models: Vec<PassiveModel>,
}

impl Default for PassivePolicy {
    fn default() -> Self {
        Self {
            idle_minutes: d_idle(),
            require_ac_power: true,
            max_minutes_per_day: d_minutes(),
            max_generations: d_gens(),
            local_max_rel_norm_milli: d_norm(),
            models: Vec::new(),
        }
    }
}

/// One model the user allowed to train.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveModel {
    /// Id, `[a-z0-9._-]`, 1-64 characters; also the state folder name.
    pub id: String,
    /// Off switch that keeps the entry.
    pub enabled: bool,
    /// Job kind. Only `mlp_lora` exists (native CPU MLP LoRA); LLM kinds come
    /// with NT-07.
    pub kind: String,
    /// Absolute path of the base `.safetensors`.
    pub base: String,
    /// Absolute path of the user-approved `.jsonl` dataset.
    pub dataset: String,
    #[serde(default = "d_rank")]
    pub rank: usize,
    #[serde(default = "d_alpha")]
    pub alpha: f32,
    #[serde(default = "d_epochs")]
    pub epochs: usize,
    #[serde(default = "d_lr")]
    pub lr: f32,
    #[serde(default = "d_batch")]
    pub batch: usize,
    /// Let the runtime choose the learning rate, rank and alpha for this
    /// model and keep improving them run after run (`auto_tune.rs`). When
    /// on, `lr`, `rank` and `alpha` above are ignored; `epochs` and `batch`
    /// still apply. Off by default.
    #[serde(default)]
    pub auto_tune: bool,
    /// Differentially private training (DP-SGD, NT-06). Off when absent.
    /// Kept generations then carry the accountant's epsilon and the clip
    /// norm in their signed manifest, which peers can require.
    #[serde(default)]
    pub dp: Option<PassiveDp>,
    /// Most optimiser steps per passive run (1-1000000), so a new generation (and, with network sharing on, a new
    /// shared update) follows a short local run. `None` (default) = every step of `epochs`. The NT-12 DiLoCo study
    /// found a few local steps per share kept most of the quality at a quarter of the uploads
    /// (`docs/research/nt12-diloco.md`).
    #[serde(default)]
    pub max_steps_per_run: Option<usize>,
}

/// DP-SGD settings of a passive model (`models[].dp`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveDp {
    /// Noise standard deviation / clip norm (0.3-20; 1.0 is a common start).
    pub noise_multiplier: f64,
    /// Per-example L2 clip norm (above 0, at most 100).
    #[serde(default = "d_dp_clip")]
    pub clip_norm: f64,
    /// Target delta (above 0, at most 0.001; keep it below 1 / rows).
    #[serde(default = "d_dp_delta")]
    pub delta: f64,
    /// Total privacy budget for this model's dataset: runs stop once the
    /// composed epsilon of all DP runs would pass it (0.1-100).
    #[serde(default = "d_dp_budget")]
    pub max_epsilon: f64,
}

fn d_dp_clip() -> f64 {
    1.0
}
fn d_dp_delta() -> f64 {
    1e-5
}
fn d_dp_budget() -> f64 {
    10.0
}

fn is_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}

impl PassivePolicy {
    /// Range checks (`CWE-20`). Paths are checked when a run starts, because
    /// files can change after the policy is saved.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=1440).contains(&self.idle_minutes) {
            return Err("idle_minutes must be within 1..=1440".into());
        }
        if !(1..=1440).contains(&self.max_minutes_per_day) {
            return Err("max_minutes_per_day must be within 1..=1440".into());
        }
        if !(1..=64).contains(&self.max_generations) {
            return Err("max_generations must be within 1..=64".into());
        }
        if !(1..=1000).contains(&self.local_max_rel_norm_milli) {
            return Err("local_max_rel_norm_milli must be within 1..=1000".into());
        }
        if self.models.len() > MAX_MODELS {
            return Err("at most 64 models".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in &self.models {
            if !is_id(&m.id) {
                return Err("a model id must be 1-64 characters of a-z 0-9 . _ -".into());
            }
            if !seen.insert(m.id.clone()) {
                return Err("model ids must be unique".into());
            }
            if m.kind != "mlp_lora" {
                return Err("kind must be \"mlp_lora\" (LLM training comes later)".into());
            }
            if m.rank as u64 > nxu::MAX_RANK {
                return Err("rank must be within 1..=64".into());
            }
            m.params().validate().map_err(str::to_string)?;
            if let Some(d) = &m.dp {
                if !(d.max_epsilon >= 0.1 && d.max_epsilon <= 100.0) {
                    return Err("dp.max_epsilon must be within 0.1..=100".into());
                }
            }
        }
        Ok(())
    }

    /// The entry for `id`.
    pub fn model(&self, id: &str) -> Option<&PassiveModel> {
        self.models.iter().find(|m| m.id == id)
    }
}

impl PassiveModel {
    fn params(&self) -> TrainParams {
        TrainParams {
            hidden: 1,
            rank: self.rank,
            alpha: self.alpha,
            epochs: self.epochs,
            lr: self.lr,
            batch: self.batch,
            seed: 0,
            dp: self.dp.map(|d| crate::dp::DpParams {
                noise_multiplier: d.noise_multiplier,
                clip_norm: d.clip_norm,
                delta: d.delta,
            }),
            max_steps: self.max_steps_per_run,
        }
    }
}

/// Policy file location: `NEXUS_PASSIVE_TRAINING`, else `passive-training.json`
/// in the growth limits folder (`%APPDATA%\nexus`, `~/.config/nexus`).
pub fn default_policy_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_POLICY_FILE) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    Some(
        crate::growth_limits::default_policy_path()?
            .parent()?
            .join("passive-training.json"),
    )
}

/// Default state root: `passive-training/` next to the policy file.
pub fn default_state_dir(policy_path: &Path) -> PathBuf {
    policy_path
        .parent()
        .map(|p| p.join("passive-training"))
        .unwrap_or_else(|| PathBuf::from("passive-training"))
}

pub(crate) fn read_small(path: &Path, what: &str) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("the {what} file could not be read")),
    };
    // SECURITY: regular file only (CWE-59), size cap (CWE-400).
    if !meta.file_type().is_file() {
        return Err(format!("the {what} file must be a regular file"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("the {what} file is larger than 256 KiB"));
    }
    std::fs::read_to_string(path)
        .map(Some)
        .map_err(|_| format!("the {what} file could not be read"))
}

pub(crate) fn write_atomic(path: &Path, body: &str, what: &str) -> Result<(), String> {
    use std::io::Write;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_file() {
            return Err(format!("the {what} path is not a regular file"));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("the {what} path has no folder"))?;
    std::fs::create_dir_all(parent)
        .map_err(|_| format!("the {what} folder could not be created"))?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("the {what} file could not be written"));
    }
    Ok(())
}

/// Reads the policy. Missing file = default (nothing enabled); anything
/// invalid is an error (fail closed).
pub fn load_policy(path: &Path) -> Result<PassivePolicy, String> {
    let Some(text) = read_small(path, "passive training")? else {
        return Ok(PassivePolicy::default());
    };
    let p: PassivePolicy = serde_json::from_str(&text)
        .map_err(|e| format!("the passive training file is not valid: {e}"))?;
    p.validate()?;
    Ok(p)
}

/// Writes the policy atomically after validating it.
pub fn save_policy(path: &Path, policy: &PassivePolicy) -> Result<(), String> {
    policy.validate()?;
    let body = serde_json::to_string_pretty(policy).map_err(|_| "internal: encode".to_string())?;
    write_atomic(path, &(body + "\n"), "passive training")
}

// -----------------------------------------------------------------------------
// Gate
// -----------------------------------------------------------------------------

/// What the caller measured right now.
#[derive(Debug, Clone, Copy)]
pub struct GateInputs {
    /// Seconds since the runtime last served a request.
    pub idle_secs: u64,
    /// `Some(true)` on mains, `Some(false)` on battery, `None` unknown.
    pub on_ac_power: Option<bool>,
    /// Requests being served now.
    pub requests_in_flight: usize,
}

/// Whether a scheduled run may start. `Skip` carries a stable reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Run,
    Skip(&'static str),
}

/// Decides whether a SCHEDULED run of `id` may start now. Manual
/// `run-once` skips the idle and power checks but never the enabled check,
/// the budget, the generation limit or the growth caps.
///
/// SECURITY: deny by default; unknown power state with `require_ac_power`
/// is a skip (fail closed).
pub fn gate(
    policy: &PassivePolicy,
    state: &ModelState,
    id: &str,
    now: i64,
    inp: GateInputs,
) -> Gate {
    let Some(m) = policy.model(id) else {
        return Gate::Skip("model_not_listed");
    };
    if !m.enabled {
        return Gate::Skip("model_disabled");
    }
    if inp.requests_in_flight > 0 {
        return Gate::Skip("busy");
    }
    if inp.idle_secs < policy.idle_minutes as u64 * 60 {
        return Gate::Skip("not_idle");
    }
    if policy.require_ac_power {
        match inp.on_ac_power {
            Some(true) => {}
            Some(false) => return Gate::Skip("on_battery"),
            None => return Gate::Skip("power_unknown"),
        }
    }
    if state.minutes_used_on(day_of(now)) >= policy.max_minutes_per_day {
        return Gate::Skip("daily_budget_spent");
    }
    if state.generations.len() as u32 >= policy.max_generations {
        return Gate::Skip("generation_limit");
    }
    Gate::Run
}

/// Why a scheduled run of `id` would not start now: the stable code of
/// [`gate`], or `None` when it may start. The status views show it, so a
/// person sees why nothing trains (for example `power_unknown`).
pub fn waiting_for(
    policy: &PassivePolicy,
    state: &ModelState,
    id: &str,
    now: i64,
    inp: GateInputs,
) -> Option<&'static str> {
    match gate(policy, state, id, now, inp) {
        Gate::Run => None,
        Gate::Skip(code) => Some(code),
    }
}

/// Mains power state of this computer; `None` when the system does not say.
///
/// - Linux: `/sys/class/power_supply` (no battery means mains power).
/// - Windows: `GetSystemPowerStatus`, read by `nexus-fm-sys`. A desktop
///   computer without a battery reports mains power.
/// - Other systems, such as macOS: `None`. Nothing reads the state there, and
///   nothing is guessed: [`gate`] then waits with `power_unknown` until the
///   person sets `require_ac_power` to false.
pub fn on_ac_power() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        linux_ac_power(Path::new("/sys/class/power_supply"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        nexus_fm_sys::sensors::read_system()
            .on_battery
            .map(|battery| !battery)
    }
}

/// Reads the Linux power supplies under `dir` (a parameter, so that a test can
/// use a folder of its own).
///
/// SECURITY: supplies with the scope `Device` are skipped. They are batteries
/// of a mouse or a headset and say nothing about this computer (CWE-20).
#[cfg(target_os = "linux")]
fn linux_ac_power(dir: &Path) -> Option<bool> {
    let dir = std::fs::read_dir(dir).ok()?;
    let (mut mains_online, mut has_battery) = (false, false);
    for e in dir.flatten() {
        let p = e.path();
        let read = |name: &str| std::fs::read_to_string(p.join(name)).unwrap_or_default();
        if read("scope").trim() == "Device" {
            continue;
        }
        match read("type").trim() {
            "Mains" | "USB" => mains_online |= read("online").trim() == "1",
            "Battery" => has_battery = true,
            _ => {}
        }
    }
    Some(mains_online || !has_battery)
}

// -----------------------------------------------------------------------------
// State
// -----------------------------------------------------------------------------

/// One kept generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub generation: u32,
    /// File name inside the model's state folder.
    pub file: String,
    pub update_id: String,
    pub val_loss: f64,
    pub val_acc: f64,
    pub base_val_loss: f64,
    pub base_val_acc: f64,
    pub rows_train: usize,
    pub rows_val: usize,
    pub seed: u64,
    pub created_at: i64,
}

/// Per-model state (`state.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelState {
    /// Runs started (kept or not); also feeds the seed.
    pub runs: u64,
    /// Minutes used per UTC day number (unix days); only the last 7 are kept.
    pub minutes_by_day: std::collections::BTreeMap<i64, u32>,
    pub generations: Vec<Generation>,
    /// Every DP run on this model's data (NT-06), for the privacy budget.
    /// At most 4096 are kept; older ones are never dropped silently: the
    /// budget check refuses instead.
    #[serde(default)]
    pub dp_runs: Vec<crate::dp::DpRun>,
}

fn day_of(now: i64) -> i64 {
    now.div_euclid(86_400)
}

impl ModelState {
    pub fn minutes_used_on(&self, day: i64) -> u32 {
        self.minutes_by_day.get(&day).copied().unwrap_or(0)
    }
    /// The best kept generation: lowest held-out loss.
    pub fn best(&self) -> Option<&Generation> {
        self.generations.iter().min_by(|a, b| {
            a.val_loss
                .partial_cmp(&b.val_loss)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    }
}

fn model_dir(state_root: &Path, id: &str) -> Result<PathBuf, String> {
    // SECURITY: the id is allow-listed, so the folder stays under the root (CWE-22).
    if !is_id(id) {
        return Err("invalid model id".into());
    }
    Ok(state_root.join(id))
}

/// Reads a model's state (missing = new).
pub fn load_state(state_root: &Path, id: &str) -> Result<ModelState, String> {
    let p = model_dir(state_root, id)?.join("state.json");
    match read_small(&p, "passive state")? {
        None => Ok(ModelState::default()),
        Some(t) => {
            serde_json::from_str(&t).map_err(|_| "the passive state file is not valid".to_string())
        }
    }
}

fn save_state(state_root: &Path, id: &str, s: &ModelState) -> Result<(), String> {
    let p = model_dir(state_root, id)?.join("state.json");
    let body = serde_json::to_string_pretty(s).map_err(|_| "internal: encode".to_string())?;
    write_atomic(&p, &(body + "\n"), "passive state")
}

/// Reads a model's tuning profile (`tune.json`); a missing file or one
/// learned on another base starts a new profile.
///
/// # Security
/// Parsed by `Profile::from_json`, which refuses unknown fields and clamps
/// everything to the prior (CWE-20).
pub fn load_profile(state_root: &Path, id: &str, base_sha: &str) -> Result<Profile, String> {
    let p = model_dir(state_root, id)?.join("tune.json");
    let fresh = || Profile::new(ModelKind::MlpLora, 0.0, base_sha);
    match read_small(&p, "tuning profile")? {
        None => Ok(fresh()),
        Some(t) => {
            let prof = Profile::from_json(&t, 0.0)?;
            Ok(
                if prof.base_sha256 == base_sha && prof.kind == ModelKind::MlpLora {
                    prof
                } else {
                    fresh()
                },
            )
        }
    }
}

fn save_profile(state_root: &Path, id: &str, p: &Profile) -> Result<(), String> {
    let path = model_dir(state_root, id)?.join("tune.json");
    let body = serde_json::to_string_pretty(p).map_err(|_| "internal: encode".to_string())?;
    write_atomic(&path, &(body + "\n"), "tuning profile")
}

/// Deletes a model's tuning profile (the next auto-tuned run starts over).
pub fn reset_profile(state_root: &Path, id: &str) -> Result<bool, String> {
    let path = model_dir(state_root, id)?.join("tune.json");
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("the tuning profile could not be removed".into()),
    }
}

/// Largest `||(alpha/r)·B·A|| / ||W||` of a trained adapter against its base.
fn adapter_max_rel_norm(
    adapter: &Path,
    base: &Path,
    rank: usize,
    alpha: f32,
) -> Result<f64, String> {
    use crate::native_io::decode;
    use nxu::BaseView;
    let tensors = nxu::read_adapter(adapter)?;
    let view = nxu::SafetensorsBase::open(base, None, None).map_err(|e| e.to_string())?;
    let scale = alpha as f64 / rank.max(1) as f64;
    let mut worst = 0f64;
    for a in tensors
        .iter()
        .filter(|t| t.name.ends_with(".lora_A.weight"))
    {
        let stem = a.name.trim_end_matches(".lora_A.weight");
        let Some(b) = tensors
            .iter()
            .find(|t| t.name == format!("{stem}.lora_B.weight"))
        else {
            continue;
        };
        if a.shape.len() != 2 || b.shape.len() != 2 {
            continue;
        }
        let (r, inp, out) = (a.shape[0], a.shape[1], b.shape[0]);
        let d = nxu::lora_delta_frobenius(
            &decode(a.dtype, &a.data),
            &decode(b.dtype, &b.data),
            r,
            inp,
            out,
        ) * scale;
        let w = view
            .frobenius(&format!("{}.weight", nxu::normalise_adapter_name(stem)))
            .unwrap_or(0.0);
        let rel = if w > 0.0 {
            d / w
        } else if d > 0.0 {
            f64::INFINITY
        } else {
            0.0
        };
        worst = worst.max(rel);
    }
    Ok(worst)
}

// -----------------------------------------------------------------------------
// One run
// -----------------------------------------------------------------------------

/// Result of one run.
#[derive(Debug, Clone, Serialize)]
pub struct PassiveReport {
    pub model: String,
    pub kept: bool,
    /// Why it was kept or dropped (stable code).
    pub decision: &'static str,
    pub val_loss_before: f64,
    pub val_loss_after: f64,
    pub val_acc_before: f64,
    pub val_acc_after: f64,
    pub best_val_loss_before_run: Option<f64>,
    pub generation: Option<Generation>,
    pub minutes_used_today: u32,
    pub backend: &'static str,
    /// The setting the tuner chose, when `auto_tune` is on.
    pub tune: Option<auto_tune::Choice>,
    /// With DP-SGD: the privacy spent by this run (epsilon at the model's delta).
    pub dp_epsilon: Option<f64>,
}

/// Keep-or-drop rule (design section 4.4): the candidate must not lose
/// accuracy against the base or the best kept generation, and must improve
/// held-out loss by at least 1 % over both. NaN is never kept.
pub fn keep_decision(
    loss_before: f64,
    acc_before: f64,
    loss_after: f64,
    acc_after: f64,
    best: Option<&Generation>,
) -> (bool, &'static str) {
    let finite = [loss_before, acc_before, loss_after, acc_after]
        .iter()
        .all(|v| v.is_finite());
    if !finite {
        return (false, "non_finite_metrics");
    }
    let (ref_loss, ref_acc) = match best {
        Some(g) if g.val_loss < loss_before => (g.val_loss, g.val_acc.max(acc_before)),
        Some(g) => (loss_before, g.val_acc.max(acc_before)),
        None => (loss_before, acc_before),
    };
    if acc_after < ref_acc {
        return (false, "accuracy_regressed");
    }
    if loss_after > ref_loss * (1.0 - MIN_REL_LOSS_GAIN) {
        return (false, "no_heldout_gain");
    }
    (true, "improved_on_heldout")
}

/// Trains one candidate adapter for `id` and keeps it only if it helps.
///
/// Preconditions: the caller decided to run (scheduler `gate`, or a manual
/// `run-once` by the user). `now` is unix seconds.
///
/// # Errors
/// Refusals (model not enabled, limits, caps, invalid files) with fixed
/// messages. A candidate that does not help is NOT an error: the report says
/// `kept: false` and why.
///
/// # Security
/// Caps are checked before any work and the floor during it; the base is
/// only read; a kept adapter must pass `nxu::verify` before it is stored.
pub fn run_once(
    policy: &PassivePolicy,
    limits: &GrowthLimits,
    state_root: &Path,
    key: &SigningKey,
    id: &str,
    now: i64,
) -> Result<PassiveReport, String> {
    run_once_with_stop(policy, limits, state_root, key, id, now, &|| None)
}

/// Fixed refusal text when the caller's stop hook ends a run early because
/// the user started using the machine (NT-03b preemption).
pub const PREEMPTED: &str = "training stopped because the runtime got a request";

/// Same as [`run_once`], plus `extra_stop`: polled with the floor and budget
/// checks during training; returning `Some(reason)` stops the run, nothing is
/// kept and the minutes used are still charged to the daily budget.
///
/// **Security:** lets the server preempt a background run as soon as a real
/// request arrives, so passive training never competes with the user
/// (CWE-400, NIST SC-5).
pub fn run_once_with_stop(
    policy: &PassivePolicy,
    limits: &GrowthLimits,
    state_root: &Path,
    key: &SigningKey,
    id: &str,
    now: i64,
    extra_stop: &dyn Fn() -> Option<&'static str>,
) -> Result<PassiveReport, String> {
    let m = policy
        .model(id)
        .ok_or("this model is not listed in the passive training policy")?;
    if !m.enabled {
        return Err("passive training is turned off for this model".into());
    }
    // SECURITY: CWE-22 / CWE-59 / CWE-400 on every policy path.
    let base = validate_input_file(&m.base, "safetensors", MAX_BASE_BYTES)?;
    let dataset = validate_input_file(&m.dataset, "jsonl", MAX_DATASET_BYTES)?;
    let dir = model_dir(state_root, id)?;
    std::fs::create_dir_all(&dir)
        .map_err(|_| "the passive state folder could not be created".to_string())?;
    let mut state = load_state(state_root, id)?;
    let today = day_of(now);
    let used = state.minutes_used_on(today);
    if used >= policy.max_minutes_per_day {
        return Err("today's passive training budget for this model is spent".into());
    }
    if state.generations.len() as u32 >= policy.max_generations {
        return Err("the generation limit is reached; delete old generations first".into());
    }
    // SECURITY: the privacy budget is checked before any data is read (NT-06).
    if let Some(d) = &m.dp {
        if state.dp_runs.len() >= 4096 {
            return Err(
                "the DP run history is full; the privacy budget is treated as spent".into(),
            );
        }
        if !state.dp_runs.is_empty() {
            let (spent, _) = crate::dp::epsilon_composed(&state.dp_runs, d.delta)?;
            if spent >= d.max_epsilon {
                return Err(
                    "the privacy budget (max_epsilon) for this model's data is spent".into(),
                );
            }
        }
    }

    // Size the job from the base shapes (native MLP: fc1 [h,d], fc2 [c,h]).
    let src = StSource::open(&base)?;
    let (_, s1) = src
        .meta("fc1.weight")
        .map_err(|_| "the base is not a native MLP checkpoint".to_string())?;
    let (_, s2) = src
        .meta("fc2.weight")
        .map_err(|_| "the base is not a native MLP checkpoint".to_string())?;
    if s1.len() != 2 || s2.len() != 2 {
        return Err("the base is not a native MLP checkpoint".into());
    }
    // Per-model automatic settings: the tuner picks rate, rank and alpha.
    let local_cap = policy.local_max_rel_norm_milli as f64 / 1000.0;
    let tune: Option<(Profile, auto_tune::Choice)> = if m.auto_tune {
        let base_sha = sha256_file(&base)?;
        let prof = load_profile(state_root, id, &base_sha)?;
        let steps = prof.trials.last().map(|t| t.steps);
        let choice = prof.next(steps, local_cap);
        Some((prof, choice))
    } else {
        None
    };
    let rank = tune.as_ref().map_or(m.rank, |(_, c)| c.rank);
    let (h, d, c, r) = (s1[0] as u64, s1[1] as u64, s2[0] as u64, rank as u64);
    let added = r * d + h * r + r * h + c * r;
    let mut base_params: u64 = 0;
    for n in src.names() {
        let (_, s) = src.meta(&n)?;
        base_params = base_params.saturating_add(s.iter().map(|x| *x as u64).product());
    }
    drop(src);
    // Adapter file + .nxu copy + state, with header slack.
    let disk_budget = added
        .saturating_mul(4)
        .saturating_mul(2)
        .saturating_add(1 << 20);
    // SECURITY: growth caps before any work (NIST SC-5; NTD-07).
    limits.check_training_disk(disk_budget, free_disk_bytes(&dir))?;
    limits.check_live_b(base_params as f64 / 1e9, added as f64 / 1e9)?;

    state.runs += 1;
    let seed = state.runs.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5eed;
    let mut params = m.params();
    params.seed = seed;
    if let Some((_, ch)) = &tune {
        params.lr = ch.lr as f32;
        params.rank = ch.rank;
        params.alpha = ch.alpha as f32;
    }
    let alpha = params.alpha;
    let work = dir.join(format!(".work-{}-{}", std::process::id(), state.runs));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)
        .map_err(|_| "the work folder could not be created".to_string())?;
    let adapter = work.join("adapter.safetensors");

    // SECURITY: stop on the free-space floor or the remaining daily budget (CWE-400).
    let watch = DiskWatch::new(dir.clone(), limits.min_free_disk_bytes);
    let started = std::time::Instant::now();
    let budget_s = (policy.max_minutes_per_day - used) as u64 * 60;
    let stop = || -> Option<&'static str> {
        if started.elapsed().as_secs() >= budget_s {
            return Some("the daily passive training budget ran out");
        }
        // SECURITY: the caller's preemption hook (a user request) wins over training.
        if let Some(r) = extra_stop() {
            return Some(r);
        }
        watch.check()
    };
    let result = run_finetune(&base, &dataset, &params, &adapter, disk_budget, &stop);
    let minutes = started.elapsed().as_secs().div_ceil(60).max(1) as u32;
    *state.minutes_by_day.entry(today).or_insert(0) += minutes;
    let cutoff = today - 7;
    state.minutes_by_day.retain(|d, _| *d > cutoff);

    // NT-06: record the privacy spent (even if nothing is kept) and compose
    // it with earlier runs on the same data.
    let mut dp_total: Option<f64> = None;
    if let (Some(d), Ok(rep)) = (&m.dp, result.as_ref()) {
        if let Some((_, _, steps)) = rep.dp {
            state.dp_runs.push(crate::dp::DpRun {
                q: (m.batch as f64 / rep.rows_train.max(1) as f64).min(1.0),
                sigma: d.noise_multiplier,
                steps,
            });
            dp_total = Some(crate::dp::epsilon_composed(&state.dp_runs, d.delta)?.0);
        }
    }
    // Feed the tuner: every finished run is a trial, whatever is kept.
    if let (Some((mut prof, ch)), Ok(rep)) = (tune.clone(), result.as_ref()) {
        let steps = rep.steps;
        let norm = adapter_max_rel_norm(&adapter, &base, rank, alpha).unwrap_or(f64::NAN);
        let outcome = Trial::classify(rep.val_loss_before, rep.val_loss_after, norm, local_cap);
        prof.record(Trial {
            lr: ch.lr,
            rank: ch.rank,
            alpha: ch.alpha,
            steps,
            loss_before: rep.val_loss_before,
            loss_after: rep.val_loss_after,
            max_rel_norm: if norm.is_finite() { norm } else { 0.0 },
            outcome: if norm.is_finite() {
                outcome
            } else {
                Outcome::Diverged
            },
            at: now,
        });
        save_profile(state_root, id, &prof)?;
    }
    let outcome = (|| -> Result<PassiveReport, String> {
        let rep = result?;
        let best_before = state.best().map(|g| g.val_loss);
        let (mut keep, mut decision) = keep_decision(
            rep.val_loss_before,
            rep.val_acc_before,
            rep.val_loss_after,
            rep.val_acc_after,
            state.best(),
        );
        // SECURITY: never keep (and so never offer to share) a result past the budget.
        if let (Some(total), Some(d)) = (dp_total, &m.dp) {
            if keep && total > d.max_epsilon {
                keep = false;
                decision = "dp_budget_spent";
            }
        }
        let mut report = PassiveReport {
            model: id.to_string(),
            kept: false,
            decision,
            val_loss_before: rep.val_loss_before,
            val_loss_after: rep.val_loss_after,
            val_acc_before: rep.val_acc_before,
            val_acc_after: rep.val_acc_after,
            best_val_loss_before_run: best_before,
            generation: None,
            minutes_used_today: state.minutes_used_on(today),
            backend: "native-cpu-mlp-lora",
            tune: tune.as_ref().map(|(_, c)| c.clone()),
            dp_epsilon: dp_total,
        };
        if !keep {
            return Ok(report);
        }
        // Sign, verify (full verifier, local norm cap), then store.
        let base_sha = sha256_file(&base)?;
        let req = nxu::SignRequest {
            base: nxu::BaseRef {
                sha256: base_sha.clone(),
                arch: "mlp".into(),
                params: base_params,
            },
            alpha_milli: (alpha as f64 * 1000.0).round() as u64,
            parent: state.best().map(|g| g.update_id.clone()),
            stats: nxu::Stats {
                rows: rep.rows_train as u64,
                // The steps actually taken (a `max_steps_per_run` cap can end a run early).
                steps: rep.steps,
                // NT-06: the accountant's epsilon and the clip norm, signed.
                // The composed epsilon of every DP run on this data so far.
                dp_epsilon_milli: dp_total.map(|eps| (eps * 1000.0).ceil() as u64),
                clip_norm_milli: m.dp.map_or(0, |d| (d.clip_norm * 1000.0).round() as u64),
            },
            issued_at: now,
            lifetime_s: nxu::MAX_LIFETIME_S,
        };
        let bytes = nxu::build_update(key, &nxu::read_adapter(&adapter)?, &req)?;
        let view = nxu::SafetensorsBase::open(&base, Some(base_sha), Some("mlp".into()))
            .map_err(|e| e.to_string())?;
        let mut vp = nxu::VerifyPolicy::at(now);
        vp.max_rel_norm = policy.local_max_rel_norm_milli as f64 / 1000.0;
        if let Err(r) = nxu::verify(&bytes, &view, &vp) {
            report.decision = match r {
                nxu::Refusal::NormTooLarge => "delta_too_large",
                _ => "failed_verification",
            };
            return Ok(report);
        }
        let gen_no = state
            .generations
            .iter()
            .map(|g| g.generation)
            .max()
            .unwrap_or(0)
            + 1;
        let file = format!("gen-{gen_no:04}.nxu");
        nxu::write_update_file(&dir.join(&file), &bytes)?;
        let g = Generation {
            generation: gen_no,
            file,
            update_id: nxu::sha256_hex(&bytes),
            val_loss: rep.val_loss_after,
            val_acc: rep.val_acc_after,
            base_val_loss: rep.val_loss_before,
            base_val_acc: rep.val_acc_before,
            rows_train: rep.rows_train,
            rows_val: rep.rows_val,
            seed,
            created_at: now,
        };
        state.generations.push(g.clone());
        report.kept = true;
        report.generation = Some(g);
        Ok(report)
    })();
    let _ = std::fs::remove_dir_all(&work);
    // The run counter and minutes are saved even when the run failed, so a
    // failing job cannot loop past the daily budget.
    save_state(state_root, id, &state)?;
    outcome
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::{encode, write_streaming, Dt, PlannedTensor};
    use std::io::Write;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_passive_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A tiny, deliberately weak base MLP and a learnable dataset (label =
    /// which of the first two features is larger), so a LoRA adapter helps.
    fn fixture(d: &Path) -> (PathBuf, PathBuf) {
        let (h, dim, c) = (8usize, 4usize, 2usize);
        let base = d.join("base.safetensors");
        let w1: Vec<f32> = (0..h * dim)
            .map(|i| ((i * 7 % 11) as f32 - 5.0) * 0.4)
            .collect();
        let b1 = vec![0.0f32; h];
        let w2: Vec<f32> = (0..c * h)
            .map(|i| ((i * 3 % 5) as f32 - 2.0) * 0.6)
            .collect();
        let b2 = vec![0.0f32; c];
        let t = [
            ("fc1.weight", vec![h, dim], w1),
            ("fc1.bias", vec![h], b1),
            ("fc2.weight", vec![c, h], w2),
            ("fc2.bias", vec![c], b2),
        ];
        let plan: Vec<PlannedTensor> = t
            .iter()
            .map(|(n, s, _)| PlannedTensor {
                name: n.to_string(),
                dtype: Dt::F32,
                shape: s.clone(),
            })
            .collect();
        write_streaming(&base, &[], &plan, 1 << 20, |i, _| {
            Ok(encode(Dt::F32, &t[i].2))
        })
        .unwrap();
        let ds = d.join("data.jsonl");
        let mut f = std::fs::File::create(&ds).unwrap();
        let mut x: u64 = 12345;
        for _ in 0..400 {
            let mut row = [0f32; 4];
            for v in row.iter_mut() {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *v = ((x >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0;
            }
            let y = if row[0] > row[1] { 1 } else { 0 };
            writeln!(f, "{}", serde_json::json!({"x": row, "y": y})).unwrap();
        }
        (base, ds)
    }

    fn policy_for(base: &Path, ds: &Path) -> PassivePolicy {
        PassivePolicy {
            models: vec![PassiveModel {
                id: "toy".into(),
                enabled: true,
                kind: "mlp_lora".into(),
                base: base.display().to_string(),
                dataset: ds.display().to_string(),
                rank: 4,
                // Gentle settings: a measured held-out gain with a delta under
                // the local 25 % norm cap (measured 2026-11-30: lr 0.02 x 15
                // epochs moves this toy model by 110-140 % of its weight norm).
                alpha: 4.0,
                epochs: 2,
                lr: 0.001,
                batch: 16,
                auto_tune: false,
                dp: None,
                max_steps_per_run: None,
            }],
            ..PassivePolicy::default()
        }
    }

    fn key(d: &Path) -> SigningKey {
        SigningKey::load_or_create_at(&d.join("k").join("ed25519.pk8")).unwrap()
    }

    fn no_floor() -> GrowthLimits {
        GrowthLimits {
            min_free_disk_bytes: 0,
            ..GrowthLimits::default()
        }
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn default_policy_trains_nothing_and_bad_files_fail_closed() {
        let d = tmp("policy");
        let p = d.join("passive-training.json");
        assert_eq!(
            load_policy(&p).unwrap(),
            PassivePolicy::default(),
            "missing file = nothing enabled"
        );
        assert!(PassivePolicy::default().models.is_empty());
        std::fs::write(&p, "{\"models\": [], \"surprise\": 1}").unwrap();
        assert!(load_policy(&p).is_err(), "unknown key refused");
        std::fs::write(&p, "{not json").unwrap();
        assert!(
            load_policy(&p).is_err(),
            "broken file refused, never 'train everything'"
        );
        let mut bad = PassivePolicy::default();
        bad.models.push(PassiveModel {
            id: "../escape".into(),
            enabled: true,
            kind: "mlp_lora".into(),
            base: "/x.safetensors".into(),
            dataset: "/x.jsonl".into(),
            rank: 4,
            alpha: 8.0,
            epochs: 1,
            lr: 0.1,
            batch: 1,
            auto_tune: false,
            dp: None,
            max_steps_per_run: None,
        });
        assert!(bad.validate().is_err(), "path-like ids refused");
        bad.models[0].id = "ok".into();
        bad.models[0].kind = "llm".into();
        assert!(bad.validate().is_err());
        let good = PassivePolicy {
            idle_minutes: 5,
            ..PassivePolicy::default()
        };
        save_policy(&p, &good).unwrap();
        assert_eq!(load_policy(&p).unwrap(), good);
    }

    #[test]
    fn gate_denies_by_default_and_fails_closed_on_unknown_power() {
        let (base, ds) = (PathBuf::from("/b.safetensors"), PathBuf::from("/d.jsonl"));
        let p = policy_for(&base, &ds);
        let s = ModelState::default();
        let idle = GateInputs {
            idle_secs: 3600,
            on_ac_power: Some(true),
            requests_in_flight: 0,
        };
        assert_eq!(gate(&p, &s, "toy", NOW, idle), Gate::Run);
        assert_eq!(
            gate(&p, &s, "other", NOW, idle),
            Gate::Skip("model_not_listed")
        );
        let mut off = p.clone();
        off.models[0].enabled = false;
        assert_eq!(
            gate(&off, &s, "toy", NOW, idle),
            Gate::Skip("model_disabled")
        );
        assert_eq!(
            gate(
                &p,
                &s,
                "toy",
                NOW,
                GateInputs {
                    requests_in_flight: 1,
                    ..idle
                }
            ),
            Gate::Skip("busy")
        );
        assert_eq!(
            gate(
                &p,
                &s,
                "toy",
                NOW,
                GateInputs {
                    idle_secs: 30,
                    ..idle
                }
            ),
            Gate::Skip("not_idle")
        );
        assert_eq!(
            gate(
                &p,
                &s,
                "toy",
                NOW,
                GateInputs {
                    on_ac_power: Some(false),
                    ..idle
                }
            ),
            Gate::Skip("on_battery")
        );
        assert_eq!(
            gate(
                &p,
                &s,
                "toy",
                NOW,
                GateInputs {
                    on_ac_power: None,
                    ..idle
                }
            ),
            Gate::Skip("power_unknown")
        );
        let mut lax = p.clone();
        lax.require_ac_power = false;
        assert_eq!(
            gate(
                &lax,
                &s,
                "toy",
                NOW,
                GateInputs {
                    on_ac_power: None,
                    ..idle
                }
            ),
            Gate::Run
        );
        let mut spent = ModelState::default();
        spent
            .minutes_by_day
            .insert(day_of(NOW), p.max_minutes_per_day);
        assert_eq!(
            gate(&p, &spent, "toy", NOW, idle),
            Gate::Skip("daily_budget_spent")
        );
        assert_eq!(
            gate(&p, &spent, "toy", NOW + 86_400, idle),
            Gate::Run,
            "budget resets the next day"
        );
        // The status views show the same code, and nothing when a run may start.
        assert_eq!(waiting_for(&p, &s, "toy", NOW, idle), None);
        let unknown = GateInputs {
            on_ac_power: None,
            ..idle
        };
        assert_eq!(
            waiting_for(&p, &s, "toy", NOW, unknown),
            Some("power_unknown")
        );
        assert_eq!(waiting_for(&lax, &s, "toy", NOW, unknown), None);
    }

    /// The Linux reader: no battery is mains, a battery alone is not, and the
    /// battery of a wireless mouse does not count.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_power_reader_ignores_batteries_of_other_devices() {
        let d = tmp("power_supply");
        let supply = |name: &str, files: &[(&str, &str)]| {
            let p = d.join(name);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in files {
                std::fs::write(p.join(f), format!("{v}\n")).unwrap();
            }
        };
        assert_eq!(linux_ac_power(&d.join("missing")), None, "nothing to read");
        assert_eq!(linux_ac_power(&d), Some(true), "no battery is mains power");
        supply("mouse", &[("type", "Battery"), ("scope", "Device")]);
        assert_eq!(linux_ac_power(&d), Some(true), "a mouse battery");
        supply("BAT0", &[("type", "Battery")]);
        assert_eq!(linux_ac_power(&d), Some(false), "battery only");
        supply("AC", &[("type", "Mains"), ("online", "0")]);
        assert_eq!(linux_ac_power(&d), Some(false), "charger unplugged");
        supply("AC", &[("type", "Mains"), ("online", "1")]);
        assert_eq!(linux_ac_power(&d), Some(true), "charger plugged in");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn keep_rule_needs_real_heldout_gain_over_base_and_best() {
        assert_eq!(
            keep_decision(1.0, 0.5, 0.8, 0.6, None),
            (true, "improved_on_heldout")
        );
        assert_eq!(
            keep_decision(1.0, 0.5, 0.995, 0.6, None).1,
            "no_heldout_gain"
        );
        assert_eq!(
            keep_decision(1.0, 0.5, 0.5, 0.4, None).1,
            "accuracy_regressed"
        );
        assert_eq!(
            keep_decision(1.0, 0.5, f64::NAN, 0.6, None).1,
            "non_finite_metrics"
        );
        let best = Generation {
            generation: 1,
            file: "gen-0001.nxu".into(),
            update_id: "a".repeat(64),
            val_loss: 0.6,
            val_acc: 0.8,
            base_val_loss: 1.0,
            base_val_acc: 0.5,
            rows_train: 1,
            rows_val: 1,
            seed: 1,
            created_at: 0,
        };
        assert_eq!(
            keep_decision(1.0, 0.5, 0.7, 0.8, Some(&best)).1,
            "no_heldout_gain",
            "must beat the best kept"
        );
        assert_eq!(
            keep_decision(1.0, 0.5, 0.5, 0.75, Some(&best)).1,
            "accuracy_regressed"
        );
        assert!(keep_decision(1.0, 0.5, 0.5, 0.85, Some(&best)).0);
    }

    #[test]
    fn a_stop_hook_preempts_the_run_keeps_nothing_and_still_charges_the_budget() {
        let d = tmp("preempt");
        let (base, ds) = fixture(&d);
        let p = policy_for(&base, &ds);
        let k = key(&d);
        let root = d.join("state");
        let e = run_once_with_stop(&p, &no_floor(), &root, &k, "toy", NOW, &|| Some(PREEMPTED))
            .unwrap_err();
        assert!(e.contains(PREEMPTED), "{e}");
        let st = load_state(&root, "toy").unwrap();
        assert_eq!(st.runs, 1, "a preempted run is counted");
        assert!(st.generations.is_empty(), "nothing kept");
        assert!(st.minutes_used_on(NOW.div_euclid(86_400)) >= 1);
    }

    #[test]
    fn run_once_trains_keeps_a_verified_signed_generation_and_never_touches_the_base() {
        let d = tmp("run");
        let (base, ds) = fixture(&d);
        let before = sha256_file(&base).unwrap();
        let p = policy_for(&base, &ds);
        let k = key(&d);
        let root = d.join("state");
        let rep = run_once(&p, &no_floor(), &root, &k, "toy", NOW).unwrap();
        assert!(
            rep.val_loss_after < rep.val_loss_before,
            "training must lower held-out loss: {rep:?}"
        );
        assert!(rep.kept, "a clear held-out gain is kept: {rep:?}");
        let g = rep.generation.clone().unwrap();
        assert_eq!(g.generation, 1);
        let bytes = std::fs::read(root.join("toy").join(&g.file)).unwrap();
        let view = nxu::SafetensorsBase::open(&base, None, Some("mlp".into())).unwrap();
        let mut vp = nxu::VerifyPolicy::at(NOW);
        vp.max_rel_norm = 0.25;
        let v = nxu::verify(&bytes, &view, &vp).unwrap();
        assert!(v.rel_norms.values().all(|r| *r <= 0.25));
        assert_eq!(
            v.manifest.targets,
            vec!["fc1.weight".to_string(), "fc2.weight".to_string()]
        );
        assert_eq!(v.manifest.peer, k.public_key_hex());
        assert_eq!(sha256_file(&base).unwrap(), before, "base untouched");
        let st = load_state(&root, "toy").unwrap();
        assert_eq!(st.runs, 1);
        assert_eq!(st.generations.len(), 1);
        assert!(st.minutes_used_on(day_of(NOW)) >= 1);
        // No work folder is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(root.join("toy"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".work"))
            .collect();
        assert!(leftovers.is_empty());
        // A stricter local norm cap drops an otherwise good candidate.
        let mut strict = p.clone();
        strict.local_max_rel_norm_milli = 1;
        let r3 = run_once(
            &strict,
            &no_floor(),
            &d.join("state-strict"),
            &k,
            "toy",
            NOW,
        )
        .unwrap();
        assert!(!r3.kept);
        assert_eq!(r3.decision, "delta_too_large");
        // A second identical run must beat generation 1 to be kept; whatever
        // it decides, the base stays untouched and the run is counted.
        let rep2 = run_once(&p, &no_floor(), &root, &k, "toy", NOW + 60).unwrap();
        assert_eq!(rep2.best_val_loss_before_run, Some(g.val_loss));
        assert_eq!(load_state(&root, "toy").unwrap().runs, 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn auto_tune_sweeps_rates_records_every_run_and_keeps_improving() {
        let d = tmp("autotune");
        let (base, ds) = fixture(&d);
        let mut policy = policy_for(&base, &ds);
        policy.models[0].auto_tune = true;
        policy.max_generations = 64;
        let state = d.join("state");
        let k = key(&d);
        let mut reports = Vec::new();
        for i in 0..10 {
            let r = run_once(&policy, &no_floor(), &state, &k, "toy", NOW + i).unwrap();
            reports.push(r);
        }
        let sha = sha256_file(&base).unwrap();
        let prof = load_profile(&state, "toy", &sha).unwrap();
        for (t, r) in prof.trials.iter().zip(&reports) {
            eprintln!(
                "trial phase={} lr={} rank={} steps={} heldout {:.3} -> {:.3} max_rel_norm={:.3} outcome={:?} kept={}",
                r.tune.as_ref().unwrap().phase, t.lr, t.rank, t.steps, t.loss_before, t.loss_after, t.max_rel_norm, t.outcome, r.kept
            );
        }
        // Every finished run is one trial, with a measured weight change.
        assert_eq!(prof.trials.len(), 10);
        assert!(prof.trials.iter().all(|t| t.steps > 0));
        assert!(prof.trials.iter().any(|t| t.max_rel_norm > 0.0));
        // It starts with the sweep, low to high, and ignores the fixed lr.
        let phases: Vec<&str> = reports
            .iter()
            .map(|r| r.tune.as_ref().unwrap().phase.as_str())
            .collect();
        assert_eq!(phases[0], "probe", "{phases:?}");
        let lrs: Vec<f64> = reports
            .iter()
            .map(|r| r.tune.as_ref().unwrap().lr)
            .collect();
        assert!(lrs[1] > lrs[0], "{lrs:?}");
        assert!(lrs
            .iter()
            .all(|l| (*l - 0.001).abs() > 1e-9 || lrs[0] == 0.001));
        // A rate that broke the local norm cap is never exceeded afterwards.
        if let Some(i) = prof
            .trials
            .iter()
            .position(|t| t.outcome == Outcome::NormTooLarge)
        {
            let c = prof.lr_ceiling.unwrap();
            assert!(
                prof.trials[i + 1..].iter().all(|t| t.lr <= c * 1.001),
                "{:?}",
                prof.trials
            );
        }
        // The tuner found something that helps, and the keep rule still decides.
        assert!(prof.best(1.0).is_some(), "{:?}", prof.trials);
        assert!(reports.iter().any(|r| r.kept), "{reports:?}");
        // A tampered profile fails closed; reset starts over.
        std::fs::write(
            state.join("toy").join("tune.json"),
            "{\"v\":1,\"evil\":true}",
        )
        .unwrap();
        assert!(run_once(&policy, &no_floor(), &state, &k, "toy", NOW + 20).is_err());
        assert!(reset_profile(&state, "toy").unwrap());
        let r = run_once(&policy, &no_floor(), &state, &k, "toy", NOW + 21).unwrap();
        assert_eq!(r.tune.unwrap().phase, "probe");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dp_runs_report_the_accountant_epsilon_and_sign_it_into_kept_generations() {
        let d = tmp("dp");
        let (base, ds) = fixture(&d);
        let mut policy = policy_for(&base, &ds);
        policy.max_generations = 64;
        // This toy model moves a lot per step; allow it locally (the network
        // cap is separate) so the signed-claim path is exercised.
        policy.local_max_rel_norm_milli = 1000;
        let m = &mut policy.models[0];
        m.dp = Some(PassiveDp {
            noise_multiplier: 1.0,
            clip_norm: 1.0,
            delta: 1e-5,
            max_epsilon: 8.0,
        });
        m.epochs = 4;
        m.lr = 0.02;
        policy.validate().unwrap();
        let state = d.join("state");
        let k = key(&d);
        let mut kept = None;
        let mut eps_seen = Vec::new();
        for i in 0..3 {
            let r = run_once(&policy, &no_floor(), &state, &k, "toy", NOW + i).unwrap();
            let eps = r.dp_epsilon.expect("DP runs report epsilon");
            eps_seen.push(eps);
            eprintln!(
                "dp run {i}: kept={} decision={} loss {:.3} -> {:.3}",
                r.kept, r.decision, r.val_loss_before, r.val_loss_after
            );
            // Noise is random, so which run is kept first varies; remember
            // the epsilon signed into that generation.
            if r.kept && kept.is_none() {
                kept = r.generation.clone().map(|g| (g, eps));
            }
        }
        // 320 training rows, batch 16 -> q = 0.05; 4 epochs x 20 steps per run.
        // Each report gives the composed epsilon of all DP runs so far.
        let run = crate::dp::DpRun {
            q: 16.0 / 320.0,
            sigma: 1.0,
            steps: 80,
        };
        let want = crate::dp::epsilon(16.0 / 320.0, 1.0, 80, 1e-5).unwrap().0;
        eprintln!("dp epsilon after each run {eps_seen:?}");
        for (n, e) in eps_seen.iter().enumerate() {
            let c = crate::dp::epsilon_composed(&vec![run; n + 1], 1e-5)
                .unwrap()
                .0;
            assert!((e - c).abs() < 1e-9, "run {n}: {e} vs {c}");
        }
        assert!((eps_seen[0] - want).abs() < 1e-9);
        assert!(eps_seen.windows(2).all(|w| w[1] > w[0]));
        let (g, signed) = kept.expect("a DP generation is kept");
        {
            let bytes = std::fs::read(state.join("toy").join(&g.file)).unwrap();
            let view = nxu::SafetensorsBase::open(&base, None, Some("mlp".into())).unwrap();
            let mut vp = nxu::VerifyPolicy::at(NOW);
            vp.max_rel_norm = 1.0;
            vp.max_dp_epsilon = Some(signed + 0.01);
            let v = nxu::verify(&bytes, &view, &vp).unwrap();
            assert_eq!(
                v.manifest.stats.dp_epsilon_milli,
                Some((signed * 1000.0).ceil() as u64)
            );
            assert_eq!(v.manifest.stats.clip_norm_milli, 1000);
            vp.max_dp_epsilon = Some(signed / 2.0);
            assert_eq!(
                nxu::verify(&bytes, &view, &vp).unwrap_err(),
                nxu::Refusal::DpRequired
            );
        }
        // The budget (max_epsilon 8): runs stop being kept, then are refused.
        let mut refused = false;
        for i in 3..12 {
            match run_once(&policy, &no_floor(), &state, &k, "toy", NOW + i) {
                Ok(r) => {
                    if r.dp_epsilon.unwrap() > 8.0 {
                        assert!(!r.kept);
                    }
                }
                Err(e) => {
                    assert!(e.contains("privacy budget"), "{e}");
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "the budget must stop training");
        // Bad DP settings are refused by the policy check.
        policy.models[0].dp = Some(PassiveDp {
            noise_multiplier: 0.01,
            clip_norm: 1.0,
            delta: 1e-5,
            max_epsilon: 8.0,
        });
        assert!(policy.validate().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn caps_budget_and_limits_refuse_before_training() {
        let d = tmp("caps");
        let (base, ds) = fixture(&d);
        let p = policy_for(&base, &ds);
        let k = key(&d);
        let root = d.join("state");
        // Storage cap smaller than the job's disk budget.
        let tiny = GrowthLimits {
            max_storage_bytes: Some(1024),
            ..no_floor()
        };
        assert!(run_once(&p, &tiny, &root, &k, "toy", NOW)
            .unwrap_err()
            .contains("training refused"));
        // Parameter cap below base + adapter.
        let pc = GrowthLimits {
            max_parameters: Some(10),
            ..no_floor()
        };
        assert!(run_once(&p, &pc, &root, &k, "toy", NOW).is_err());
        // Free-space floor no disk can meet.
        let floor = GrowthLimits {
            min_free_disk_bytes: u64::MAX / 2,
            ..GrowthLimits::default()
        };
        assert!(run_once(&p, &floor, &root, &k, "toy", NOW).is_err());
        assert_eq!(
            load_state(&root, "toy").unwrap().runs,
            0,
            "refusals happen before a run starts"
        );
        // Disabled and unlisted models.
        let mut off = p.clone();
        off.models[0].enabled = false;
        assert!(run_once(&off, &no_floor(), &root, &k, "toy", NOW).is_err());
        assert!(run_once(&p, &no_floor(), &root, &k, "nope", NOW).is_err());
        // Daily budget spent.
        let mut s = ModelState::default();
        s.minutes_by_day.insert(day_of(NOW), p.max_minutes_per_day);
        save_state(&root, "toy", &s).unwrap();
        assert!(run_once(&p, &no_floor(), &root, &k, "toy", NOW)
            .unwrap_err()
            .contains("budget"));
        // Relative or traversing paths in the policy are refused.
        let mut rel = p.clone();
        rel.models[0].base = "base.safetensors".into();
        assert!(run_once(&rel, &no_floor(), &d.join("s2"), &k, "toy", NOW).is_err());
        rel.models[0].base = format!("{}/../base.safetensors", d.display());
        assert!(run_once(&rel, &no_floor(), &d.join("s2"), &k, "toy", NOW).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
