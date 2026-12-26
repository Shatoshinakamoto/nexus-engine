//! File: crates/nexus-runtime/src/lora_job.rs
//!
//! Purpose: native LoRA training of a `.nexus` model as a runtime **job** (owner request 2026-11-30, thread "Bring
//! all new features into the desktop app"): the same work as the `nexus-runtime train-lora` command (NRT-9/NRT-10),
//! callable from the HTTP job runner so NEXUS Desktop can start, watch and cancel it. The output is a signed `.nxu`
//! update that the runtime can install as a chat adapter.
//!
//! Inputs: an already validated and digest-checked `.nexus` model, JSONL training data and optional held-out JSONL
//! (paths chosen by the runner, never by this module), numeric settings checked here, a stop hook.
//! Outputs: the `.nxu` file at `out` and a [`LoraJobReport`] with measured numbers.
//!
//! Security:
//!  - Every count and rate is range-checked before any weight is touched (CWE-20, CWE-400).
//!  - The memory budget is checked before training (resident vs slice-swept), so a model that does not fit is
//!    refused instead of exhausting RAM (CWE-400, CWE-770).
//!  - The stop hook (cancel, wall-time cap) is polled between steps (NIST SC-5).
//!  - The update is signed with the node's key and must pass this node's own verifier before it is written; the
//!    writer refuses to overwrite or follow links (CWE-345, CWE-59).
//!
//! Dependencies: `lora_train` (trainer), `lora_overlay` (base view), `nxu` (sign/verify/write), `media_signing`.
//! TODO(security): `main.rs::train_lora_command` holds the same steps for the CLI; fold it onto this function once
//! the runtime thread's open PRs that touch `main.rs` have merged, so the two cannot drift.

use std::path::Path;

use serde::Serialize;

use crate::lora_train::{resident_bytes_estimate, swept_bytes_estimate, LoraConfig, TrainMode};

/// Part of the error text of a job whose adapter changes the model by more than the verifier allows. The provider mode
/// (`lora_provider`) turns it into the reason of its signed result.
pub const NORM_TOO_LARGE: &str = "norm_too_large";
/// Largest `steps` a job may ask for.
pub const MAX_JOB_STEPS: usize = crate::lora_train::MAX_TRAIN_STEPS;

/// Held-out rows measured between two looks at the stop hook.
const EVAL_PART: usize = 32;

/// The settings of one LoRA training job.
#[derive(Debug, Clone, PartialEq)]
pub struct LoraJobSettings {
    pub rank: usize,
    pub alpha: f32,
    pub lr: f64,
    pub steps: usize,
    pub batch: usize,
    /// Projections to adapt; empty means all of `lora_train::LORA_ROLES`.
    pub roles: Vec<String>,
    pub seed: u64,
    /// Hold one layer at a time (slice-swept, NRT-10) even when the whole base would fit.
    pub sweep: bool,
    /// Memory budget for the base in MiB; above it the job sweeps, and refuses when even one layer does not fit.
    pub max_resident_mb: Option<u64>,
    /// `bf16` (default), `f16` or `f32`.
    pub export_dtype: String,
    /// Update lifetime in hours (1..=720).
    pub lifetime_hours: i64,
    /// Differential privacy (DP-SGD with Poisson sampling, NT-06 for the LLM trainer). `None` trains without DP and
    /// the update carries no DP claim; `Some` clips each example, adds noise and signs the accountant's epsilon.
    pub dp: Option<crate::dp::DpParams>,
    /// Privacy budget for the training data across all DP runs on it (0.1..=100; default 8). Only with `dp`.
    pub dp_max_epsilon: Option<f64>,
    /// Folder of the privacy ledgers (`dp_ledger`); `None` uses the default next to the growth limits file.
    pub dp_ledger_dir: Option<std::path::PathBuf>,
    /// Longest example in tokens; one longer example refuses the job before any step, so nothing is left out silently.
    /// `None` allows what the trainer allows (`lora_train::MAX_TRAIN_SEQ`).
    pub max_seq: Option<usize>,
    /// New file for the signed replay receipt (`.nxr`, NT-16), which lets anyone with the data train the update again.
    /// Not together with `dp`: noise cannot be replayed.
    pub receipt: Option<std::path::PathBuf>,
}

impl Default for LoraJobSettings {
    fn default() -> Self {
        Self {
            rank: 8,
            alpha: 16.0,
            lr: 1e-3,
            steps: 100,
            batch: 4,
            roles: Vec::new(),
            seed: 1,
            sweep: false,
            max_resident_mb: None,
            export_dtype: "bf16".into(),
            lifetime_hours: 168,
            dp: None,
            dp_max_epsilon: None,
            dp_ledger_dir: None,
            max_seq: None,
            receipt: None,
        }
    }
}

impl LoraJobSettings {
    /// Range checks, no file access.
    ///
    /// Security: allow-lists every field so a request cannot ask for unbounded work (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=64).contains(&self.rank) {
            return Err("lora-rank-out-of-range");
        }
        if !(self.alpha.is_finite() && self.alpha > 0.0 && self.alpha <= 1024.0) {
            return Err("lora-alpha-out-of-range");
        }
        if !(self.lr.is_finite() && self.lr > 0.0 && self.lr <= 1.0) {
            return Err("lora-lr-out-of-range");
        }
        if self.steps == 0 || self.steps > MAX_JOB_STEPS {
            return Err("lora-steps-out-of-range");
        }
        if !(1..=64).contains(&self.batch) {
            return Err("lora-batch-out-of-range");
        }
        if self.roles.len() > crate::lora_train::LORA_ROLES.len()
            || self
                .roles
                .iter()
                .any(|r| !crate::lora_train::LORA_ROLES.contains(&r.as_str()))
        {
            return Err("lora-role-unknown");
        }
        if !matches!(self.export_dtype.as_str(), "bf16" | "f16" | "f32") {
            return Err("lora-export-dtype-unknown");
        }
        if !(1..=720).contains(&self.lifetime_hours) {
            return Err("lora-lifetime-out-of-range");
        }
        if self
            .max_resident_mb
            .is_some_and(|mb| mb == 0 || mb > 16 * 1024 * 1024)
        {
            return Err("lora-max-resident-out-of-range");
        }
        // SECURITY: DP noise, clip and delta are allow-listed ranges (CWE-20).
        if self.dp.as_ref().is_some_and(|d| d.validate().is_err()) {
            return Err("lora-dp-out-of-range");
        }
        if self
            .dp_max_epsilon
            .is_some_and(|e| !(0.1..=100.0).contains(&e))
        {
            return Err("lora-dp-budget-out-of-range");
        }
        if self
            .max_seq
            .is_some_and(|n| !(2..=crate::lora_train::MAX_TRAIN_SEQ).contains(&n))
        {
            return Err("lora-max-seq-out-of-range");
        }
        if self.receipt.is_some() && self.dp.is_some() {
            return Err("lora-receipt-with-dp");
        }
        Ok(())
    }

    fn config(&self) -> LoraConfig {
        let mut cfg = LoraConfig {
            rank: self.rank,
            alpha: self.alpha,
            lr: self.lr,
            seed: self.seed,
            ..LoraConfig::default()
        };
        if !self.roles.is_empty() {
            cfg.roles = self.roles.clone();
        }
        cfg
    }
}

/// What a finished job measured.
#[derive(Debug, Clone, Serialize)]
pub struct LoraJobReport {
    pub update_id: String,
    pub targets: usize,
    pub rank: usize,
    pub steps: u64,
    pub rows: u64,
    pub trainable_params: usize,
    pub first_loss: Option<f64>,
    pub last_loss: Option<f64>,
    pub eval_loss_before: Option<f64>,
    pub eval_loss_after: Option<f64>,
    pub max_rel_norm: f64,
    pub bytes: usize,
    pub seconds: f64,
    pub mode: String,
    pub export_dtype: String,
    pub resident_estimate_mb: u64,
    pub swept_estimate_mb: u64,
    /// The signed DP claim (epsilon at `dp_delta`), when the job trained with DP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_epsilon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_sample_rate: Option<f64>,
    /// Epsilon of every DP run on this training data, this one included (the privacy ledger).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_epsilon_total: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_max_epsilon: Option<f64>,
    /// With DP: says that the loss values above carry no noise and are not covered by epsilon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dp_loss_note: Option<&'static str>,
}

/// Chooses how the base is held in memory: whole, or one layer at a time when `sweep` asks for it or the whole does not
/// fit in `max_resident_mb` (without a budget: in three quarters of the memory that is free now).
///
/// # Errors
/// Even one layer does not fit in the budget.
pub(crate) fn pick_mode(
    engine: &crate::NexusEngine,
    sweep: bool,
    max_resident_mb: Option<u64>,
) -> Result<TrainMode, String> {
    let resident = resident_bytes_estimate(engine);
    let swept = swept_bytes_estimate(engine);
    let budget = max_resident_mb.map(|mb| mb.saturating_mul(1024 * 1024));
    let fits = budget
        .or_else(crate::lora_train::auto_resident_budget_bytes)
        .is_none_or(|b| resident <= b);
    if !sweep && fits {
        return Ok(TrainMode::Resident);
    }
    if budget.is_some_and(|b| swept > b) {
        return Err(format!(
            "one layer plus the LM head needs about {} MiB, above the memory budget",
            swept / (1024 * 1024)
        ));
    }
    Ok(TrainMode::Swept)
}

/// Trains a LoRA adapter on `model` and writes the signed `.nxu` update to `out`.
///
/// * `model` - a `.nexus` file the caller validated (absolute, no link, digest checked).
/// * `data`, `eval` - JSONL `{"prompt","answer"}` files, validated by the caller.
/// * `key_path` - the node's Ed25519 signing key file (created owner-only if missing).
/// * `stop` - polled before and between steps; `Some(reason)` ends the job with that reason.
/// * `progress` - called after each step with `(step, steps, loss)`.
///
/// Errors are short fixed texts (no internals) or the trainer's own validation message.
///
/// Security: see the module header (bounded work, memory check first, sign then self-verify, safe write).
pub fn train_lora_job(
    model: &Path,
    data: &Path,
    eval: Option<&Path>,
    out: &Path,
    key_path: &Path,
    settings: &LoraJobSettings,
    stop: &dyn Fn() -> Option<&'static str>,
    progress: &dyn Fn(usize, usize, f64),
) -> Result<LoraJobReport, String> {
    use crate::lora_overlay::{file_sha256, NexusBase};
    use crate::lora_train::{load_jsonl_examples, LoraTrainer};
    use crate::nxu;

    // SECURITY: all ranges first (CWE-20, CWE-400).
    settings.validate()?;
    // SECURITY: never overwrite an existing file (the writer also refuses, CWE-59).
    if std::fs::symlink_metadata(out).is_ok() {
        return Err("the output file already exists".into());
    }
    if let Some(r) = &settings.receipt {
        if r == out || std::fs::symlink_metadata(r).is_ok() {
            return Err("the receipt file already exists".into());
        }
    }
    let engine = crate::NexusEngine::load(model, None).map_err(|e| e.to_string())?;
    let train = load_jsonl_examples(&engine, data).map_err(|e| e.to_string())?;
    if train.is_empty() {
        return Err("the training data has no usable examples".into());
    }
    let held = match eval {
        Some(p) => load_jsonl_examples(&engine, p).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    if let Some(max) = settings.max_seq {
        // The number of the row only, never its text (CWE-209).
        if let Some(i) = train.iter().chain(&held).position(|ex| ex.ids.len() > max) {
            return Err(format!("example {} is longer than {max} tokens", i + 1));
        }
    }
    // SECURITY: both update keys (Ed25519 and ML-DSA-65, owner-only files), so a job's update is format v2 like one
    // from the command line (FIPS 204, NIST SC-13).
    let signing = nxu::load_update_key(key_path)
        .map_err(|_| "the signing key could not be loaded or created".to_string())?;

    // SECURITY: the budget check happens before any weight is dequantised (CWE-400, CWE-770).
    let mode = pick_mode(&engine, settings.sweep, settings.max_resident_mb)?;
    if let Some(r) = stop() {
        return Err(r.into());
    }
    let mut tr =
        LoraTrainer::with_mode(&engine, settings.config(), mode).map_err(|e| e.to_string())?;
    let mean_eval = |tr: &LoraTrainer<'_>| -> Result<Option<f64>, String> {
        if held.is_empty() {
            return Ok(None);
        }
        let mut sum = 0.0;
        // In parts, so a job with many held-out rows can also be stopped here (NIST SC-5).
        for part in held.chunks(EVAL_PART) {
            if let Some(why) = stop() {
                return Err(why.into());
            }
            let losses = tr.eval_losses(part).map_err(|e| e.to_string())?;
            sum += losses.iter().sum::<f64>();
        }
        Ok(Some(sum / held.len() as f64))
    };
    let eval_before = mean_eval(&tr)?;
    // SECURITY: with DP each step's batch is Poisson-sampled from the OS CSPRNG and every example is clipped before
    // noise is added, so the signed epsilon is what the accountant proves (NT-06).
    let dp = match settings.dp {
        Some(p) => Some(
            crate::lora_train::LoraDp::new(p, settings.batch, train.len())
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    // SECURITY: one privacy budget per training data (by content hash) across runs; a run that would pass it is
    // refused before any step (fail closed, NIST SP 800-226).
    let mut ledger = match &dp {
        Some(d) => {
            let dir = match &settings.dp_ledger_dir {
                Some(p) => p.clone(),
                None => crate::dp_ledger::default_dir()
                    .ok_or("no folder for the privacy ledger on this machine")?,
            };
            let sha = file_sha256(data).map_err(|e| e.to_string())?;
            let l = crate::dp_ledger::load(&dir, &sha)?;
            let run = crate::dp::DpRun {
                q: d.q,
                sigma: d.params.noise_multiplier,
                steps: settings.steps as u64,
            };
            let max = settings
                .dp_max_epsilon
                .unwrap_or(crate::dp_ledger::DEFAULT_MAX_EPSILON);
            let plan = crate::dp_ledger::check(&l, run, d.params.delta, max)?;
            // SECURITY: booked before the first step, so a run that is refused below (norm limit), fails or is
            // cancelled still counts (NIST SP 800-226, CWE-636).
            let booking = crate::dp_ledger::Booking::open(&dir, l, run)?;
            Some((booking, plan))
        }
        None => None,
    };
    let t0 = std::time::Instant::now();
    let mut losses = Vec::with_capacity(settings.steps);
    for step in 0..settings.steps {
        // SECURITY: cancel and wall-time cap are honoured between steps (NIST SC-5).
        if let Some(r) = stop() {
            return Err(r.into());
        }
        if let Some((booking, _)) = ledger.as_mut() {
            booking.step_starts();
        }
        let loss = match &dp {
            // An empty Poisson batch still takes the noisy step; there is no loss to show for it.
            Some(d) => d.step(&mut tr, &train).map_err(|e| e.to_string())?,
            None => {
                let b: Vec<_> = (0..settings.batch)
                    .map(|i| train[(step * settings.batch + i) % train.len()].clone())
                    .collect();
                Some(tr.step(&b).map_err(|e| e.to_string())?)
            }
        };
        if let Some(loss) = loss {
            if !loss.is_finite() {
                return Err(
                    "training diverged (the loss is not a finite number); lower the learning rate"
                        .into(),
                );
            }
            losses.push(loss);
        }
        progress(step + 1, settings.steps, loss.unwrap_or(f64::NAN));
    }
    let eval_after = mean_eval(&tr)?;
    let dt = match settings.export_dtype.as_str() {
        "f32" => crate::native_io::Dt::F32,
        "f16" => crate::native_io::Dt::F16,
        _ => crate::native_io::Dt::Bf16,
    };
    let tensors = tr.adapter_tensors_as(dt).map_err(|e| e.to_string())?;
    let base = NexusBase::new(
        engine.file(),
        file_sha256(model).map_err(|e| e.to_string())?,
    );
    // The DP claim is computed from the steps actually taken; without DP the update claims none.
    let (dp_epsilon_milli, clip_norm_milli, dp_epsilon) = match &dp {
        Some(d) => {
            let (e, c) = d.claim(tr.steps()).map_err(|e| e.to_string())?;
            (
                Some(e),
                c,
                Some(d.epsilon(tr.steps()).map_err(|e| e.to_string())?),
            )
        }
        None => (None, 0, None),
    };
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: nxu::BaseView::sha256(&base).to_string(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (tr.config().alpha as f64 * 1000.0).round() as u64,
        parent: None,
        stats: nxu::Stats {
            rows: tr.rows(),
            steps: tr.steps(),
            dp_epsilon_milli,
            clip_norm_milli,
        },
        issued_at: nxu::unix_now(),
        lifetime_s: settings.lifetime_hours * 3600,
    };
    let bytes = nxu::build_update(&signing, &tensors, &req)?;
    // SECURITY: the update must pass this node's own verifier before it is written (fail closed, CWE-345).
    let policy = nxu::VerifyPolicy::at(nxu::unix_now());
    let verified = nxu::verify(&bytes, &base, &policy).map_err(|r| match r.code() {
        // Seen in the desktop end-to-end test: too high a learning rate makes a delta the norm cap refuses.
        NORM_TOO_LARGE => format!(
            "the trained change is larger than the update verifier allows ({NORM_TOO_LARGE}); \
                lower the learning rate or the number of steps"
        ),
        code => format!("the trained update was refused by the verifier: {code}"),
    })?;
    // Built before the update is written: a job that promised a receipt must not leave an update without one.
    let receipt = match &settings.receipt {
        Some(path) => {
            let text = crate::replay_receipt::build(
                &signing,
                &verified.manifest,
                &crate::replay_receipt::ReplaySettings {
                    data_sha256: file_sha256(data).map_err(|e| e.to_string())?,
                    media_sha256: crate::lora_train::dataset_media_sha256(data)
                        .map_err(|e| e.to_string())?,
                    lr: settings.lr,
                    batch: settings.batch,
                    seed: settings.seed,
                    roles: tr.config().roles.clone(),
                    export_dtype: settings.export_dtype.clone(),
                    runtime: env!("CARGO_PKG_VERSION").into(),
                },
            )?;
            Some((path, text))
        }
        None => None,
    };
    nxu::write_update_file(out, &bytes)?;
    if let Some((path, text)) = receipt {
        nxu::write_update_file(path, text.as_bytes())?;
    }
    Ok(LoraJobReport {
        update_id: verified.update_id.clone(),
        targets: verified.manifest.targets.len(),
        rank: verified.manifest.rank as usize,
        steps: tr.steps(),
        rows: tr.rows(),
        trainable_params: tr.trainable_params(),
        first_loss: losses.first().copied(),
        last_loss: losses.last().copied(),
        eval_loss_before: eval_before,
        eval_loss_after: eval_after,
        max_rel_norm: verified.rel_norms.values().fold(0f64, |m, v| m.max(*v)),
        bytes: bytes.len(),
        seconds: t0.elapsed().as_secs_f64(),
        mode: format!("{mode:?}").to_lowercase(),
        export_dtype: settings.export_dtype.clone(),
        resident_estimate_mb: resident_bytes_estimate(&engine) / (1024 * 1024),
        swept_estimate_mb: swept_bytes_estimate(&engine) / (1024 * 1024),
        dp_epsilon,
        dp_delta: dp.as_ref().map(|d| d.params.delta),
        dp_sample_rate: dp.as_ref().map(|d| d.q),
        dp_epsilon_total: ledger.as_ref().map(|(_, p)| p.total),
        dp_max_epsilon: ledger.as_ref().map(|(_, p)| p.max_epsilon),
        dp_loss_note: dp.as_ref().map(|_| crate::dp_ledger::LOSS_NOTE),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_range_checked() {
        assert!(LoraJobSettings::default().validate().is_ok());
        let bad = |f: &dyn Fn(&mut LoraJobSettings)| {
            let mut s = LoraJobSettings::default();
            f(&mut s);
            s.validate().is_err()
        };
        assert!(bad(&|s| s.rank = 0));
        assert!(bad(&|s| s.rank = 65));
        assert!(bad(&|s| s.alpha = f32::NAN));
        assert!(bad(&|s| s.lr = 0.0));
        assert!(bad(&|s| s.lr = 2.0));
        assert!(bad(&|s| s.steps = 0));
        assert!(bad(&|s| s.steps = MAX_JOB_STEPS + 1));
        assert!(bad(&|s| s.batch = 65));
        assert!(bad(&|s| s.roles = vec!["rm -rf".into()]));
        assert!(bad(&|s| s.export_dtype = "f8".into()));
        assert!(bad(&|s| s.lifetime_hours = 0));
        assert!(bad(&|s| s.max_resident_mb = Some(0)));
        let dp = |noise: f64, clip: f64, delta: f64| {
            Some(crate::dp::DpParams {
                noise_multiplier: noise,
                clip_norm: clip,
                delta,
            })
        };
        assert!(!bad(&|s| s.dp = dp(1.0, 1.0, 1e-5)));
        assert!(bad(&|s| s.dp = dp(0.1, 1.0, 1e-5)));
        assert!(bad(&|s| s.dp = dp(1.0, 0.0, 1e-5)));
        assert!(bad(&|s| s.dp = dp(1.0, 1.0, 0.5)));
        assert!(bad(&|s| s.dp = dp(f64::NAN, 1.0, 1e-5)));
        assert!(bad(&|s| s.dp_max_epsilon = Some(0.0)));
        assert!(bad(&|s| s.dp_max_epsilon = Some(101.0)));
        assert!(!bad(&|s| s.max_seq = Some(1024)));
        assert!(bad(&|s| s.max_seq = Some(1)));
        assert!(bad(&|s| s.max_seq = Some(1025)));
        assert!(!bad(&|s| s.receipt = Some("r.nxr".into())));
        assert!(bad(&|s| {
            s.receipt = Some("r.nxr".into());
            s.dp = dp(1.0, 1.0, 1e-5);
        }));
    }

    #[test]
    fn an_existing_output_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("lora-job-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("taken.nxu");
        std::fs::write(&out, b"keep").unwrap();
        let err = train_lora_job(
            &dir.join("m.nexus"),
            &dir.join("d.jsonl"),
            None,
            &out,
            &dir.join("key"),
            &LoraJobSettings::default(),
            &|| None,
            &|_, _, _| {},
        )
        .unwrap_err();
        assert!(err.contains("already exists"));
        assert_eq!(std::fs::read(&out).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
