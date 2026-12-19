//! Per-model automatic LoRA settings for `train-lora --lr auto`: where each base model's tuning profile lives, how it
//! is read and written, and how a finished (or refused) run becomes an [`auto_tune::Trial`].
//!
//! Purpose: the search itself (probe, refine, exploit, the norm-growth estimate) is [`crate::auto_tune`]; this module
//! is the LLM trainer's side of it. One profile per base model, keyed by the base file's SHA-256, kept in the per-user
//! configuration folder next to the growth-limits policy (`<config>/nexus/lora-tune/<sha256>.json`), so every run on
//! the same model learns from the runs before it and a different model starts from its own prior.
//!
//! Inputs: the base SHA-256 (computed by the caller from the verified model file), the profile file (untrusted: it may
//! have been edited). Outputs: the profile file.
//!
//! Security controls:
//! - The file name is the base digest only after it is checked to be 64 lowercase hex characters, so no caller value
//!   can steer the path (CWE-22).
//! - The profile is read only from a regular file (no symlink) of at most 256 KiB, parsed by
//!   [`auto_tune::Profile::from_json`] (unknown fields refused, everything clamped to the prior), and discarded when it
//!   belongs to another base or model kind (CWE-20, CWE-59, CWE-400).
//! - Writes go to a new temporary file (`create_new`, owner-only on Unix) that is synced and renamed over the old one,
//!   so a crash never leaves a half-written profile and another user cannot read or plant it (CWE-367, CWE-732).
//!
//! Dependencies: std, serde_json (workspace), `crate::auto_tune`, `crate::growth_limits` (config folder).

use crate::auto_tune::{ModelKind, Outcome, Profile, Trial};
use crate::error::{Result, RuntimeError};
use std::path::{Path, PathBuf};

/// Largest profile file read (a profile holds at most `auto_tune::MAX_TRIALS` trials, a few KiB).
pub const MAX_PROFILE_BYTES: u64 = 256 * 1024;

/// True for a lowercase hex SHA-256 digest.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The default profile path for a base: `<config>/nexus/lora-tune/<sha256>.json`, beside the growth-limits policy.
/// `None` when no per-user configuration folder is known or `base_sha256` is not a digest.
pub fn default_profile_path(base_sha256: &str) -> Option<PathBuf> {
    // SECURITY: only a checked digest becomes a file name (CWE-22).
    if !is_sha256_hex(base_sha256) {
        return None;
    }
    let policy = crate::growth_limits::default_policy_path()?;
    Some(
        policy
            .parent()?
            .join("lora-tune")
            .join(format!("{base_sha256}.json")),
    )
}

/// Reads the LLM LoRA profile at `path` for the base `base_sha256` of `params_b` billion parameters, or a fresh one
/// from the prior when there is none, or when the stored one belongs to another base or model kind.
///
/// # Errors
/// The path exists but is not a regular file, is larger than [`MAX_PROFILE_BYTES`], cannot be read, or does not parse.
///
/// # Security
/// No symlinks, bounded size, strict parse with the prior re-applied (CWE-59, CWE-400, CWE-20).
pub fn load_profile(path: &Path, base_sha256: &str, params_b: f64) -> Result<Profile> {
    let fresh = || Profile::new(ModelKind::LlmLora, params_b, base_sha256);
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(fresh()),
        Err(_) => {
            return Err(RuntimeError::InvalidInput(
                "the tuning profile could not be read".into(),
            ))
        }
    };
    // SECURITY: a symlink or a folder in place of the profile is refused, not followed (CWE-59).
    if !meta.file_type().is_file() {
        return Err(RuntimeError::InvalidInput(
            "the tuning profile path is not a regular file".into(),
        ));
    }
    if meta.len() > MAX_PROFILE_BYTES {
        return Err(RuntimeError::InvalidInput(
            "the tuning profile is larger than 256 KiB".into(),
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| RuntimeError::InvalidInput("the tuning profile could not be read".into()))?;
    let prof = Profile::from_json(&text, params_b).map_err(RuntimeError::InvalidInput)?;
    Ok(
        if prof.base_sha256 == base_sha256 && prof.kind == ModelKind::LlmLora {
            prof
        } else {
            fresh()
        },
    )
}

/// Writes `prof` to `path` atomically (temporary file, sync, rename), owner-only on Unix.
///
/// # Errors
/// The folder cannot be created, the path is not a regular file, or the write fails (the old profile is kept).
pub fn save_profile(path: &Path, prof: &Profile) -> Result<()> {
    use std::io::Write;
    let fail = |what: &str| RuntimeError::InvalidInput(format!("the tuning profile {what}"));
    if let Ok(m) = std::fs::symlink_metadata(path) {
        // SECURITY: never write through a symlink planted at the profile path (CWE-59).
        if !m.file_type().is_file() {
            return Err(fail("path is not a regular file"));
        }
    }
    let parent = path.parent().ok_or_else(|| fail("path has no folder"))?;
    std::fs::create_dir_all(parent).map_err(|_| fail("folder could not be created"))?;
    let body = serde_json::to_string_pretty(prof).map_err(|_| fail("could not be encoded"))? + "\n";
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: owner-only, created fresh so no other user can pre-open it (CWE-732, CWE-367).
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(fail("could not be written"));
    }
    Ok(())
}

/// The trial a run leaves: `loss_before` / `loss_after` are the score set's mean loss before and after training
/// (`loss_after` NaN when training diverged), `max_rel_norm` the largest relative weight change measured on the
/// finished adapter (0 when training stopped before one existed). The outcome is [`Trial::classify`]'s, so a norm above
/// `norm_cap` is `NormTooLarge` and a non-finite loss `Diverged`.
#[allow(clippy::too_many_arguments)]
pub fn trial_of_run(
    lr: f64,
    rank: usize,
    alpha: f64,
    steps: u64,
    loss_before: f64,
    loss_after: f64,
    max_rel_norm: f64,
    norm_cap: f64,
    at: i64,
) -> Trial {
    let outcome = Trial::classify(loss_before, loss_after, max_rel_norm, norm_cap);
    Trial {
        lr,
        rank,
        alpha,
        steps,
        loss_before,
        loss_after: if loss_after.is_finite() {
            loss_after
        } else {
            loss_before
        },
        max_rel_norm: if max_rel_norm.is_finite() {
            max_rel_norm
        } else {
            0.0
        },
        outcome: if loss_after.is_finite() {
            outcome
        } else {
            Outcome::Diverged
        },
        at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn tmp(label: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("nexus-lora-tune-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn digest_paths_only() {
        assert!(default_profile_path("../../etc/passwd").is_none());
        assert!(default_profile_path(&SHA.to_uppercase()).is_none());
        assert!(default_profile_path(&SHA[..63]).is_none());
    }

    #[test]
    fn profile_round_trips_and_learns() {
        let d = tmp("rt");
        let p = d.join("lora-tune").join(format!("{SHA}.json"));
        let mut prof = load_profile(&p, SHA, 16.0).unwrap();
        assert!(prof.trials.is_empty());
        let c = prof.next(Some(16), 0.05);
        // The 16B-and-up prior caps the rate at 5e-4 (the DeepSeek-Coder-V2-Lite measurement).
        assert!(c.lr > 0.0 && c.lr <= 5e-4 * 1.001, "{c:?}");
        // A run refused by the norm cap lowers the ceiling for the next run.
        prof.record(trial_of_run(
            c.lr, c.rank, c.alpha, 16, 2.8, 2.8, 0.09, 0.05, 1,
        ));
        assert_eq!(prof.trials[0].outcome, Outcome::NormTooLarge);
        save_profile(&p, &prof).unwrap();
        let back = load_profile(&p, SHA, 16.0).unwrap();
        assert_eq!(back.trials.len(), 1);
        assert!(
            back.lr_ceiling.is_some_and(|x| x < c.lr),
            "the refusal must lower the ceiling"
        );
        assert!(back.norm_per_lr_step.is_some());
        // Another base starts fresh.
        let other = "f".repeat(64);
        assert!(load_profile(&p, &other, 16.0).unwrap().trials.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o077,
                0,
                "profile must be owner-only"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_files_are_refused() {
        let d = tmp("bad");
        let p = d.join("p.json");
        std::fs::write(&p, "{\"v\":1,\"evil\":true}").unwrap();
        assert!(load_profile(&p, SHA, 1.0).is_err());
        std::fs::write(&p, vec![b' '; (MAX_PROFILE_BYTES + 1) as usize]).unwrap();
        assert!(load_profile(&p, SHA, 1.0).is_err());
        #[cfg(unix)]
        {
            let link = d.join("link.json");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(load_profile(&link, SHA, 1.0).is_err());
            assert!(save_profile(&link, &Profile::new(ModelKind::LlmLora, 1.0, SHA)).is_err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn diverged_runs_are_classified() {
        let t = trial_of_run(1e-3, 8, 16.0, 4, 2.0, f64::NAN, 0.0, 0.05, 1);
        assert_eq!(t.outcome, Outcome::Diverged);
        assert!(t.loss_after.is_finite());
        let t = trial_of_run(1e-4, 8, 16.0, 4, 2.0, 1.0, 0.01, 0.05, 1);
        assert_eq!(t.outcome, Outcome::Improved);
    }
}
