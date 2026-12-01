// =============================================================================
// File: crates/nexus-runtime/src/aggregate_job.rs
// Purpose: One shared path from "a base model plus some received `.nxu`
//          updates" to "one new signed `.nxu` that combines them" (roadmap
//          NT-04). The command line (`nexus-runtime update aggregate`) and the
//          runtime's aggregate job (`NativeWork::Aggregate`, started from the
//          desktop app's Workshop, owner request 2026-11-30) both call
//          `combine_updates`, so the two can never verify or sign differently.
// Inputs:  A base the caller trusts (`nxu::BaseView`: a single-file
//          `.safetensors` or a `.nexus` model), its family id, a list of `.nxu`
//          files (UNTRUSTED content), an optional own reference update, the
//          combination settings and the signing key.
// Outputs: The signed `.nxu` bytes (already re-verified) and a JSON report
//          (method, rank, re-factoring error, per-input contributions, refused
//          files with their reason code, the verified output).
// Security controls:
//   - Every input goes through the full `.nxu` verifier against the base
//     before it can count (signature, validity, body hash, shapes, norm cap;
//     NIST SI-7, CWE-345). Refused files are reported by reason code only,
//     never by content (CWE-209).
//   - Files are read with the size cap checked before reading and links
//     refused (`nxu::read_update_file`, CWE-400, CWE-59).
//   - Settings are allow-listed and range-checked (`AggregateSettings::validate`,
//     CWE-20); the robust combination bounds a minority's pull
//     (`aggregate.rs`).
//   - The output must pass the same verifier as its inputs before the caller
//     may write it (NIST SI-7).
// Dependencies: `nxu`, `aggregate`, `media_signing`, `native_io` (all in this
//          crate; no new dependency).
// =============================================================================

use std::path::{Path, PathBuf};

use crate::aggregate as agg;
use crate::nxu::{self, BaseView};

/// The combination settings shared by the command line and the job.
#[derive(Debug, Clone, PartialEq)]
pub struct AggregateSettings {
    /// `trimmed-mean`, `median` or `multi-krum`.
    pub method: String,
    /// Fraction trimmed from each end per coordinate (`trimmed-mean`; 0 to below 0.5).
    pub trim: f64,
    /// Bad updates Multi-Krum assumes (needs at least `2f + 3` updates).
    pub krum_f: usize,
    /// Rank of the output adapter (1-64).
    pub rank: usize,
    /// Fewest updates that must count (at least 3).
    pub min_updates: usize,
    /// Verifier cap of `||(alpha/r)·B·A|| / ||W||` for inputs and output; `None` keeps the verifier default.
    pub max_rel_norm: Option<f64>,
    /// Largest accepted input file in bytes.
    pub max_update_bytes: u64,
}

impl Default for AggregateSettings {
    fn default() -> Self {
        Self {
            method: "trimmed-mean".into(),
            trim: 0.2,
            krum_f: 1,
            rank: 8,
            min_updates: 3,
            max_rel_norm: None,
            max_update_bytes: nxu::DEFAULT_MAX_UPDATE_BYTES,
        }
    }
}

impl AggregateSettings {
    /// Checks every setting and returns the combination method.
    ///
    /// Security: the method is an allow-list and every number is range-checked before any file is read (CWE-20,
    /// CWE-400).
    pub fn validate(&self) -> Result<agg::Method, String> {
        if let Some(r) = self.max_rel_norm {
            if !(r.is_finite() && r > 0.0 && r <= 1.0) {
                return Err("--max-rel-norm must be above 0 and at most 1".into());
            }
        }
        if !(1..=64).contains(&self.rank) {
            return Err("the output rank must be between 1 and 64".into());
        }
        if !(3..=4096).contains(&self.min_updates) {
            return Err("at least 3 (and at most 4096) updates must count".into());
        }
        if self.krum_f > 4096 {
            return Err("--krum-f must be at most 4096".into());
        }
        if self.max_update_bytes == 0 || self.max_update_bytes > 4096 * 1024 * 1024 {
            return Err("the largest update must be 1 MiB to 4096 MiB".into());
        }
        // SECURITY: the method is an allow-list (CWE-20).
        match self.method.as_str() {
            "trimmed-mean" => {
                if !(self.trim.is_finite() && (0.0..0.5).contains(&self.trim)) {
                    return Err("--trim must be at least 0 and below 0.5".into());
                }
                Ok(agg::Method::TrimmedMean {
                    trim_milli: (self.trim * 1000.0).round() as u32,
                })
            }
            "median" => Ok(agg::Method::Median),
            "multi-krum" => Ok(agg::Method::MultiKrum { f: self.krum_f }),
            _ => Err("--method must be trimmed-mean, median or multi-krum".into()),
        }
    }

    /// The verifier policy for inputs and output.
    fn policy(&self) -> nxu::VerifyPolicy {
        let mut policy = nxu::VerifyPolicy::at(nxu::unix_now());
        policy.max_update_bytes = self.max_update_bytes;
        if let Some(r) = self.max_rel_norm {
            policy.max_rel_norm = r;
        }
        policy
    }
}

/// The `*.nxu` files directly in `folder`, sorted by name, at most `max_files`.
///
/// Security: only names ending in `.nxu`; links and other non-regular entries are kept in the list so that the
/// reader refuses them and the report names them (CWE-59, the person sees what was left out); the folder is not
/// walked (CWE-22); the count is capped (CWE-400).
pub fn inbox_files(folder: &Path, max_files: usize) -> Result<Vec<PathBuf>, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
        .map_err(|_| "the inbox folder could not be read".to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("nxu")))
        .collect();
    files.sort();
    if files.len() > max_files {
        return Err(format!("the inbox holds more than {max_files} .nxu files"));
    }
    Ok(files)
}

/// The signed result of [`combine_updates`].
pub struct Combined {
    /// The new `.nxu`, already verified against the base; the caller writes it.
    pub bytes: Vec<u8>,
    /// What happened (method, rank, contributions, refused files, the verified output).
    pub report: serde_json::Value,
}

/// Verifies every update in `files` against `base`, combines the ones that pass and signs the result.
///
/// * `base`: the trusted base; `arch`: its family id (required of every input, written to the output).
/// * `labels`: one display name per file (reported for refused files; the job passes the person's original names,
///   the command line the file names).
/// * `reference`: the node's own trusted update (FLTrust weighting), verified with the norm cap lifted.
///
/// Errors: a setting out of range, too few updates counting, an unusable reference, a signing failure, or an
/// output the verifier refuses. Refused inputs are not errors; they are listed in the report.
///
/// Security: see the file header (full verification first, robust combination, output re-verified).
pub fn combine_updates(
    base: &dyn BaseView,
    arch: &str,
    files: &[PathBuf],
    labels: &[String],
    reference: Option<&Path>,
    settings: &AggregateSettings,
    signing: &crate::media_signing::SigningKey,
) -> Result<Combined, String> {
    combine_updates_linked(
        base, arch, files, labels, reference, settings, signing, None,
    )
}

/// [`combine_updates`] with the signed `parent` of the result set (network rounds link each merged round to the
/// one before it, roadmap NT-05 / NT-08).
///
/// The result also carries a differential-privacy claim when every verified input has one: the largest input
/// epsilon and clip norm. Combining is post-processing, so each contributor's own guarantee still holds for its
/// data; the largest value is the weakest guarantee in the round (NT-06). One input without a claim gives a
/// result without one.
#[allow(clippy::too_many_arguments)]
pub fn combine_updates_linked(
    base: &dyn BaseView,
    arch: &str,
    files: &[PathBuf],
    labels: &[String],
    reference: Option<&Path>,
    settings: &AggregateSettings,
    signing: &crate::media_signing::SigningKey,
    parent: Option<String>,
) -> Result<Combined, String> {
    if let Some(p) = &parent {
        // SECURITY: a parent is a content address (64 lowercase hex); anything else is refused (CWE-20).
        if p.len() != 64
            || !p
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("the parent must be an update id (64 lowercase hex)".into());
        }
    }
    let method = settings.validate()?;
    // Per verified input: its signed DP claim (epsilon, clip), if any.
    let mut dp_claims: Vec<Option<(u64, u64)>> = Vec::new();
    let policy = settings.policy();
    let mut refused = Vec::new();
    let mut cands = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let name = labels.get(i).cloned().unwrap_or_else(|| {
            f.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        });
        // SECURITY: size cap before reading, links refused, then the full verifier against this base (CWE-400,
        // CWE-59, CWE-345).
        let res = nxu::read_update_file(f, policy.max_update_bytes)
            .and_then(|b| nxu::verified_factors(&b, base, &policy));
        match res {
            Ok((v, deltas)) if v.manifest.base.arch == arch => cands.push({
                dp_claims.push(
                    v.manifest
                        .stats
                        .dp_epsilon_milli
                        .filter(|_| v.manifest.stats.clip_norm_milli > 0)
                        .map(|e| (e, v.manifest.stats.clip_norm_milli)),
                );
                agg::Candidate {
                    update_id: v.update_id,
                    peer: v.manifest.peer,
                    issued_at: v.manifest.issued_at,
                    // Factors are never expanded on large targets (NT-14).
                    deltas: deltas
                        .into_iter()
                        .map(|(k, f)| (k, agg::TargetDelta::Factored(f)))
                        .collect(),
                }
            }),
            Ok(_) => refused.push(serde_json::json!({"file": name, "refusal": "wrong_arch"})),
            Err(r) => refused.push(serde_json::json!({"file": name, "refusal": r.code()})),
        }
    }
    let reference = match reference {
        None => None,
        Some(rp) => {
            let b =
                nxu::read_update_file(rp, policy.max_update_bytes).map_err(|e| e.to_string())?;
            // The node's own file: same verifier, but its norm may be larger.
            let mut rpol = policy.clone();
            rpol.max_rel_norm = 1.0;
            Some(
                nxu::verified_factors(&b, base, &rpol)
                    .map_err(|e| e.to_string())?
                    .1
                    .into_iter()
                    .map(|(k, f)| (k, agg::TargetDelta::Factored(f)))
                    .collect(),
            )
        }
    };
    let params = agg::Params {
        method,
        out_rank: settings.rank,
        min_updates: settings.min_updates,
        reference,
        ..agg::Params::default()
    };
    let dp = if !dp_claims.is_empty() && dp_claims.iter().all(Option::is_some) {
        dp_claims
            .iter()
            .flatten()
            .fold((0u64, 0u64), |(me, mc), &(e, c)| (me.max(e), mc.max(c)))
            .into()
    } else {
        None
    };
    let a = agg::aggregate(cands, &params)?;
    let tensors: Vec<nxu::AdapterTensor> = a
        .factors
        .iter()
        .flat_map(|(t, f)| {
            let stem = t.strip_suffix(".weight").unwrap_or(t);
            let (d_out, d_inp) = a.combined[t].shape();
            [
                nxu::AdapterTensor {
                    name: format!("{stem}.lora_A.weight"),
                    dtype: crate::native_io::Dt::F32,
                    shape: vec![a.rank, d_inp],
                    data: crate::native_io::encode(crate::native_io::Dt::F32, &f.a),
                },
                nxu::AdapterTensor {
                    name: format!("{stem}.lora_B.weight"),
                    dtype: crate::native_io::Dt::F32,
                    shape: vec![d_out, a.rank],
                    data: crate::native_io::encode(crate::native_io::Dt::F32, &f.b),
                },
            ]
        })
        .collect();
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: base.sha256().to_string(),
            arch: arch.to_string(),
            params: base.params().unwrap_or(0),
        },
        // Factors carry the scale themselves: alpha = rank gives (alpha/r) = 1.
        alpha_milli: a.rank as u64 * 1000,
        parent,
        // No training happened here, so rows and steps are zero; the DP claim is the weakest input's (see above).
        stats: nxu::Stats {
            rows: 0,
            steps: 0,
            dp_epsilon_milli: dp.map(|d| d.0),
            clip_norm_milli: dp.map(|d| d.1).unwrap_or(0),
        },
        issued_at: nxu::unix_now(),
        lifetime_s: 30 * 86_400,
    };
    let bytes = nxu::build_update(signing, &tensors, &req)?;
    // SECURITY: the result must pass the same verifier as its inputs (NIST SI-7).
    let verified = nxu::verify(&bytes, base, &policy).map_err(|e| e.to_string())?;
    let counted = a.contributions.iter().filter(|c| c.counted).count();
    let report = serde_json::json!({
        "method": a.method,
        "rank": a.rank,
        "refactor_rel_error": a.refactor_rel_error,
        "path": a.path,
        "inputs": files.len(),
        "counted": counted,
        "contributions": a.contributions,
        "skipped_targets": a.skipped_targets,
        "refused_files": refused,
        "update": verified,
    });
    Ok(Combined { bytes, report })
}
