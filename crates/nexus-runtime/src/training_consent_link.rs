// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/training_consent_link.rs
// Purpose: Links training and fine-tuning jobs on a person's voice or likeness
//          to the consent that authorised them, so that revoking the consent
//          also quarantines what those jobs trained (`UNX-SEC-18`,
//          `UNX-RUN-06`, `UNX-API-07`; bug ledger `RRB-018` residual).
//          `media_output_registry.rs` already does this for produced media
//          (text, speech, transcripts, images); this file does the same for
//          production jobs (`POST /v1/nexus/jobs/voice-finetune`,
//          `POST /v1/nexus/jobs/media-adapter`, `POST /v1/nexus/jobs/native`).
// Inputs:  A job id the job registry made (`job_` + hex) and the consent ids a
//          route already checked against the consent records.
// Outputs: `<models>/training-consent-links/<job_id>.json` (one durable link
//          per job); on revocation the job folder
//          `<models>/production-jobs/<job_id>/` moves to
//          `<models>/production-jobs/.quarantine/<job_id>/` and the link is
//          stamped with the date.
// Trust boundary: the consent id on the revoke route comes from a client. It is
//          only ever compared with stored strings; it never builds a path. The
//          job id comes from the registry and is checked again here.
// Security controls:
//   - UNX-SEC-18 / UNX-SR-25: a revoked consent stops its running jobs and
//     quarantines their folders (trained weights, checkpoints, result.json).
//     Copies already exported cannot be recalled; the revoke answer says so.
//   - CWE-22: the job id must be `job_` plus ASCII letters and digits (the
//     registry's own shape), so it cannot traverse; file names are fixed.
//   - CWE-59 / CWE-367: a link is written with `create_new` (fails when the
//     file exists), quarantine is a `rename` inside one parent folder (atomic
//     on one file system), and a symlinked job folder is never followed.
//   - CWE-400: at most `MAX_LINKS` links are read; a link file is at most
//     `MAX_LINK_BYTES`; a job names at most `MAX_CONSENTS_PER_JOB` consents.
//   - CWE-200 / UNX-SR-22: a link holds ids only, never a path, a name or
//     a sample of the person.
//   - The link on disk is the truth, not memory, so a restart between the
//     training run and the revocation cannot lose the link (NIST AU-10).
// Dependencies: `serde`, `serde_json` (workspace, already used everywhere).
// =============================================================================

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The folder (below the models folder) that holds the links.
pub const LINK_DIR: &str = "training-consent-links";
/// At most this many links are read (`CWE-400`).
pub const MAX_LINKS: usize = 10_000;
/// A link file is at most this large (`CWE-400`).
pub const MAX_LINK_BYTES: u64 = 16 * 1024;
/// A job names at most this many consents.
pub const MAX_CONSENTS_PER_JOB: usize = 16;

/// The durable link between one job and the consents it trained on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainingConsentLink {
    pub job_id: String,
    /// The route that started the job (`voice-finetune`, `media-adapter`, `native`).
    pub source: String,
    /// The consent ids, as checked by the route.
    pub consent_ids: Vec<String>,
    pub linked_utc: String,
    /// Empty while live; the revocation date once quarantined.
    #[serde(default)]
    pub quarantined_date: String,
    /// The consent whose revocation quarantined the job.
    #[serde(default)]
    pub quarantined_by: String,
}

/// True for an id the job registry makes (`job_` + ASCII letters/digits).
///
/// SECURITY: only this shape reaches the file system (`CWE-22`).
pub fn is_valid_job_id(id: &str) -> bool {
    id.len() > 4
        && id.len() <= 64
        && id.starts_with("job_")
        && id[4..].bytes().all(|b| b.is_ascii_alphanumeric())
}

/// True for a consent id shape the consent store accepts (`consent-` + safe characters).
fn is_valid_consent_id(id: &str) -> bool {
    id.len() >= 16
        && id.len() <= 80
        && id.starts_with("consent-")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn link_root(models_dir: &Path) -> PathBuf {
    models_dir.join(LINK_DIR)
}

fn jobs_root(models_dir: &Path) -> PathBuf {
    models_dir.join("production-jobs")
}

/// The quarantine folder of production jobs.
pub fn quarantine_root(models_dir: &Path) -> PathBuf {
    jobs_root(models_dir).join(".quarantine")
}

fn utc_now() -> String {
    nexus_detect::record::utc_timestamp(std::time::SystemTime::now())
}

/// Writes the link of one job. Called by the route right after the job record
/// is created and before the job runs, so no output can exist unlinked.
///
/// Errors (fixed strings, no caller input echoed): `invalid-job-id`,
/// `no-consent`, `too-many-consents`, `invalid-consent-id`,
/// `link-folder-unavailable`, `link-exists`, `link-write-failed`.
///
/// SECURITY: `create_new` refuses to overwrite a link, so a second call cannot
/// silently drop a consent from a job (`CWE-367`).
pub fn link_job(
    models_dir: &Path,
    job_id: &str,
    source: &str,
    consent_ids: &[String],
) -> Result<TrainingConsentLink, String> {
    if !is_valid_job_id(job_id) {
        return Err("invalid-job-id".into());
    }
    if consent_ids.is_empty() {
        return Err("no-consent".into());
    }
    if consent_ids.len() > MAX_CONSENTS_PER_JOB {
        return Err("too-many-consents".into());
    }
    if !consent_ids.iter().all(|c| is_valid_consent_id(c)) {
        return Err("invalid-consent-id".into());
    }
    let mut ids: Vec<String> = consent_ids.to_vec();
    ids.sort();
    ids.dedup();
    let link = TrainingConsentLink {
        job_id: job_id.to_string(),
        source: source.to_string(),
        consent_ids: ids,
        linked_utc: utc_now(),
        quarantined_date: String::new(),
        quarantined_by: String::new(),
    };
    let root = link_root(models_dir);
    fs::create_dir_all(&root).map_err(|_| "link-folder-unavailable".to_string())?;
    let bytes = serde_json::to_vec_pretty(&link).map_err(|_| "link-write-failed".to_string())?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(format!("{job_id}.json")))
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "link-exists".to_string()
            } else {
                "link-write-failed".to_string()
            }
        })?;
    f.write_all(&bytes)
        .map_err(|_| "link-write-failed".to_string())?;
    Ok(link)
}

fn read_link(path: &Path) -> Option<TrainingConsentLink> {
    // SECURITY: a symlinked or oversized link file is ignored (CWE-59, CWE-400).
    let md = fs::symlink_metadata(path).ok()?;
    if !md.is_file() || md.len() > MAX_LINK_BYTES {
        return None;
    }
    let link: TrainingConsentLink = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    // The file name and the content must agree, so a planted file cannot point
    // a revocation at another job's folder.
    let stem = path.file_stem()?.to_str()?;
    (is_valid_job_id(&link.job_id) && link.job_id == stem).then_some(link)
}

/// Every link on disk (at most `MAX_LINKS`), sorted by job id.
pub fn list_links(models_dir: &Path) -> Vec<TrainingConsentLink> {
    let Ok(rd) = fs::read_dir(link_root(models_dir)) else {
        return Vec::new();
    };
    let mut out: Vec<TrainingConsentLink> = rd
        .flatten()
        .take(MAX_LINKS)
        .filter_map(|e| read_link(&e.path()))
        .collect();
    out.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    out
}

/// The link of one job, if any.
pub fn link_of(models_dir: &Path, job_id: &str) -> Option<TrainingConsentLink> {
    if !is_valid_job_id(job_id) {
        return None;
    }
    read_link(&link_root(models_dir).join(format!("{job_id}.json")))
}

/// True when the job's outputs were quarantined by a revocation.
pub fn is_quarantined(models_dir: &Path, job_id: &str) -> bool {
    link_of(models_dir, job_id)
        .map(|l| !l.quarantined_date.is_empty())
        .unwrap_or(false)
}

/// The live (not yet quarantined) jobs linked to `consent_id`.
pub fn live_jobs_for_consent(models_dir: &Path, consent_id: &str) -> Vec<String> {
    list_links(models_dir)
        .into_iter()
        .filter(|l| l.quarantined_date.is_empty() && l.consent_ids.iter().any(|c| c == consent_id))
        .map(|l| l.job_id)
        .collect()
}

/// Moves the folder of every live job linked to `consent_id` into the
/// quarantine folder and stamps its link. A job whose folder does not exist
/// (refused, cancelled, or not yet started) is stamped too, so a later output
/// cannot appear unquarantined. Returns the job ids that were stamped, and
/// how many of them had a folder that moved. Idempotent.
///
/// The caller stops running jobs first (`JobRegistry::request_cancel`).
///
/// SECURITY: the consent id is compared, never used in a path; the job id was
/// re-validated by `read_link`; the move is a rename inside one parent folder;
/// a symlink in place of a job folder is not followed (`CWE-59`).
pub fn quarantine_for_consent(
    models_dir: &Path,
    consent_id: &str,
    date: &str,
) -> Result<(Vec<String>, usize), String> {
    let mut stamped = Vec::new();
    let mut moved = 0usize;
    for mut link in list_links(models_dir) {
        if !link.quarantined_date.is_empty() || !link.consent_ids.iter().any(|c| c == consent_id) {
            continue;
        }
        let from = jobs_root(models_dir).join(&link.job_id);
        match fs::symlink_metadata(&from) {
            Ok(md) if md.is_dir() => {
                let q = quarantine_root(models_dir);
                fs::create_dir_all(&q).map_err(|_| "quarantine-folder-unavailable".to_string())?;
                fs::rename(&from, q.join(&link.job_id))
                    .map_err(|_| "quarantine-move-failed".to_string())?;
                moved += 1;
            }
            // SECURITY: something other than a real folder sits where the job
            // folder should be; remove the entry itself, never its target.
            Ok(_) => {
                let _ = fs::remove_file(&from);
            }
            Err(_) => {}
        }
        link.quarantined_date = date.to_string();
        link.quarantined_by = consent_id.to_string();
        let bytes =
            serde_json::to_vec_pretty(&link).map_err(|_| "link-write-failed".to_string())?;
        // Rewrite through a temporary file and a rename, so a crash cannot
        // leave a half-written link (which `read_link` would ignore).
        let root = link_root(models_dir);
        let tmp = root.join(format!(".{}.tmp", link.job_id));
        fs::write(&tmp, bytes).map_err(|_| "link-write-failed".to_string())?;
        fs::rename(&tmp, root.join(format!("{}.json", link.job_id)))
            .map_err(|_| "link-write-failed".to_string())?;
        stamped.push(link.job_id);
    }
    Ok((stamped, moved))
}

/// The folder a quarantined job's files now live in (for the operator; never
/// served to a client).
pub fn quarantined_job_folder(models_dir: &Path, job_id: &str) -> Option<PathBuf> {
    is_valid_job_id(job_id).then(|| quarantine_root(models_dir).join(job_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_tclink_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const C1: &str = "consent-11111111111111111111111111111111";
    const C2: &str = "consent-22222222222222222222222222222222";

    #[test]
    fn a_revocation_moves_only_the_linked_job_folders() {
        let d = dir("move");
        for (job, c) in [("job_aaa", C1), ("job_bbb", C2), ("job_ccc", C1)] {
            let f = jobs_root(&d).join(job);
            fs::create_dir_all(&f).unwrap();
            fs::write(f.join("weights.safetensors"), b"w").unwrap();
            link_job(&d, job, "native", &[c.to_string()]).unwrap();
        }
        let (stamped, moved) = quarantine_for_consent(&d, C1, "2026-11-29").unwrap();
        assert_eq!(stamped, vec!["job_aaa".to_string(), "job_ccc".to_string()]);
        assert_eq!(moved, 2);
        assert!(!jobs_root(&d).join("job_aaa").exists());
        assert!(quarantine_root(&d)
            .join("job_aaa/weights.safetensors")
            .exists());
        assert!(jobs_root(&d).join("job_bbb/weights.safetensors").exists());
        assert!(is_quarantined(&d, "job_ccc"));
        assert!(!is_quarantined(&d, "job_bbb"));
        // Idempotent: nothing more to do for the same consent.
        assert_eq!(
            quarantine_for_consent(&d, C1, "2026-11-30")
                .unwrap()
                .0
                .len(),
            0
        );
        assert_eq!(
            link_of(&d, "job_aaa").unwrap().quarantined_date,
            "2026-11-29"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_job_without_a_folder_is_stamped_so_a_late_output_stays_quarantined() {
        let d = dir("nofolder");
        link_job(&d, "job_q1", "voice-finetune", &[C1.to_string()]).unwrap();
        let (stamped, moved) = quarantine_for_consent(&d, C1, "2026-11-29").unwrap();
        assert_eq!((stamped.len(), moved), (1, 0));
        assert!(is_quarantined(&d, "job_q1"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_ids_and_planted_links_are_refused() {
        let d = dir("hostile");
        for bad in ["../etc", "job_../x", "job_", "jobx", "job_a/b"] {
            assert_eq!(
                link_job(&d, bad, "native", &[C1.to_string()]).unwrap_err(),
                "invalid-job-id"
            );
        }
        assert_eq!(
            link_job(&d, "job_ok", "native", &[]).unwrap_err(),
            "no-consent"
        );
        assert_eq!(
            link_job(
                &d,
                "job_ok",
                "native",
                &["consent-../../x0000000".to_string()]
            )
            .unwrap_err(),
            "invalid-consent-id"
        );
        link_job(&d, "job_ok", "native", &[C1.to_string()]).unwrap();
        // A second link for the same job cannot replace the first.
        assert_eq!(
            link_job(&d, "job_ok", "native", &[C2.to_string()]).unwrap_err(),
            "link-exists"
        );
        // A planted link whose content names another job is ignored.
        let planted = TrainingConsentLink {
            job_id: "job_victim".into(),
            source: "native".into(),
            consent_ids: vec![C1.into()],
            linked_utc: String::new(),
            quarantined_date: String::new(),
            quarantined_by: String::new(),
        };
        fs::write(
            link_root(&d).join("job_other.json"),
            serde_json::to_vec(&planted).unwrap(),
        )
        .unwrap();
        assert_eq!(live_jobs_for_consent(&d, C1), vec!["job_ok".to_string()]);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_in_place_of_a_job_folder_is_not_followed() {
        let d = dir("symlink");
        let outside = d.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"k").unwrap();
        fs::create_dir_all(jobs_root(&d)).unwrap();
        std::os::unix::fs::symlink(&outside, jobs_root(&d).join("job_link")).unwrap();
        link_job(&d, "job_link", "native", &[C1.to_string()]).unwrap();
        let (_, moved) = quarantine_for_consent(&d, C1, "2026-11-29").unwrap();
        assert_eq!(moved, 0);
        assert!(outside.join("keep.txt").exists(), "the target is untouched");
        assert!(
            !jobs_root(&d).join("job_link").exists(),
            "the link entry is gone"
        );
        let _ = fs::remove_dir_all(&d);
    }
}
