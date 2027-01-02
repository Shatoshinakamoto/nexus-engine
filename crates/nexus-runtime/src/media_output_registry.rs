// =============================================================================
// File: crates/nexus-runtime/src/media_output_registry.rs
// Purpose: Stores every produced output (text, speech, transcript, image) with
//          its provenance mark and a durable record, and quarantines the
//          outputs of a consent when that consent is revoked (real-run finding
//          W5-F3, `UNX-SEC-18`).
// Inputs:  Produced bytes plus the facts of the run (model, backend, consent id).
// Outputs: `<models>/produced-outputs/<out_id>/{output.<ext>, output.<ext>.provenance.json,
//          record.json}`; on revocation the folder moves to
//          `<models>/produced-outputs/.quarantine/<out_id>/`.
// Trust boundary: the output id arrives from a client on the read route; the
//          consent id arrives from a client on the revoke route. Both are
//          validated before they reach the file system.
// Security controls:
//   - UNX-SEC-18 / UNX-SR-25: revocation quarantines local outputs. Copies a
//     person already exported cannot be recalled; the revoke answer says so.
//   - CWE-22: the output id is `out_` plus 16 lower-case hex digits and nothing
//     else; the file name is fixed by the media kind, never taken from a client.
//   - CWE-59 / CWE-367: folders are created with `create_dir` (fails when the
//     name exists), files are written once, quarantine is a `rename` inside the
//     same parent folder (atomic on one file system).
//   - CWE-400: at most `MAX_OUTPUTS` records are listed; one output is at most
//     `MAX_OUTPUT_BYTES`.
//   - CWE-200: the record holds ids and digests, never the prompt or the audio
//     of a person (`UNX-SR-22`).
//   - The record on disk is the truth, not memory, so a restart cannot lose the
//     link between a consent and its outputs.
// Dependencies: `serde`, `serde_json`, `getrandom` (workspace) for the id.
// =============================================================================

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::media_provenance::sha256_hex;

/// The folder (below the models folder) that holds produced outputs.
pub const OUTPUT_DIR: &str = "produced-outputs";
/// One output is at most this large.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// The list route returns at most this many records.
pub const MAX_OUTPUTS: usize = 1000;

/// The durable record of one output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputRecord {
    pub id: String,
    /// `text`, `speech`, `transcript`, `image`.
    pub media: String,
    /// The file name inside the output folder.
    pub file_name: String,
    /// SHA-256 of the stored (marked) file.
    pub output_sha256: String,
    pub model: String,
    pub backend: String,
    pub created_utc: String,
    /// The consent that authorised the run, when one was needed.
    pub consent_id: Option<String>,
    /// `marked` or `disabled-by-user-rule`.
    pub provenance: String,
    /// True when the mark is inside the file.
    pub mark_embedded: bool,
    /// Empty while live; the revocation date once quarantined.
    pub quarantined_date: String,
    /// True when the mark carries this installation's Ed25519 signature.
    #[serde(default)]
    pub signed: bool,
    /// True when the file also carries an embedded, signed C2PA manifest (UNX-SEC-08, opt-in
    /// `c2pa` build feature). Older records load as false.
    #[serde(default)]
    pub c2pa: bool,
}

/// What a caller hands over to be stored.
pub struct StoreArgs<'a> {
    pub media: &'a str,
    /// File extension without the dot: `txt`, `wav`, `png`.
    pub ext: &'a str,
    pub payload: Vec<u8>,
    pub model: &'a str,
    pub model_sha256: &'a str,
    pub backend: &'a str,
    pub consent_id: Option<&'a str>,
    /// The state of the `ms-synthetic-provenance-mark` rule.
    pub provenance_on: bool,
}

/// True for `out_` plus 16 lower-case hex digits.
pub fn is_valid_output_id(id: &str) -> bool {
    id.len() == 20
        && id.starts_with("out_")
        && id[4..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn new_output_id() -> Result<String, String> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(|_| "random-source-unavailable".to_string())?;
    Ok(format!("out_{}", hex::encode(b)))
}

fn root(models_dir: &Path) -> PathBuf {
    models_dir.join(OUTPUT_DIR)
}

fn now_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::security_events::unix_to_rfc3339(secs)
}

/// Marks, writes and records one output. Returns the record.
///
/// SECURITY: the payload is size-bounded, the folder name is generated here,
/// the file name is fixed by `ext` (checked against an allow-list), and
/// nothing is written when the mark step refuses the payload.
pub fn store_output(models_dir: &Path, a: StoreArgs<'_>) -> Result<OutputRecord, String> {
    if a.payload.is_empty() || a.payload.len() > MAX_OUTPUT_BYTES {
        return Err("output-size-invalid".into());
    }
    if !matches!(a.ext, "txt" | "wav" | "png" | "gif") {
        return Err("output-extension-not-allowed".into());
    }
    let created = now_utc();
    let (bytes, sidecar, embedded, signed, c2pa) = if a.provenance_on {
        // SECURITY: the mark is signed when the installation key can be used; a key that cannot be
        // loaded leaves the mark unsigned (reported as `unsigned`), it never blocks the output.
        let signer = crate::media_signing::SigningKey::load_or_create(models_dir).ok();
        let m = crate::media_provenance::mark_output_signed(
            &a.payload,
            a.media,
            a.model,
            a.model_sha256,
            a.backend,
            &created,
            signer.as_ref(),
        )
        .map_err(|e| e.to_string())?;
        let signed = m.mark.signature.is_some();
        // UNX-SEC-08: with the opt-in `c2pa` build, the marked file also gets a signed C2PA
        // manifest. It goes in AFTER the NEXUS mark so its hard binding covers the final
        // bytes; the sidecar is then re-bound to those bytes.
        // SECURITY: fail closed - a build that promises Content Credentials never stores an
        // output without them (the request answers the fixed refusal instead).
        match crate::c2pa_manifest::mime_for_ext(a.ext).filter(|_| crate::c2pa_manifest::enabled())
        {
            Some(mime) => {
                let info = crate::c2pa_manifest::GenerationInfo {
                    media: a.media,
                    model: a.model,
                    model_sha256: a.model_sha256,
                    backend: a.backend,
                    created_utc: &created,
                    payload_sha256: &m.mark.payload_sha256,
                };
                let with = crate::c2pa_manifest::embed(models_dir, &m.bytes, mime, &info)
                    .map_err(str::to_string)?;
                let sc = crate::media_provenance::sidecar_json(&m.mark, m.embedded, &with, true)
                    .map_err(str::to_string)?;
                (with, Some(sc), m.embedded, signed, true)
            }
            None => (m.bytes, Some(m.sidecar), m.embedded, signed, false),
        }
    } else {
        (a.payload, None, false, false, false)
    };
    let id = new_output_id()?;
    let parent = root(models_dir);
    fs::create_dir_all(&parent).map_err(|_| "output-folder-unavailable".to_string())?;
    let dir = parent.join(&id);
    // `create_dir` fails when the folder exists: no overwrite of another output.
    fs::create_dir(&dir).map_err(|_| "output-folder-exists".to_string())?;
    let file_name = format!("output.{}", a.ext);
    let write = || -> std::io::Result<()> {
        fs::write(dir.join(&file_name), &bytes)?;
        if let Some(s) = &sidecar {
            fs::write(dir.join(format!("{file_name}.provenance.json")), s)?;
        }
        Ok(())
    };
    if write().is_err() {
        let _ = fs::remove_dir_all(&dir);
        return Err("output-write-failed".into());
    }
    let record = OutputRecord {
        id,
        media: a.media.into(),
        file_name,
        output_sha256: sha256_hex(&bytes),
        model: a.model.into(),
        backend: a.backend.into(),
        created_utc: created,
        consent_id: a.consent_id.map(str::to_string),
        provenance: if a.provenance_on {
            "marked".into()
        } else {
            "disabled-by-user-rule".into()
        },
        mark_embedded: embedded,
        quarantined_date: String::new(),
        signed,
        c2pa,
    };
    let json =
        serde_json::to_vec_pretty(&record).map_err(|_| "record-serialise-failed".to_string())?;
    if fs::write(dir.join("record.json"), json).is_err() {
        let _ = fs::remove_dir_all(&dir);
        return Err("record-write-failed".into());
    }
    Ok(record)
}

fn read_record(dir: &Path) -> Option<OutputRecord> {
    let b = fs::read(dir.join("record.json")).ok()?;
    serde_json::from_slice(&b).ok()
}

/// Lists live (not quarantined) outputs, newest id order is not promised.
pub fn list_outputs(models_dir: &Path) -> Vec<OutputRecord> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root(models_dir)) else {
        return out;
    };
    for e in rd.flatten().take(MAX_OUTPUTS * 2) {
        let name = e.file_name().to_string_lossy().to_string();
        if !is_valid_output_id(&name) {
            continue;
        }
        if let Some(r) = read_record(&e.path()) {
            out.push(r);
            if out.len() >= MAX_OUTPUTS {
                break;
            }
        }
    }
    out.sort_by(|a, b| a.created_utc.cmp(&b.created_utc).then(a.id.cmp(&b.id)));
    out
}

/// Lists the quarantined outputs.
pub fn list_quarantined(models_dir: &Path) -> Vec<OutputRecord> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root(models_dir).join(".quarantine")) else {
        return out;
    };
    for e in rd.flatten().take(MAX_OUTPUTS) {
        if let Some(r) = read_record(&e.path()) {
            out.push(r);
        }
    }
    out
}

/// Reads one live output (record and bytes). A quarantined or unknown id is refused.
pub fn read_output(models_dir: &Path, id: &str) -> Result<(OutputRecord, Vec<u8>), String> {
    if !is_valid_output_id(id) {
        return Err("output-id-invalid".into());
    }
    let dir = root(models_dir).join(id);
    let record = read_record(&dir).ok_or_else(|| {
        if root(models_dir).join(".quarantine").join(id).exists() {
            "output-quarantined".to_string()
        } else {
            "output-not-found".to_string()
        }
    })?;
    let bytes =
        fs::read(dir.join(&record.file_name)).map_err(|_| "output-file-missing".to_string())?;
    // SECURITY: the stored file must still match its record (NIST SI-7).
    if sha256_hex(&bytes) != record.output_sha256 {
        return Err("output-digest-mismatch".into());
    }
    Ok((record, bytes))
}

/// The sidecar text of one live output (`output.<ext>.provenance.json`), when it has one.
pub fn read_sidecar(models_dir: &Path, id: &str) -> Option<String> {
    if !is_valid_output_id(id) {
        return None;
    }
    let dir = root(models_dir).join(id);
    let record = read_record(&dir)?;
    fs::read_to_string(dir.join(format!("{}.provenance.json", record.file_name))).ok()
}

/// Moves every live output of one consent to the quarantine folder and stamps
/// the date. Returns the quarantined records. Idempotent: outputs already
/// quarantined are not listed again.
///
/// SECURITY: `consent_id` is compared as a string against stored records; it is
/// never used to build a path. The move is a rename inside one parent folder.
pub fn quarantine_for_consent(
    models_dir: &Path,
    consent_id: &str,
    date: &str,
) -> Result<Vec<OutputRecord>, String> {
    let qdir = root(models_dir).join(".quarantine");
    let mut moved = Vec::new();
    for r in list_outputs(models_dir) {
        if r.consent_id.as_deref() != Some(consent_id) {
            continue;
        }
        fs::create_dir_all(&qdir).map_err(|_| "quarantine-folder-unavailable".to_string())?;
        let from = root(models_dir).join(&r.id);
        let to = qdir.join(&r.id);
        fs::rename(&from, &to).map_err(|_| "quarantine-move-failed".to_string())?;
        let mut stamped = r.clone();
        stamped.quarantined_date = date.to_string();
        let json = serde_json::to_vec_pretty(&stamped)
            .map_err(|_| "record-serialise-failed".to_string())?;
        fs::write(to.join("record.json"), json).map_err(|_| "record-write-failed".to_string())?;
        moved.push(stamped);
    }
    Ok(moved)
}

/// Deletes one live output (its file, sidecar and record) for good. Returns the record of what was deleted.
///
/// Used by the desktop Gallery (`UIX-15`) after the person confirmed in the shell's native dialog.
///
/// SECURITY: the id is checked before it becomes a path (CWE-22); a folder that is a link is refused, so the delete
/// cannot leave the outputs folder (CWE-59); a quarantined output is never deleted here, because it is the evidence of a
/// revoked consent (`UNX-SEC-18`, NIST AU-9).
pub fn remove_output(models_dir: &Path, id: &str) -> Result<OutputRecord, String> {
    if !is_valid_output_id(id) {
        return Err("output-id-invalid".into());
    }
    let dir = root(models_dir).join(id);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err("output-folder-not-plain".into()),
        Err(_) if root(models_dir).join(".quarantine").join(id).exists() => {
            return Err("output-quarantined".into())
        }
        Err(_) => return Err("output-not-found".into()),
    }
    let record = read_record(&dir).ok_or_else(|| "output-not-found".to_string())?;
    fs::remove_dir_all(&dir).map_err(|_| "output-delete-failed".to_string())?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_outreg_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn store(d: &Path, consent: Option<&str>, on: bool, text: &str) -> OutputRecord {
        store_output(
            d,
            StoreArgs {
                media: "text",
                ext: "txt",
                payload: text.as_bytes().to_vec(),
                model: "m",
                model_sha256: "",
                backend: "b",
                consent_id: consent,
                provenance_on: on,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_stored_output_has_a_record_a_sidecar_and_reads_back() {
        let d = dir("store");
        let r = store(&d, None, true, "hello");
        assert!(is_valid_output_id(&r.id));
        assert_eq!(r.provenance, "marked");
        let (rec, bytes) = read_output(&d, &r.id).unwrap();
        assert_eq!(rec, r);
        assert_eq!(bytes, b"hello");
        let side = fs::read_to_string(
            d.join(OUTPUT_DIR)
                .join(&r.id)
                .join("output.txt.provenance.json"),
        )
        .unwrap();
        assert!(side.contains("ai_generated"));
        assert_eq!(list_outputs(&d).len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn with_the_provenance_rule_off_the_record_says_so_and_no_sidecar_is_written() {
        let d = dir("off");
        let r = store(&d, None, false, "plain");
        assert_eq!(r.provenance, "disabled-by-user-rule");
        assert!(!d
            .join(OUTPUT_DIR)
            .join(&r.id)
            .join("output.txt.provenance.json")
            .exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn revoking_a_consent_quarantines_exactly_its_outputs() {
        let d = dir("quar");
        let a1 = store(&d, Some("consent-a"), true, "one");
        let a2 = store(&d, Some("consent-a"), true, "two");
        let b1 = store(&d, Some("consent-b"), true, "three");
        let free = store(&d, None, true, "four");
        let moved = quarantine_for_consent(&d, "consent-a", "2026-11-28").unwrap();
        assert_eq!(moved.len(), 2);
        assert!(moved.iter().all(|r| r.quarantined_date == "2026-11-28"));
        // The quarantined outputs cannot be read; the others still can.
        assert_eq!(read_output(&d, &a1.id).unwrap_err(), "output-quarantined");
        assert_eq!(read_output(&d, &a2.id).unwrap_err(), "output-quarantined");
        assert!(read_output(&d, &b1.id).is_ok());
        assert!(read_output(&d, &free.id).is_ok());
        assert_eq!(list_outputs(&d).len(), 2);
        assert_eq!(list_quarantined(&d).len(), 2);
        // Idempotent: a second revocation finds nothing more to move.
        assert!(quarantine_for_consent(&d, "consent-a", "2026-11-29")
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_ids_and_payloads_are_refused() {
        let d = dir("host");
        for bad in [
            "../etc/passwd",
            "out_../../x",
            "out_ZZZZZZZZZZZZZZZZ",
            "out_0123456789abcde",
            "",
        ] {
            assert!(read_output(&d, bad).is_err(), "{bad}");
        }
        let args = |p: Vec<u8>, ext| StoreArgs {
            media: "text",
            ext,
            payload: p,
            model: "m",
            model_sha256: "",
            backend: "b",
            consent_id: None,
            provenance_on: true,
        };
        assert!(store_output(&d, args(vec![], "txt")).is_err());
        assert!(store_output(&d, args(b"x".to_vec(), "exe")).is_err());
        assert!(store_output(&d, args(vec![0xFF, 0x00], "txt")).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_tampered_stored_file_is_detected_on_read() {
        let d = dir("tamper");
        let r = store(&d, None, true, "original");
        fs::write(
            d.join(OUTPUT_DIR).join(&r.id).join("output.txt"),
            b"changed",
        )
        .unwrap();
        assert_eq!(
            read_output(&d, &r.id).unwrap_err(),
            "output-digest-mismatch"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_deletes_one_live_output_and_refuses_everything_else() {
        let d = dir("remove");
        let put = |text: &str, consent: Option<&str>| {
            store_output(
                &d,
                StoreArgs {
                    media: "text",
                    ext: "txt",
                    payload: text.as_bytes().to_vec(),
                    model: "m",
                    model_sha256: "",
                    backend: "test",
                    consent_id: consent,
                    provenance_on: false,
                },
            )
            .unwrap()
        };
        let (a, b, q) = (put("a", None), put("b", None), put("q", Some("consent-x")));
        quarantine_for_consent(&d, "consent-x", "2026-12-26").unwrap();
        assert_eq!(remove_output(&d, &a.id).unwrap().id, a.id);
        assert_eq!(remove_output(&d, &a.id).unwrap_err(), "output-not-found");
        // SECURITY: the evidence of a revoked consent stays; path-like ids never reach the file system.
        assert_eq!(remove_output(&d, &q.id).unwrap_err(), "output-quarantined");
        for bad in [
            "",
            "..",
            "out_../../etc",
            ".quarantine",
            "out_ABCDEF0123456789",
        ] {
            assert_eq!(remove_output(&d, bad).unwrap_err(), "output-id-invalid");
        }
        #[cfg(unix)]
        {
            let link = d.join(OUTPUT_DIR).join("out_0123456789abcdef");
            std::os::unix::fs::symlink(d.join(OUTPUT_DIR).join(&b.id), &link).unwrap();
            assert_eq!(
                remove_output(&d, "out_0123456789abcdef").unwrap_err(),
                "output-folder-not-plain"
            );
            // The refused link is still there and would be listed as a second copy of `b`.
            fs::remove_file(&link).unwrap();
        }
        assert_eq!(list_outputs(&d).iter().filter(|r| r.id == b.id).count(), 1);
        let _ = fs::remove_dir_all(&d);
    }
}
