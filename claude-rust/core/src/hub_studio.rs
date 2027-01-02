//! File: claude-rust/core/src/hub_studio.rs
//!
//! Purpose: the models that the Studio page needs, offered for download inside the app (roadmap UIX-25): fast and
//! detailed pictures, the picture safety check, the preview, changing a picture, music, two voices, understanding speech and text from a picture. The runtime looks
//! for each one in a fixed folder below its models folder, so these downloads go there and not into the model library.
//! Inputs: the embedded list (built by scripts/research/uix25_studio_models_build.py from reviewed pins); the runtime's
//! models folder.
//! Outputs: entries for the window (what it is for, size, licence, whether it is there); download jobs.
//! Security:
//!  - The list is compiled in and its SHA-256 is pinned below; another list is refused as a whole (NIST SI-7, CWE-494).
//!  - Every entry pins a commit and a SHA-256 for every file, small ones too, so nothing can be swapped later (CWE-494).
//!  - Folders and file names pass the same check as Hub answers and stay below the models folder (CWE-22).
//!  - A licence that asks something of the person is said in plain words and must be accepted in the window before the
//!    native question comes (UNX-LEG: such weights are installed by the person, never shipped).
//!
//! Dependencies: sha2, serde_json, crate::hub, crate::hub_downloads, crate::model_sources.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::hub::{check_repo_path, check_revision, RepoId};
use crate::hub_downloads::JobFile;
use crate::model_sources::{check_remote, SourceId};

/// The list shipped with the app.
pub const STUDIO_MODELS: &str = include_str!("../model-shelf/studio-models.json");
/// SHA-256 of [`STUDIO_MODELS`], printed by the build script. Change both together, after review.
pub const STUDIO_MODELS_SHA256: &str = "d7061d7398dc859e36974333d3a04d6858f59fab21474feb5aa8b2ed66ad7b59";

/// Files of one entry that come from one place.
#[derive(Clone, Debug)]
pub struct StudioPart {
    pub source: SourceId,
    pub repo: RepoId,
    pub revision: String,
    pub files: Vec<JobFile>,
}

/// One checked entry.
#[derive(Clone, Debug)]
pub struct StudioModel {
    pub id: String,
    /// Folder below the runtime's models folder.
    pub folder: String,
    pub group: String,
    pub title: String,
    pub why: String,
    pub license: String,
    /// What the licence asks, in plain words; None when it asks nothing of the person who runs the model.
    pub terms: Option<String>,
    pub parts: Vec<StudioPart>,
}

fn text(v: &Value, k: &str, max: usize) -> Option<String> {
    let s = v.get(k)?.as_str()?;
    (!s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)).then(|| s.to_string())
}

fn file(source: SourceId, f: &Value) -> Option<JobFile> {
    let sha = f.get("sha256")?.as_str()?;
    (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(())?;
    Some(JobFile {
        path: check_repo_path(f.get("path")?.as_str()?)?,
        size: f.get("size")?.as_u64()?,
        sha256: Some(sha.to_string()),
        done_sha256: None,
        remote: check_remote(source, f.get("remote").and_then(Value::as_str))?,
    })
}

fn part(p: &Value) -> Option<StudioPart> {
    let source = SourceId::parse(p.get("source")?.as_str()?)?;
    let files = p.get("files")?.as_array()?.iter().map(|f| file(source, f)).collect::<Option<Vec<_>>>()?;
    (!files.is_empty() && files.len() <= 64).then_some(())?;
    Some(StudioPart {
        source,
        repo: RepoId::parse(p.get("repo")?.as_str()?)?,
        revision: check_revision(p.get("revision")?.as_str()?)?,
        files,
    })
}

fn entry(e: &Value) -> Option<StudioModel> {
    let parts = e.get("parts")?.as_array()?.iter().map(part).collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then_some(())?;
    Some(StudioModel {
        id: text(e, "id", 64)?,
        folder: check_repo_path(e.get("folder")?.as_str()?)?,
        group: text(e, "group", 32)?,
        title: text(e, "title", 64)?,
        why: text(e, "why", 300)?,
        license: text(e, "license", 64)?,
        terms: match e.get("terms")? {
            Value::Null => None,
            _ => Some(text(e, "terms", 400)?),
        },
        parts,
    })
}

/// Parses and checks a list. `digest` must equal the SHA-256 of `raw`.
/// @returns the entries, or Err when the digest or any entry is wrong (the whole list is refused, fail closed).
pub fn parse_studio(raw: &str, digest: &str) -> Result<Vec<StudioModel>, String> {
    // SECURITY: pinned digest first; nothing is parsed from a list that is not the reviewed one (NIST SI-7).
    let got: String = Sha256::digest(raw.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    if got != digest {
        return Err("The list of Studio models does not match its pinned SHA-256.".into());
    }
    let v: Value = serde_json::from_str(raw).map_err(|_| "The list of Studio models is not valid JSON.".to_string())?;
    v.get("entries")
        .and_then(Value::as_array)
        .and_then(|l| l.iter().map(entry).collect::<Option<Vec<_>>>())
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "The list of Studio models is malformed.".into())
}

/// The app's own list.
pub fn studio_models() -> Result<Vec<StudioModel>, String> {
    parse_studio(STUDIO_MODELS, STUDIO_MODELS_SHA256)
}

/// The folder the desktop's runtime reads its models from: the first model folder of the settings, else `<data>/models`.
/// Follows crate::launch, which passes the same folder as `--models-dir`.
pub fn runtime_models_dir(roots: &[String], data: &Path) -> PathBuf {
    roots.first().map_or_else(|| data.join("models"), PathBuf::from)
}

impl StudioModel {
    /// Where the runtime looks for this model.
    pub fn dir(&self, models: &Path) -> PathBuf {
        self.folder.split('/').fold(models.to_path_buf(), |p, seg| p.join(seg))
    }

    pub fn size(&self) -> u64 {
        self.parts.iter().flat_map(|p| &p.files).map(|f| f.size).sum()
    }

    /// The parts that still have a file missing in `dir` (by name and size; the hash was checked when it was downloaded).
    pub fn missing(&self, dir: &Path) -> Vec<StudioPart> {
        let there = |f: &JobFile| {
            let p = f.path.split('/').fold(dir.to_path_buf(), |p, seg| p.join(seg));
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() == f.size)
        };
        self.parts.iter().filter(|p| !p.files.iter().all(there)).cloned().collect()
    }

    /// The entry as the window sees it. The folder is relative, so no local path is shown (CWE-200).
    pub fn to_value(&self, models: &Path) -> Value {
        json!({
            "id": self.id,
            "group": self.group,
            "title": self.title,
            "why": self.why,
            "license": self.license,
            "terms": self.terms,
            "sizeBytes": self.size(),
            "folder": self.folder,
            "repos": self.parts.iter().map(|p| p.repo.id()).collect::<Vec<_>>(),
            "page": format!("https://huggingface.co/{}", self.parts[0].repo.id()),
            "installed": self.missing(&self.dir(models)).is_empty(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_list_verifies_and_every_file_is_pinned() {
        let l = studio_models().expect("the shipped list matches its pinned digest");
        assert_eq!(l.len(), 11);
        for m in &l {
            for p in &m.parts {
                assert_eq!(p.revision.len(), 40, "pinned commit: {}", m.id);
                assert!(p.files.iter().all(|f| f.sha256.is_some()), "{}", m.id);
                for f in &p.files {
                    let url = crate::model_sources::file_url(p.source, &p.repo, &p.revision, &f.path, f.remote.as_deref());
                    assert!(p.source.allows_url(&url.expect("an address")), "{} {}", m.id, f.path);
                }
            }
            // A licence outside the two free ones says what it asks.
            assert_eq!(m.terms.is_none(), ["mit", "apache-2.0"].contains(&m.license.as_str()), "{}", m.id);
        }
        assert!(l.iter().any(|m| m.folder == "safety/vit-nsfw-image"), "the safety check has its own folder");
    }

    #[test]
    fn a_changed_or_hostile_list_is_refused_as_a_whole() {
        assert!(parse_studio(&STUDIO_MODELS.replace("Fast voice", "Fast v0ice"), STUDIO_MODELS_SHA256).is_err());
        for (from, to) in [
            ("\"folder\": \"taesd\"", "\"folder\": \"../taesd\""),
            ("\"path\": \"cmudict.dict\"", "\"path\": \"../../cmudict.dict\""),
            ("\"source\": \"github\"", "\"source\": \"elsewhere\""),
            ("\"remote\": \"LICENSE\"", "\"remote\": \"setup.sh\""),
        ] {
            let bad = STUDIO_MODELS.replace(from, to);
            assert_ne!(bad, STUDIO_MODELS, "{from}");
            let digest: String = Sha256::digest(bad.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
            assert!(parse_studio(&bad, &digest).is_err(), "{to}");
        }
    }

    #[test]
    fn installed_means_every_file_is_there_with_its_size() {
        let models = std::env::temp_dir().join(format!("nexus-uix25-{}", crate::rng::random_hex(8).unwrap()));
        let taesd = studio_models().unwrap().into_iter().find(|m| m.id == "taesd").unwrap();
        assert_eq!(taesd.to_value(&models)["installed"], false);
        let dir = taesd.dir(&models);
        std::fs::create_dir_all(&dir).unwrap();
        for f in &taesd.parts[0].files {
            std::fs::File::create(dir.join(&f.path)).unwrap().set_len(f.size).unwrap();
        }
        assert_eq!(taesd.to_value(&models)["installed"], true);
        std::fs::File::create(dir.join("config.json")).unwrap();
        assert_eq!(taesd.missing(&dir).len(), 1, "a cut file counts as missing");
        std::fs::remove_dir_all(&models).unwrap();
    }

    #[test]
    fn the_folder_is_the_one_the_runtime_is_started_with() {
        assert_eq!(runtime_models_dir(&["/m/a".into(), "/m/b".into()], Path::new("/d")), PathBuf::from("/m/a"));
        assert_eq!(runtime_models_dir(&[], Path::new("/d")), PathBuf::from("/d").join("models"));
    }
}
