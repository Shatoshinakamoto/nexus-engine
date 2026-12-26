//! File: claude-rust/core/src/collections.rs
//! Purpose: curated model collections Discover searches offline (plan NTI-124). The first collection is a checked
//!          subset of the LocalAI model gallery (MIT, github.com/mudler/LocalAI `gallery/index.yaml`), built by
//!          scripts/research/nti124_localai_collection.py: GGUF models on Hugging Face whose gallery SHA-256 equals
//!          Hugging Face's own at a pinned commit, with a licence NEXUS's registry knows. A row opens the Hugging
//!          Face repository at that commit with the gallery's file picked, so downloads use the normal Hugging Face
//!          path (LFS SHA-256 per file, crate::hub_downloads).
//! Inputs: the embedded collection file; search words and filters from the window (checked by crate::hub first).
//! Outputs: Discover rows (source `huggingface`, plus `collection`, `revision`, `file`, `sizeBytes`).
//! Security:
//!  - The file is compiled in and its SHA-256 is pinned below; a different file is refused, Discover says so and
//!    shows no row of it (NIST SI-7, CWE-494). CRLF line ends count as LF (crate::fsutil::lf_text). Every entry is
//!    re-checked with the Hub patterns (repository, 40-hex commit, paths, 64-hex SHA-256), so a bad build cannot name
//!    a path outside the models folder (CWE-22).
//!  - Searching needs no network; opening a row reads Hugging Face like any other row (privacy switch applies).
//!  - Texts are capped and control characters dropped before they reach the window (CWE-400, CWE-116).
//!
//! Dependencies: sha2, serde_json, crate::hub, crate::discover_filters (licence registry), crate::fsutil.

use std::sync::OnceLock;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::hub::{check_repo_path, check_revision, Capability, RepoId, MAX_RESULTS};

/// The LocalAI collection shipped with the app.
pub const LOCALAI_COLLECTION: &str = include_str!("../model-shelf/localai-collection.json");
/// SHA-256 of [`LOCALAI_COLLECTION`], printed by the build script. Change both together, after review.
pub const LOCALAI_COLLECTION_SHA256: &str = "5ee9be95d61a61ffce608f63f3aaab6d470412d733e754937419bbc58409cdcd";
/// The label rows carry.
pub const LOCALAI_LABEL: &str = "LocalAI gallery";
/// Most entries read from the file.
const MAX_ENTRIES: usize = 5000;

/// One checked collection entry.
#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub repo: RepoId,
    pub revision: String,
    pub file: String,
    pub license: String,
    pub description: String,
    pub tags: Vec<String>,
    pub size: u64,
}

fn text(v: &Value, k: &str, max: usize) -> Option<String> {
    let s = v.get(k)?.as_str()?;
    (s.chars().count() <= max).then(|| s.chars().filter(|c| !c.is_control()).collect())
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks one entry; None when any part fails (the entry is left out).
fn check_entry(v: &Value) -> Option<Entry> {
    let id = text(v, "id", 120).filter(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    })?;
    let repo = RepoId::parse(v.get("repo")?.as_str()?)?;
    let revision = check_revision(v.get("revision")?.as_str()?)
        .filter(|r| r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let file = check_repo_path(v.get("file")?.as_str()?)?;
    // Licences must be ids the registry knows (the build script checks the same; "unknown" is not a licence).
    let license = text(v, "license", 64).filter(|l| l != "unknown" && crate::discover_filters::licence(l).is_some())?;
    let files = v.get("files")?.as_array()?;
    if files.is_empty() || files.len() > 2 {
        return None;
    }
    let mut size = 0u64;
    let mut has_file = false;
    for f in files {
        let p = check_repo_path(f.get("path")?.as_str()?)?;
        let s = f.get("size")?.as_u64().filter(|s| *s > 0)?;
        sha_ok(f.get("sha256")?.as_str()?).then_some(())?;
        p.to_ascii_lowercase().ends_with(".gguf").then_some(())?;
        has_file |= p == file;
        size = size.checked_add(s)?;
    }
    has_file.then_some(())?;
    let tags = v
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(12)
                .filter_map(Value::as_str)
                .map(|t| {
                    t.chars()
                        .filter(|c| !c.is_control())
                        .take(30)
                        .collect::<String>()
                        .to_ascii_lowercase()
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Entry {
        id,
        repo,
        revision,
        file,
        license,
        description: text(v, "description", 400).unwrap_or_default(),
        tags,
        size,
    })
}

/// Reads a collection text after checking its digest. CRLF line ends are read as LF (a Windows checkout).
/// @returns the checked entries, or an error when the digest differs or the file does not parse.
pub fn parse(raw: &str, pinned: &str) -> Result<Vec<Entry>, String> {
    // SECURITY: the text that is hashed is the text that is read below, so the digest covers all of it (NIST SI-7).
    let raw = crate::fsutil::lf_text(raw);
    let got: String = Sha256::digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // SECURITY: a collection whose digest differs from the reviewed one is refused whole (CWE-494).
    if got != pinned {
        return Err("The collection file does not match its reviewed digest.".into());
    }
    let v: Value = serde_json::from_str(&raw).map_err(|_| "The collection file does not parse.".to_string())?;
    let list = v
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("The collection has no entries.")?;
    Ok(list.iter().take(MAX_ENTRIES).filter_map(check_entry).collect())
}

/// The LocalAI collection, checked once.
/// @returns the checked entries, or the reason why the file was refused. The caller shows the reason: an empty list
///          would look like "nothing found" while the program was built wrongly.
pub fn localai() -> Result<&'static [Entry], &'static str> {
    static CELL: OnceLock<Result<Vec<Entry>, String>> = OnceLock::new();
    CELL.get_or_init(|| parse(LOCALAI_COLLECTION, LOCALAI_COLLECTION_SHA256))
        .as_deref()
        .map_err(String::as_str)
}

/// Tags that stand for a capability in LocalAI's gallery.
fn capability_tags(c: Capability) -> &'static [&'static str] {
    match c {
        Capability::Vision => &["vision", "multimodal"],
        Capability::Embedding => &["embedding", "embeddings"],
        Capability::ToolUse => &["tools", "function-calling"],
        Capability::Reasoning => &["reasoning", "thinking"],
        Capability::Rerank => &["reranker", "rerank"],
        Capability::SpeechToText => &["asr", "stt", "speech-recognition"],
        Capability::TextToSpeech => &["tts", "text-to-speech"],
        Capability::ImageGen => &["image-generation", "text-to-image"],
        Capability::VideoGen => &["video", "text-to-video"],
    }
}

/// Searches a collection offline: every word must appear in the id, repository, tags or description (case
/// ignored); the capability must match a tag; formats other than GGUF have no rows. Results keep the collection's
/// order (by id), capped at [`MAX_RESULTS`].
/// The fit badge is added by crate::discover_filters::apply from `sizeBytes`.
pub fn search(entries: &[Entry], words: &str, format: Option<&str>, capability: Option<Capability>) -> Vec<Value> {
    if !matches!(format, None | Some("gguf")) {
        return vec![];
    }
    let words: Vec<String> = words.split_whitespace().map(str::to_ascii_lowercase).take(16).collect();
    entries
        .iter()
        .filter(|e| {
            let hay = format!("{} {} {} {}", e.id, e.repo.id(), e.tags.join(" "), e.description).to_ascii_lowercase();
            words.iter().all(|w| hay.contains(w.as_str()))
        })
        .filter(|e| capability.is_none_or(|c| capability_tags(c).iter().any(|t| e.tags.iter().any(|x| x == t))))
        .take(MAX_RESULTS)
        .map(row)
        .collect()
}

fn row(e: &Entry) -> Value {
    json!({
        "id": e.repo.id(),
        "source": "huggingface",
        "collection": LOCALAI_LABEL,
        "name": e.id,
        "revision": e.revision,
        "file": e.file,
        "author": e.repo.owner,
        "likes": 0,
        "downloads": 0,
        "updatedAt": "",
        "task": "",
        "tasks": e.tags,
        "gated": false,
        "formats": ["gguf"],
        "license": e.license,
        "url": format!("https://huggingface.co/{}", e.repo.id()),
        "params": Value::Null,
        "contextLength": Value::Null,
        "architecture": "",
        "description": e.description,
        "sizeBytes": e.size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(s: &str) -> String {
        Sha256::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn nti124_shipped_collection_is_pinned_and_checked() {
        let all = localai().expect("the shipped collection matches its pinned digest");
        assert!(all.len() >= 500, "shipped collection has {} entries", all.len());
        let raw: Value = serde_json::from_str(LOCALAI_COLLECTION).unwrap();
        assert_eq!(
            all.len(),
            raw["entries"].as_array().unwrap().len(),
            "every shipped entry passes the shell checks"
        );
        assert_eq!(raw["gallery"]["commit"].as_str().unwrap().len(), 40);
        assert!(
            parse(LOCALAI_COLLECTION, &"0".repeat(64)).is_err(),
            "a different digest is refused"
        );
    }

    /// A Windows checkout can turn LF into CRLF; the shipped file must still be accepted, and a changed one must
    /// still be refused with CRLF too.
    #[test]
    fn crlf_line_ends_do_not_empty_the_collection() {
        let crlf = LOCALAI_COLLECTION.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_ne!(digest(&crlf), LOCALAI_COLLECTION_SHA256, "the raw bytes differ");
        let all = parse(&crlf, LOCALAI_COLLECTION_SHA256).unwrap();
        assert_eq!(all.len(), localai().unwrap().len());
        let edited = crlf.replacen("gguf", "gguX", 1);
        assert!(parse(&edited, LOCALAI_COLLECTION_SHA256).is_err());
    }

    #[test]
    fn nti124_bad_entries_are_left_out() {
        let good = json!({"id": "m-1", "repo": "o/r", "revision": "a".repeat(40), "file": "m.gguf", "license": "mit",
            "files": [{"path": "m.gguf", "size": 10, "sha256": "b".repeat(64)}]});
        let tweak = |k: &str, v: Value| {
            let mut e = good.clone();
            e[k] = v;
            e
        };
        assert!(check_entry(&good).is_some());
        for bad in [
            tweak("repo", json!("../r")),
            tweak("revision", json!("main")),
            tweak("file", json!("../m.gguf")),
            tweak("file", json!("other.gguf")),
            tweak("license", json!("unknown")),
            tweak("license", json!("made-up")),
            tweak("id", json!("a b")),
            tweak("files", json!([{"path": "m.gguf", "size": 10, "sha256": "zz"}])),
            tweak(
                "files",
                json!([{"path": "m.bin", "size": 10, "sha256": "b".repeat(64)}]),
            ),
            tweak("files", json!([])),
        ] {
            assert!(check_entry(&bad).is_none(), "{bad}");
        }
        let doc = json!({ "entries": [good, tweak("repo", json!("../r"))] }).to_string();
        assert_eq!(parse(&doc, &digest(&doc)).unwrap().len(), 1);
    }

    #[test]
    fn nti124_search_words_capability_and_format() {
        let doc = json!({ "entries": [
            {"id": "qwen-coder", "repo": "o/qwen-coder-GGUF", "revision": "a".repeat(40), "file": "q.gguf", "license": "apache-2.0",
             "tags": ["llm", "coding"], "description": "Code model", "files": [{"path": "q.gguf", "size": 100, "sha256": "b".repeat(64)}]},
            {"id": "llava", "repo": "o/llava-GGUF", "revision": "c".repeat(40), "file": "l.gguf", "license": "mit",
             "tags": ["vision"], "description": "", "files": [{"path": "l.gguf", "size": 50, "sha256": "d".repeat(64)},
             {"path": "mmproj.gguf", "size": 5, "sha256": "e".repeat(64)}]}
        ]})
        .to_string();
        let e = parse(&doc, &digest(&doc)).unwrap();
        assert_eq!(search(&e, "", None, None).len(), 2);
        let r = search(&e, "CODE model", None, None);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0]["id"], "o/qwen-coder-GGUF");
        assert_eq!(r[0]["revision"], "a".repeat(40));
        assert_eq!(r[0]["file"], "q.gguf");
        assert_eq!(r[0]["collection"], LOCALAI_LABEL);
        let (kept, _) = crate::discover_filters::apply(r.clone(), &Default::default(), Some(1 << 30));
        assert_eq!(kept[0]["fit"], "fits", "the real size drives the fit badge");
        let v = search(&e, "", None, Some(Capability::Vision));
        assert_eq!((v.len(), v[0]["sizeBytes"].as_u64()), (1, Some(55)));
        assert!(search(&e, "", Some("safetensors"), None).is_empty());
        assert!(search(&e, "", None, Some(Capability::Embedding)).is_empty());
    }
}
