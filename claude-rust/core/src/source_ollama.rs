//! File: claude-rust/core/src/source_ollama.rs
//! Purpose: Ollama library models pulled by name (plan NTI-120), the way `ollama pull qwen2.5:0.5b` does, natively:
//!          the person types `name[:tag]` (or `namespace/name:tag`, or an ollama.com/library address) and NEXUS reads
//!          that one manifest from Ollama's public registry and offers its GGUF weights (and vision projector) as
//!          one download option, each file addressed and checked by its layer digest.
//!          NEXUS never searches ollama.com: Ollama's terms (Aug 2026, s4) bar automated access to its services
//!          without permission, so keywords get a message instead of a request. Pulling a named model from the
//!          registry is the documented client path.
//! Inputs: the search-box text (untrusted), the registry's manifest JSON (untrusted).
//! Outputs: a checked (RepoId, tag), registry URLs on the fixed host, a Discover variant with JobFile-ready files.
//! Security: names pass the repository allow-list, tags the OCI grammar (CWE-20, CWE-74, CWE-22); file names are
//!           built by NEXUS (never taken from the registry); digests must be `sha256:` + 64 hex (CWE-494); at most
//!           64 layers (CWE-400). Downloads run through crate::hub_downloads (registry and its storage bucket only).
//! Dependencies: crate::hub (RepoId, fit verdict), crate::source_docker (tag and digest checks), serde_json.

use crate::hub::{self, RepoId};
use crate::source_docker::{check_digest, check_tag};
use serde_json::{json, Value};

/// The registry host.
pub const REGISTRY: &str = "registry.ollama.ai";
/// The default namespace and tag, as in the Ollama CLI.
pub const DEFAULT_NAMESPACE: &str = "library";
pub const DEFAULT_TAG: &str = "latest";
const MAX_LAYERS: usize = 64;

const MODEL: &str = "application/vnd.ollama.image.model";
const PROJECTOR: &str = "application/vnd.ollama.image.projector";
const ADAPTER: &str = "application/vnd.ollama.image.adapter";

/// The message for keywords: NEXUS does not search ollama.com.
pub const NO_SEARCH: &str = "Ollama models are pulled by name, for example qwen2.5:0.5b or llama3.2:1b. NEXUS does not search ollama.com (its terms do not allow automated access); browse ollama.com/library in your browser and type the name here.";

/// Reads `name`, `name:tag`, `namespace/name[:tag]`, `ollama.com/<ns>/<name>[:tag]` or
/// `https://ollama.com/<ns>/<name>[:tag]`. Words with spaces are not names.
/// @returns the repository (`namespace/name`) and tag, or None.
pub fn parse_name(text: &str) -> Option<(RepoId, String)> {
    let t = text.trim();
    let t = t.strip_prefix("https://").unwrap_or(t);
    let t = t
        .strip_prefix("ollama.com/")
        .or_else(|| t.strip_prefix("www.ollama.com/"))
        .unwrap_or(t);
    if t.is_empty() || t.contains(char::is_whitespace) || t.contains("://") {
        return None;
    }
    let (path, tag) = match t.rsplit_once(':') {
        Some((p, tag)) => (p, check_tag(tag)?.to_string()),
        None => (t, DEFAULT_TAG.to_string()),
    };
    let full = if path.contains('/') {
        path.to_string()
    } else {
        format!("{DEFAULT_NAMESPACE}/{path}")
    };
    let repo = RepoId::parse(&full)?;
    // Lower-case names only, as the registry stores them.
    (repo.owner == repo.owner.to_ascii_lowercase() && repo.name == repo.name.to_ascii_lowercase())
        .then_some((repo, tag))
}

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// The manifest address of `repo:tag`.
pub fn manifest_url(repo: &RepoId, tag: &str) -> String {
    format!(
        "https://{REGISTRY}/v2/{}/{}/manifests/{}",
        enc(&repo.owner),
        enc(&repo.name),
        enc(tag)
    )
}

/// The model's page on ollama.com (opened in the browser only, never fetched).
pub fn page_url(repo: &RepoId) -> String {
    format!("https://ollama.com/{}/{}", enc(&repo.owner), enc(&repo.name))
}

/// Repository details for the detail pane (the registry has no stats; the page link carries the rest).
pub fn details(repo: &RepoId) -> Value {
    json!({
        "id": repo.id(), "likes": 0, "downloads": 0, "updatedAt": "", "task": "", "gated": false, "license": "",
        "baseModel": Value::Null, "commit": Value::Null, "url": page_url(repo),
    })
}

/// Builds the one download option of `repo:tag` from its manifest: the GGUF weights (`<name>-<tag>.gguf`) and,
/// for vision models, the projector (`<name>-<tag>-mmproj.gguf`); templates, parameters, system prompts and
/// licences are small text layers NEXUS does not need to load (the GGUF carries its own template). Adapter
/// layers (LoRA on top of a base) are refused: they need their base model.
/// @returns the variant value, or a message for the person.
pub fn variant(manifest: &Value, repo: &RepoId, tag: &str, available: Option<u64>, ctx: u64) -> Result<Value, String> {
    let layers = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or("The registry answer has no layers.")?;
    if layers.len() > MAX_LAYERS {
        return Err("This model has more layers than NEXUS accepts.".into());
    }
    let mut files = Vec::new();
    let mut projectors = Vec::new();
    for l in layers {
        let media = l.get("mediaType").and_then(Value::as_str).unwrap_or("");
        let suffix = match media {
            MODEL => "",
            PROJECTOR => "-mmproj",
            ADAPTER => {
                return Err("This tag is an adapter on top of another model; pull the base model instead.".into())
            }
            _ => continue,
        };
        let digest = l
            .get("digest")
            .and_then(Value::as_str)
            .filter(|d| check_digest(d))
            .ok_or("A layer has no valid SHA-256 digest.")?;
        let size = l.get("size").and_then(Value::as_u64).ok_or("A layer has no size.")?;
        // SECURITY: the file name is built here from checked parts, never read from the registry (CWE-22).
        let path = format!("{}-{tag}{suffix}.gguf", repo.name);
        let f = json!({ "path": path, "size": size, "sha256": &digest[7..], "remote": digest });
        if suffix.is_empty() {
            files.push(f)
        } else {
            projectors.push(f)
        }
    }
    if files.len() != 1 {
        return Err("This tag has no single GGUF model layer NEXUS can load.".into());
    }
    let size: u64 = files.iter().chain(&projectors).filter_map(|f| f["size"].as_u64()).sum();
    let verdict = available.map(|a| hub::fit_verdict(size, 0, ctx, a));
    Ok(json!({
        "id": tag,
        "label": tag,
        "kind": "gguf",
        "quant": tag.rsplit('-').next().filter(|q| q.to_ascii_lowercase().starts_with('q')).map(str::to_ascii_uppercase).unwrap_or_default(),
        "sizeBytes": size,
        "loadable": true,
        "files": files,
        "projectors": projectors,
        "fit": verdict.map(|v| json!({ "verdict": v, "badge": hub::fit_badge(v), "basis": "file-size", "ctx": ctx })),
        "recommended": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nti120_names() {
        let (r, t) = parse_name("qwen2.5:0.5b").unwrap();
        assert_eq!((r.id(), t.as_str()), ("library/qwen2.5".into(), "0.5b"));
        assert_eq!(parse_name("llama3.2").unwrap().1, "latest");
        assert_eq!(
            parse_name("https://ollama.com/library/smollm2:135m").unwrap().0.id(),
            "library/smollm2"
        );
        assert_eq!(parse_name("someone/model:q4").unwrap().0.id(), "someone/model");
        for bad in [
            "qwen coder",
            "",
            "Qwen2.5",
            "a:../b",
            "../x",
            "hf.co/x/y:z/w",
            "http://evil/x",
            "a:b:c d",
            ":tag",
        ] {
            assert!(parse_name(bad).is_none(), "{bad}");
        }
        let r = RepoId::parse("library/smollm2").unwrap();
        assert_eq!(
            manifest_url(&r, "135m"),
            "https://registry.ollama.ai/v2/library/smollm2/manifests/135m"
        );
        assert_eq!(page_url(&r), "https://ollama.com/library/smollm2");
    }

    #[test]
    fn nti120_variant_from_manifest() {
        let r = RepoId::parse("library/smollm2").unwrap();
        let d = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let m = json!({"layers": [
            {"mediaType": MODEL, "digest": d('a'), "size": 100, "from": "/Users/x/.ollama/models/blobs/evil"},
            {"mediaType": PROJECTOR, "digest": d('b'), "size": 10},
            {"mediaType": "application/vnd.ollama.image.template", "digest": d('c'), "size": 5},
            {"mediaType": "application/vnd.ollama.image.license", "digest": d('d'), "size": 5}
        ]});
        let v = variant(&m, &r, "135m", Some(1 << 34), 4096).unwrap();
        assert_eq!(v["files"][0]["path"], "smollm2-135m.gguf");
        assert_eq!(v["files"][0]["sha256"], "a".repeat(64));
        assert_eq!(v["files"][0]["remote"], d('a'));
        assert_eq!(v["projectors"][0]["path"], "smollm2-135m-mmproj.gguf");
        assert_eq!(v["sizeBytes"], 110);
        assert_eq!(v["fit"]["verdict"], "fits");
        let adapter = json!({"layers": [{"mediaType": MODEL, "digest": d('a'), "size": 1}, {"mediaType": ADAPTER, "digest": d('b'), "size": 1}]});
        assert!(variant(&adapter, &r, "t", None, 1).is_err());
        let bad = json!({"layers": [{"mediaType": MODEL, "digest": "sha256:zz", "size": 1}]});
        assert!(variant(&bad, &r, "t", None, 1).is_err());
        let two = json!({"layers": [{"mediaType": MODEL, "digest": d('a'), "size": 1}, {"mediaType": MODEL, "digest": d('b'), "size": 1}]});
        assert!(variant(&two, &r, "t", None, 1).is_err());
        assert!(variant(&json!({}), &r, "t", None, 1).is_err());
    }
}
