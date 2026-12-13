//! File: claude-rust/core/src/source_docker.rs
//! Purpose: Docker Hub as a Discover model source (plan NTI-121). Docker publishes ready-to-run models as OCI
//!          artifacts in the `ai/` namespace (Docker Model Runner); each tag (`360m-q4_K_M`, `8b-safetensors`, ...)
//!          is one download option. This module builds the Hub API and registry addresses, normalises the answers
//!          into Discover's row / variant shapes, and reads a model manifest into a file list whose SHA-256 is the
//!          OCI layer digest (so every file is checked against the registry's own content address).
//! Inputs: search words and filters (already checked by crate::hub), repository names and tags from the window
//!         (checked here), JSON answers from hub.docker.com and registry-1.docker.io (untrusted).
//! Outputs: URLs on the fixed hosts; rows, variants and JobFile-ready file lists.
//! Security: only the `ai` namespace (Docker's own curated models) is offered; names and tags pass allow-lists
//!           before they reach a URL (CWE-20, CWE-74, CWE-22); layer digests must be `sha256:` + 64 lowercase hex
//!           (CWE-494); file names come from the manifest's path annotation only after the same path checks as
//!           Hugging Face files, else a fixed name; manifests and lists are size- and count-capped (CWE-400).
//!           Downloads go through crate::hub_downloads, which sends the anonymous pull token only to the registry.
//! Dependencies: crate::hub (RepoId, SearchOpts, path checks, fit verdict), serde_json, url.

use crate::hub::{self, Capability, RepoId, SearchOpts, MAX_RESULTS};
use serde_json::{json, Value};

/// The Hub API host (search, tags, descriptions).
pub const API_HOST: &str = "hub.docker.com";
/// The only namespace Discover offers: Docker's curated model repositories.
pub const NAMESPACE: &str = "ai";
/// Tags listed per repository.
pub const MAX_TAGS: usize = 100;
/// Layers read from one manifest.
pub const MAX_LAYERS: usize = 64;

/// Media types of model weights NEXUS downloads (GGUF and safetensors), old Docker and CNCF ModelPack spellings.
const GGUF_TYPES: [&str; 2] = [
    "application/vnd.docker.ai.gguf.v3",
    "application/vnd.cncf.model.weight.v1.gguf",
];
const SAFETENSORS_TYPES: [&str; 2] = [
    "application/vnd.docker.ai.safetensors",
    "application/vnd.cncf.model.weight.v1.safetensors",
];
/// Generic CNCF weight / config layers whose format comes from the file path annotation.
const RAW_TYPES: [&str; 2] = [
    "application/vnd.cncf.model.weight.v1.raw",
    "application/vnd.cncf.model.weight.config.v1.raw",
];
/// Annotation keys that carry a layer's file name.
const PATH_KEYS: [&str; 2] = ["org.cncf.model.filepath", "org.opencontainers.image.title"];

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// Checks a tag: OCI tag grammar (`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`).
pub fn check_tag(tag: &str) -> Option<&str> {
    let ok = !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !tag.starts_with(['.', '-']);
    ok.then_some(tag)
}

/// True when `repo` is in the `ai` namespace (the only one offered).
pub fn in_namespace(repo: &RepoId) -> bool {
    repo.owner == NAMESPACE
}

/// The search request. Docker Hub filters by name only, so capabilities become a name word where that is how
/// Docker names them (embedding models carry "embed"), and formats are left to the tag list.
pub fn search_url(query: &str, o: &SearchOpts) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("page_size", &MAX_TAGS.to_string());
    let mut name = query.trim().to_string();
    if name.is_empty() && o.capability == Some(Capability::Embedding) {
        name = "embed".into();
    }
    if !name.is_empty() {
        s.append_pair("name", &name);
    }
    let ordering = match o.sort {
        "lastModified" | "createdAt" => "last_updated",
        _ => "pull_count",
    };
    s.append_pair("ordering", ordering);
    format!(
        "https://{API_HOST}/v2/namespaces/{NAMESPACE}/repositories?{}",
        s.finish()
    )
}

/// The repository description (its README).
pub fn info_url(repo: &RepoId) -> String {
    format!(
        "https://{API_HOST}/v2/namespaces/{NAMESPACE}/repositories/{}",
        enc(&repo.name)
    )
}

/// The tag list (newest first).
pub fn tags_url(repo: &RepoId) -> String {
    format!(
        "https://{API_HOST}/v2/namespaces/{NAMESPACE}/repositories/{}/tags?page_size={MAX_TAGS}&ordering=last_updated",
        enc(&repo.name)
    )
}

/// The repository page.
pub fn page_url(repo: &RepoId) -> String {
    format!("https://hub.docker.com/r/{NAMESPACE}/{}", enc(&repo.name))
}

/// Reads `ai/<name>` from a pasted `hub.docker.com/r/ai/<name>` address or a `docker.io/ai/<name>[:tag]` reference.
pub fn parse_address(text: &str) -> Option<(RepoId, Option<String>)> {
    let t = text.trim();
    let rest = match t.strip_prefix("https://hub.docker.com/r/") {
        Some(r) => r.trim_end_matches('/').to_string(),
        None => t.strip_prefix("docker.io/")?.to_string(),
    };
    let (path, tag) = match rest.split_once(':') {
        Some((p, t)) => (p.to_string(), Some(check_tag(t)?.to_string())),
        None => (rest.split('/').take(2).collect::<Vec<_>>().join("/"), None),
    };
    let repo = RepoId::parse(&path)?;
    in_namespace(&repo).then_some((repo, tag))
}

fn cut(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Normalises a repository list into Discover rows (source `dockerhub`).
pub fn normalize_search(answer: &Value) -> Vec<Value> {
    let Some(list) = answer.get("results").and_then(Value::as_array) else {
        return vec![];
    };
    list.iter()
        .filter_map(|m| {
            let repo = RepoId::parse(&format!(
                "{}/{}",
                m.get("namespace")?.as_str()?,
                m.get("name")?.as_str()?
            ))?;
            in_namespace(&repo).then_some(())?;
            Some(json!({
                "id": repo.id(),
                "source": "dockerhub",
                "author": NAMESPACE,
                "likes": m.get("star_count").and_then(Value::as_u64).unwrap_or(0),
                "downloads": m.get("pull_count").and_then(Value::as_u64).unwrap_or(0),
                "updatedAt": cut(m.get("last_updated"), 32),
                "task": "",
                "gated": false,
                "formats": [],
                "license": "",
                "url": page_url(&repo),
                "params": Value::Null,
                "contextLength": Value::Null,
                "architecture": "",
                "description": cut(m.get("description"), 200),
            }))
        })
        .take(MAX_RESULTS)
        .collect()
}

/// Normalises repository details, and returns the README text separately.
pub fn normalize_info(repo: &RepoId, info: &Value) -> (Value, String) {
    let details = json!({
        "id": repo.id(),
        "likes": info.get("star_count").and_then(Value::as_u64).unwrap_or(0),
        "downloads": info.get("pull_count").and_then(Value::as_u64).unwrap_or(0),
        "updatedAt": cut(info.get("last_updated"), 32),
        "task": "",
        "gated": false,
        "license": "",
        "baseModel": Value::Null,
        "commit": Value::Null,
        "url": page_url(repo),
    });
    let readme: String = info
        .get("full_description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(512 * 1024)
        .collect();
    (details, readme)
}

/// The format a tag name points at (Docker's naming: `-safetensors`, `-mlx`, else GGUF).
fn tag_kind(tag: &str) -> &'static str {
    let t = tag.to_ascii_lowercase();
    if t.contains("safetensors") {
        "safetensors"
    } else if t.contains("mlx") {
        "mlx"
    } else {
        "gguf"
    }
}

/// Builds the download options from a tag list: one variant per tag that is a model artifact, with the tag's
/// total size and a fit badge on that size. Files are read from the tag's manifest only when the person picks it.
pub fn variants(tags: &Value, available: Option<u64>, ctx: u64) -> Vec<Value> {
    let Some(list) = tags.get("results").and_then(Value::as_array) else {
        return vec![];
    };
    let mut out: Vec<Value> = list
        .iter()
        .take(MAX_TAGS)
        .filter_map(|t| {
            let name = check_tag(t.get("name")?.as_str()?)?.to_string();
            let media = t.get("media_type").and_then(Value::as_str).unwrap_or("");
            // Only model artifacts (CNCF ModelPack or the OCI manifest Docker used before); older Docker config
            // manifests are skipped.
            if !(media.starts_with("application/vnd.cncf.model.manifest") || media == "application/vnd.oci.image.manifest.v1+json") {
                return None;
            }
            let size = t.get("full_size").and_then(Value::as_u64).unwrap_or(0);
            let kind = tag_kind(&name);
            let verdict = available.filter(|_| kind == "gguf").map(|a| hub::fit_verdict(size, 0, ctx, a));
            Some(json!({
                "id": name,
                "label": name,
                "kind": kind,
                "quant": hub_quant(&name),
                "sizeBytes": size,
                // GGUF, safetensors and MLX are all formats the NEXUS runtime loads natively (NFL-1/NFL-4).
                "loadable": true,
                "files": [],
                "fit": verdict.map(|v| json!({ "verdict": v, "badge": hub::fit_badge(v), "basis": "file-size", "ctx": ctx })),
                "digest": t.get("digest").and_then(Value::as_str).filter(|d| check_digest(d)),
                "recommended": false,
            }))
        })
        .collect();
    // Recommended: the largest GGUF that fits.
    if let Some(i) = out
        .iter()
        .enumerate()
        .filter(|(_, v)| v["kind"] == "gguf" && v["fit"]["verdict"] == "fits")
        .max_by_key(|(_, v)| v["sizeBytes"].as_u64().unwrap_or(0))
        .map(|(i, _)| i)
    {
        out[i]["recommended"] = json!(true);
    }
    out
}

/// The quantisation part of a Docker tag (`8b-q4_K_M` -> `Q4_K_M`), empty when none.
fn hub_quant(tag: &str) -> String {
    tag.rsplit('-')
        .next()
        .filter(|q| q.to_ascii_lowercase().starts_with(['q', 'f', 'b', 'i']))
        .map(str::to_ascii_uppercase)
        .unwrap_or_default()
}

/// True for `sha256:` + 64 lowercase hex.
pub fn check_digest(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// One file of a model manifest, ready for the download queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    /// The layer digest (`sha256:<hex>`), also the file's SHA-256.
    pub digest: String,
}

/// Reads a model manifest into its weight and config files. GGUF and safetensors layers are kept (old Docker and
/// CNCF spellings, or a generic CNCF layer whose path annotation names a .gguf / .safetensors / .json file);
/// licences, docs and unknown layers are skipped. A path annotation is used only when it passes the Hub path
/// checks and has no folder part; otherwise the file is named `<name>-<tag>-<n>.<ext>`.
/// @returns the files, or an error message for the person.
pub fn manifest_files(manifest: &Value, repo: &RepoId, tag: &str) -> Result<Vec<ManifestFile>, String> {
    let layers = manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or("The registry answer has no layers.")?;
    if layers.len() > MAX_LAYERS {
        return Err("This model has more files than NEXUS accepts.".into());
    }
    let mut out = Vec::new();
    for (i, l) in layers.iter().enumerate() {
        let media = l.get("mediaType").and_then(Value::as_str).unwrap_or("");
        let named = PATH_KEYS
            .iter()
            .find_map(|k| l.get("annotations").and_then(|a| a.get(*k)).and_then(Value::as_str))
            .filter(|p| !p.contains('/') && !p.contains('\\') && hub::check_repo_path(p).is_some())
            .map(str::to_string);
        let lower = named.as_deref().unwrap_or("").to_ascii_lowercase();
        let ext = if GGUF_TYPES.contains(&media) || (RAW_TYPES.contains(&media) && lower.ends_with(".gguf")) {
            "gguf"
        } else if SAFETENSORS_TYPES.contains(&media) || (RAW_TYPES.contains(&media) && lower.ends_with(".safetensors"))
        {
            "safetensors"
        } else if RAW_TYPES.contains(&media) && lower.ends_with(".json") {
            "json"
        } else {
            continue;
        };
        let digest = l
            .get("digest")
            .and_then(Value::as_str)
            .filter(|d| check_digest(d))
            .ok_or("A layer has no valid SHA-256 digest.")?;
        let size = l.get("size").and_then(Value::as_u64).ok_or("A layer has no size.")?;
        let path = named.unwrap_or_else(|| format!("{}-{tag}-{i}.{ext}", repo.name));
        if out.iter().any(|f: &ManifestFile| f.path == path) {
            return Err("The model lists the same file twice.".into());
        }
        out.push(ManifestFile {
            path,
            size,
            digest: digest.to_string(),
        });
    }
    if !out
        .iter()
        .any(|f| f.path.ends_with(".gguf") || f.path.ends_with(".safetensors"))
    {
        return Err("This tag has no GGUF or safetensors weights NEXUS can load.".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> RepoId {
        RepoId::parse("ai/smollm2").unwrap()
    }

    #[test]
    fn nti121_urls_addresses_and_tags() {
        let u = search_url(
            "qwen & x",
            &SearchOpts {
                sort: "downloads",
                ..Default::default()
            },
        );
        assert_eq!(
            u,
            "https://hub.docker.com/v2/namespaces/ai/repositories?page_size=100&name=qwen+%26+x&ordering=pull_count"
        );
        let e = search_url(
            "",
            &SearchOpts {
                capability: Some(Capability::Embedding),
                sort: "lastModified",
                ..Default::default()
            },
        );
        assert!(e.contains("name=embed") && e.contains("ordering=last_updated"), "{e}");
        assert_eq!(
            tags_url(&repo()),
            "https://hub.docker.com/v2/namespaces/ai/repositories/smollm2/tags?page_size=100&ordering=last_updated"
        );
        assert_eq!(
            parse_address("https://hub.docker.com/r/ai/smollm2").unwrap().0.id(),
            "ai/smollm2"
        );
        let (r, t) = parse_address("docker.io/ai/smollm2:360M-Q4_K_M").unwrap();
        assert_eq!((r.id(), t.as_deref()), ("ai/smollm2".into(), Some("360M-Q4_K_M")));
        for bad in [
            "docker.io/evil/x",
            "https://hub.docker.com/r/library/nginx",
            "docker.io/ai/x:../y",
            "http://hub.docker.com/r/ai/x",
        ] {
            assert!(parse_address(bad).is_none(), "{bad}");
        }
        for bad in ["", ".x", "-x", "a/b", "a b", &"a".repeat(129)] {
            assert!(check_tag(bad).is_none(), "{bad}");
        }
        assert!(check_digest(&format!("sha256:{}", "a".repeat(64))));
        assert!(!check_digest(&format!("sha256:{}", "A".repeat(64))));
        assert!(!check_digest("md5:abc"));
    }

    #[test]
    fn nti121_rows_and_variants() {
        let rows = normalize_search(&json!({"results": [
            {"namespace": "ai", "name": "smollm2", "pull_count": 9, "star_count": 2, "last_updated": "2026-08-12T17:52:33Z", "description": "Small"},
            {"namespace": "evil", "name": "x"},
            {"namespace": "ai", "name": "../x"}
        ]}));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["source"], "dockerhub");
        assert_eq!(rows[0]["url"], "https://hub.docker.com/r/ai/smollm2");
        let d = format!("sha256:{}", "b".repeat(64));
        let gib = 1u64 << 30;
        let v = variants(
            &json!({"results": [
                {"name": "360m-q4_K_M", "full_size": 270590560u64, "media_type": "application/vnd.cncf.model.manifest.v1+json", "digest": d},
                {"name": "360m-safetensors", "full_size": 727124970u64, "media_type": "application/vnd.cncf.model.manifest.v1+json"},
                {"name": "135M-Q4_K_M", "full_size": 1, "media_type": "application/vnd.docker.ai.model.config.v0.1+json"},
                {"name": "../x", "full_size": 1, "media_type": "application/vnd.cncf.model.manifest.v1+json"}
            ]}),
            Some(16 * gib),
            4096,
        );
        assert_eq!(v.len(), 2, "old config manifests and bad tags skipped");
        assert_eq!(v[0]["kind"], "gguf");
        assert_eq!(v[0]["quant"], "Q4_K_M");
        assert_eq!(v[0]["recommended"], true);
        assert_eq!(v[1]["kind"], "safetensors");
    }

    #[test]
    fn nti121_manifest_files_checked() {
        let d1 = format!("sha256:{}", "1".repeat(64));
        let d2 = format!("sha256:{}", "2".repeat(64));
        // Old Docker spelling: GGUF layer without a path annotation gets a fixed name; licence skipped.
        let old = json!({"layers": [
            {"mediaType": "application/vnd.docker.ai.gguf.v3", "digest": d1, "size": 100},
            {"mediaType": "application/vnd.docker.ai.license", "digest": d2, "size": 5}
        ]});
        let f = manifest_files(&old, &repo(), "360M-Q4_K_M").unwrap();
        assert_eq!(
            f,
            [ManifestFile {
                path: "smollm2-360M-Q4_K_M-0.gguf".into(),
                size: 100,
                digest: d1.clone()
            }]
        );
        // CNCF generic layers named by annotation.
        let cncf = json!({"layers": [
            {"mediaType": "application/vnd.cncf.model.weight.v1.raw", "digest": d1, "size": 100, "annotations": {"org.cncf.model.filepath": "model.safetensors"}},
            {"mediaType": "application/vnd.cncf.model.weight.config.v1.raw", "digest": d2, "size": 10, "annotations": {"org.cncf.model.filepath": "config.json"}},
            {"mediaType": "application/vnd.cncf.model.doc.v1.raw", "digest": d2, "size": 10, "annotations": {"org.cncf.model.filepath": "README.md"}}
        ]});
        let f = manifest_files(&cncf, &repo(), "360m-safetensors").unwrap();
        assert_eq!(
            f.iter().map(|x| x.path.as_str()).collect::<Vec<_>>(),
            ["model.safetensors", "config.json"]
        );
        // Hostile path annotations never become file names; bad digests refuse the whole tag.
        let evil = json!({"layers": [{"mediaType": "application/vnd.cncf.model.weight.v1.gguf", "digest": d1, "size": 1, "annotations": {"org.cncf.model.filepath": "../../evil.gguf"}}]});
        assert_eq!(manifest_files(&evil, &repo(), "t").unwrap()[0].path, "smollm2-t-0.gguf");
        let bad =
            json!({"layers": [{"mediaType": "application/vnd.docker.ai.gguf.v3", "digest": "sha256:XYZ", "size": 1}]});
        assert!(manifest_files(&bad, &repo(), "t").is_err());
        let none = json!({"layers": [{"mediaType": "application/vnd.docker.ai.license", "digest": d1, "size": 1}]});
        assert!(manifest_files(&none, &repo(), "t").is_err());
        let many = json!({"layers": vec![json!({}); MAX_LAYERS + 1]});
        assert!(manifest_files(&many, &repo(), "t").is_err());
    }
}
