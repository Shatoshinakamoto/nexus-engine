//! File: claude-rust/core/src/source_modelscope.rs
//!
//! Purpose: NTI-119 (2026-12-13): ModelScope (modelscope.cn) as a Discover source. Search uses the site's
//! published OpenAPI (`/openapi/v1/models`, spec at `/.well-known/openapi.json`); repository details use
//! `/openapi/v1/models/<owner>/<name>`; the file list (with a SHA-256 for every file) uses
//! `/api/v1/models/<owner>/<name>/repo/files`, the endpoint ModelScope's own Apache-2.0 SDK reads. Answers are
//! turned into the same shapes as Hugging Face's (crate::hub), so variants, fit badges and downloads are shared.
//!
//! Inputs: words, filters and repository ids from the window (checked by crate::hub); JSON answers from
//! modelscope.cn (untrusted).
//! Outputs: request URLs on `www.modelscope.cn` only; bounded, normalised rows.
//!
//! Security: fixed host, every value a single encoded query parameter (CWE-918, CWE-74); repository ids and paths
//! through crate::hub's allow-lists (CWE-22); counts, text lengths and file counts capped (CWE-400); text cleaned
//! of control characters (CWE-451); files without a SHA-256 are dropped, so no ModelScope file is ever downloaded
//! unchecked (CWE-494).
//!
//! Dependencies: serde_json, url (already pinned), crate::hub.

use serde_json::{json, Value};

use crate::hub::{check_repo_path, Capability, RepoFile, RepoId, SearchOpts, MAX_RESULTS, MAX_TREE_FILES};

/// The host every ModelScope API request goes to.
pub const HOST: &str = "www.modelscope.cn";
/// ModelScope's default branch.
pub const DEFAULT_REVISION: &str = "master";

fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// The search request: words, publisher (`owner`), format (`filter.library`), capability (`filter.task`), sort.
pub fn search_url(query: &str, o: &SearchOpts) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    if !query.is_empty() {
        s.append_pair("search", query);
    }
    if let Some(a) = &o.author {
        s.append_pair("owner", a);
    }
    if let Some(f) = o.format {
        // Quantisation kinds are custom tags on ModelScope; the rest are library tags (probed 2026-12-13).
        let key = if matches!(f, "gptq" | "awq" | "fp8") { "filter.custom_tag" } else { "filter.library" };
        s.append_pair(key, f);
    }
    if let Some(c) = o.capability {
        // ModelScope task names; tool use and reasoning are custom tags there too.
        let (k, v) = match c {
            Capability::Vision => ("filter.task", "image-text-to-text"),
            Capability::Embedding => ("filter.task", "sentence-embedding"),
            Capability::ToolUse => ("filter.custom_tag", "tool-use"),
            Capability::Reasoning => ("filter.custom_tag", "reasoning"),
            Capability::Rerank => ("filter.task", "text-ranking"),
            Capability::SpeechToText => ("filter.task", "auto-speech-recognition"),
            Capability::TextToSpeech => ("filter.task", "text-to-speech"),
            Capability::ImageGen => ("filter.task", "text-to-image-synthesis"),
            Capability::VideoGen => ("filter.task", "text-to-video-synthesis"),
        };
        s.append_pair(k, v);
    }
    if let Some(l) = &o.licence {
        s.append_pair("filter.license", l);
    }
    // ModelScope has no gated repositories in its public API, so `ungated` needs no parameter.
    let sort = match o.sort {
        "likes" => "likes",
        // ModelScope has no "created" order; newest maps to last update.
        "lastModified" | "createdAt" => "last_modified",
        // ModelScope has no trending order; downloads is the closest.
        _ => "downloads",
    };
    s.append_pair("sort", sort);
    s.append_pair("page_size", &o.limit.clamp(1, MAX_RESULTS).to_string());
    format!("https://{HOST}/openapi/v1/models?{}", s.finish())
}

/// Repository details.
pub fn info_url(repo: &RepoId) -> String {
    format!(
        "https://{HOST}/openapi/v1/models/{}/{}",
        enc(&repo.owner),
        enc(&repo.name)
    )
}

/// The file list (recursive) at `revision`.
pub fn files_url(repo: &RepoId, revision: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("Recursive", "true");
    s.append_pair("Revision", revision);
    format!(
        "https://{HOST}/api/v1/models/{}/{}/repo/files?{}",
        enc(&repo.owner),
        enc(&repo.name),
        s.finish()
    )
}

/// Reads a pasted ModelScope address (`https://www.modelscope.cn/models/<owner>/<name>[/...]`, also without
/// `www.` or the scheme). Strict: https, exact host, no credentials or port (CWE-601, CWE-918).
pub fn parse_address(text: &str) -> Option<RepoId> {
    let t = text.trim();
    let lower = t.to_ascii_lowercase();
    let full = if lower.starts_with("modelscope.cn/") || lower.starts_with("www.modelscope.cn/") {
        format!("https://{t}")
    } else {
        t.to_string()
    };
    let u = url::Url::parse(&full).ok()?;
    if u.scheme() != "https"
        || !matches!(u.host_str(), Some("www.modelscope.cn" | "modelscope.cn"))
        || !u.username().is_empty()
        || u.password().is_some()
        || u.port().is_some()
    {
        return None;
    }
    let segs: Vec<&str> = u.path_segments()?.filter(|s| !s.is_empty()).collect();
    if segs.len() < 3 || segs[0] != "models" {
        return None;
    }
    RepoId::parse(&format!("{}/{}", segs[1], segs[2]))
}

/// The repository page (the "Model card" link).
pub fn page_url(repo: &RepoId) -> String {
    format!("https://{HOST}/models/{}/{}", enc(&repo.owner), enc(&repo.name))
}

fn cut(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

fn count(v: Option<&Value>) -> u64 {
    v.and_then(Value::as_u64).unwrap_or(0)
}

/// Formats from ModelScope's `library:` tags.
fn formats(tags: &[String]) -> Vec<&'static str> {
    ["gguf", "safetensors", "mlx", "onnx"]
        .into_iter()
        .filter(|f| tags.iter().any(|t| t == &format!("library:{f}")))
        .collect()
}

fn tags_of(m: &Value) -> Vec<String> {
    m.get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(40)
                .map(|t| t.chars().take(64).collect())
                .collect()
        })
        .unwrap_or_default()
}

/// Normalises a search answer (`{success, data:{models:[..]}}`) into Discover rows (same keys as Hugging Face rows
/// plus `source`).
pub fn normalize_search(answer: &Value) -> Vec<Value> {
    let Some(list) = answer.pointer("/data/models").and_then(Value::as_array) else {
        return vec![];
    };
    list.iter()
        .filter_map(|m| {
            let repo = RepoId::parse(m.get("id").and_then(Value::as_str)?)?;
            let tags = tags_of(m);
            Some(json!({
                "id": repo.id(),
                "source": "modelscope",
                "author": repo.owner,
                "likes": count(m.get("likes")),
                "downloads": count(m.get("downloads")),
                "updatedAt": cut(m.get("last_modified"), 32),
                "task": m.get("tasks").and_then(Value::as_array).and_then(|t| t.first()).map(|t| cut(Some(t), 64)).unwrap_or_default(),
                "gated": m.get("gated").and_then(Value::as_bool).unwrap_or(false) || m.get("private").and_then(Value::as_bool).unwrap_or(false),
                "formats": formats(&tags),
                // Every task the repository lists (a task filter matches any of them, not only the first).
                "tasks": m.get("tasks").and_then(Value::as_array).map(|a| a.iter().take(8).map(|t| cut(Some(t), 64)).collect::<Vec<_>>()).unwrap_or_default(),
                "license": cut(m.get("license"), 64),
                "url": page_url(&repo),
                // NTI-127: ModelScope lists the parameter count; values above 10 trillion are treated as unknown.
                "params": m.get("params").and_then(Value::as_u64).filter(|n| *n > 0 && *n <= 10_000_000_000_000),
                "contextLength": Value::Null,
                "architecture": tags.iter().find_map(|t| t.strip_prefix("model_type:")).map(|t| t.chars().take(32).collect::<String>()).unwrap_or_default(),
            }))
        })
        .take(MAX_RESULTS)
        .collect()
}

/// Normalises repository details into the shape `hub::normalize_info` gives, plus the README (cut) for the card.
pub fn normalize_info(repo: &RepoId, answer: &Value) -> (Value, String) {
    let d = answer.get("data").cloned().unwrap_or(Value::Null);
    let info = json!({
        "id": repo.id(),
        "source": "modelscope",
        "likes": count(d.get("likes")),
        "downloads": count(d.get("downloads")),
        "updatedAt": cut(d.get("last_modified"), 32),
        "task": cut(d.get("model_category"), 64),
        "gated": d.get("gated").and_then(Value::as_bool).unwrap_or(false) || d.get("private").and_then(Value::as_bool).unwrap_or(false),
        "license": cut(d.get("license"), 64),
        "baseModel": Value::Null,
        "commit": "",
        "url": page_url(repo),
    });
    (info, cut(d.get("readme"), crate::hub::MAX_CARD_CHARS))
}

/// Reads the file list; keeps only blobs with a safe path and a SHA-256 (CWE-22, CWE-494).
pub fn parse_files(answer: &Value) -> Vec<RepoFile> {
    let Some(list) = answer.pointer("/Data/Files").and_then(Value::as_array) else {
        return vec![];
    };
    list.iter()
        .filter(|f| f.get("Type").and_then(Value::as_str) == Some("blob"))
        .filter_map(|f| {
            let path = check_repo_path(f.get("Path")?.as_str()?)?;
            let size = f.get("Size")?.as_u64()?;
            let sha = f.get("Sha256")?.as_str()?.to_ascii_lowercase();
            (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then_some(RepoFile {
                path,
                size,
                sha256: Some(sha),
            })
        })
        .take(MAX_TREE_FILES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nti119_urls_and_normalising() {
        let o = SearchOpts {
            format: Some("gguf"),
            sort: "likes",
            author: Some("Qwen".into()),
            capability: Some(Capability::Embedding),
            limit: 999,
            ..Default::default()
        };
        let u = search_url("qwen3 & x=1", &o);
        assert!(
            u.starts_with("https://www.modelscope.cn/openapi/v1/models?search=qwen3+%26+x%3D1&owner=Qwen"),
            "{u}"
        );
        assert!(u.contains("filter.library=gguf") && u.contains("filter.task=sentence-embedding"));
        assert!(u.contains("sort=likes") && u.contains("page_size=50"));
        // NTI-127: quantisation formats are custom tags, new modalities are ModelScope task names, licence filter.
        let q = search_url(
            "",
            &SearchOpts {
                format: Some("awq"),
                capability: Some(Capability::SpeechToText),
                licence: Some("mit".into()),
                sort: "createdAt",
                limit: 5,
                ..Default::default()
            },
        );
        assert!(q.contains("filter.custom_tag=awq") && q.contains("filter.task=auto-speech-recognition"), "{q}");
        assert!(q.contains("filter.license=mit") && q.contains("sort=last_modified"), "{q}");
        let r = RepoId::parse("Qwen/Qwen3-0.6B-GGUF").unwrap();
        assert_eq!(
            files_url(&r, "master"),
            "https://www.modelscope.cn/api/v1/models/Qwen/Qwen3-0.6B-GGUF/repo/files?Recursive=true&Revision=master"
        );
        let ans = json!({"data": {"models": [
            {"id": "Qwen/Qwen3-0.6B-GGUF", "downloads": 5, "likes": 2, "tasks": ["text-generation"], "tags": ["library:gguf", "license:apache-2.0"], "license": "apache-2.0", "last_modified": "2025-05-12T11:16:51Z"},
            {"id": "../etc/passwd"},
            {"id": "a/b\u{202e}c"}
        ]}});
        let rows = normalize_search(&ans);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["source"], "modelscope");
        assert_eq!(rows[0]["formats"][0], "gguf");
        assert_eq!(rows[0]["url"], "https://www.modelscope.cn/models/Qwen/Qwen3-0.6B-GGUF");
    }

    #[test]
    fn nti119_pasted_addresses() {
        assert_eq!(
            parse_address("https://www.modelscope.cn/models/Qwen/Qwen3-0.6B-GGUF/files")
                .unwrap()
                .id(),
            "Qwen/Qwen3-0.6B-GGUF"
        );
        assert_eq!(
            parse_address("modelscope.cn/models/Qwen/Qwen3-0.6B-GGUF").unwrap().id(),
            "Qwen/Qwen3-0.6B-GGUF"
        );
        for bad in [
            "http://www.modelscope.cn/models/a/b",
            "https://evil.example/models/a/b",
            "https://u:p@modelscope.cn/models/a/b",
            "https://modelscope.cn:444/models/a/b",
            "https://modelscope.cn/datasets/a/b",
            "qwen",
        ] {
            assert!(parse_address(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn nti119_files_without_sha256_or_with_bad_paths_are_dropped() {
        let sha = "a".repeat(64);
        let ans = json!({"Data": {"Files": [
            {"Type": "blob", "Path": "m-Q8_0.gguf", "Size": 10, "Sha256": sha.to_uppercase()},
            {"Type": "blob", "Path": "nohash.gguf", "Size": 10},
            {"Type": "blob", "Path": "../x.gguf", "Size": 10, "Sha256": sha},
            {"Type": "tree", "Path": "dir", "Size": 0, "Sha256": sha},
            {"Type": "blob", "Path": "short.gguf", "Size": 10, "Sha256": "abc"}
        ]}});
        let f = parse_files(&ans);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].path, "m-Q8_0.gguf");
        assert_eq!(f[0].sha256.as_deref(), Some(sha.as_str()));
    }
}
