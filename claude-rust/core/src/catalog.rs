//! File: claude-rust/core/src/catalog.rs
//!
//! Purpose: builds model-catalog search requests (Hugging Face Hub) and turns their answers into CatalogItem rows;
//! also the Ollama pull-name pattern and the "already installed" lookup. Port of claude-ui
//! `src/shared/catalog.ts`; `tests/parity.rs` normalises the same answers with both.
//! Inputs: a source id and a search string typed by the person (untrusted); JSON from the catalog (untrusted).
//! Outputs: a request with a fixed host, and at most 50 normalised rows.
//! Security:
//!  - Hosts are fixed per source and checked again before fetching: https only, exact host, no credentials or
//!    port (CWE-918 SSRF, CWE-319).
//!  - The query is trimmed, capped at 100 UTF-16 units and form-encoded (CWE-74).
//!  - Every field is type-checked and length-capped; links are rebuilt from the id on the expected host instead
//!    of trusting the answer (CWE-601 open redirect).
//!
//! Dependencies: regex, serde_json, url, crate::js.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::LazyLock;
use url::Url;

use crate::js::{js_trim, json_f64, nullish_or, url_search_params, utf16_prefix};

/// Hosts each catalog source may be fetched from.
pub fn catalog_hosts(source: &str) -> &'static [&'static str] {
    match source {
        "ollama" => &["ollama.com"],
        "huggingface" => &["huggingface.co"],
        _ => &[],
    }
}

/// The URL to fetch for one search.
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogRequest {
    pub url: String,
    pub host: &'static str,
}

static HF_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
        .expect("static pattern")
});
static OLLAMA_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}(?:/[a-z0-9][a-z0-9._-]{0,63})?$")
        .expect("static pattern")
});
/// Ollama model reference accepted for a pull: `name`, `name:tag` or `namespace/name:tag`.
pub static OLLAMA_PULL_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[a-z0-9][a-z0-9._-]{0,63}(?:/[a-z0-9][a-z0-9._-]{0,63})?(?::[A-Za-z0-9._-]{1,64})?$",
    )
    .expect("static pattern")
});

/// Builds the search request for `source`.
/// @returns Err for Ollama (no public search API; checked 2026-11-23) and for unknown sources.
pub fn catalog_request(
    source: Option<&Value>,
    query: Option<&Value>,
) -> Result<CatalogRequest, String> {
    let q = match query {
        Some(Value::String(s)) => utf16_prefix(js_trim(s), 100),
        _ => String::new(),
    };
    match source.and_then(Value::as_str) {
        Some("huggingface") => {
            let params = url_search_params(&[
                ("search", &q),
                ("limit", "30"),
                ("sort", "downloads"),
                ("direction", "-1"),
            ]);
            Ok(CatalogRequest {
                url: format!("https://huggingface.co/api/models?{params}"),
                host: "huggingface.co",
            })
        }
        Some("ollama") => {
            Err("Ollama has no public search API; enter a model name to pull it".to_string())
        }
        _ => Err("Unknown catalog source".to_string()),
    }
}

/// Fails unless `url` is plain https on one of the source's fixed hosts.
pub fn assert_catalog_url(source: &str, url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|_| "Invalid URL".to_string())?;
    // SECURITY: https only, exact host match, no credentials or custom ports (CWE-918, CWE-319).
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return Err("Catalog URL must be plain https".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    if !catalog_hosts(source).contains(&host) {
        return Err(format!("Host {host} is not allowed"));
    }
    Ok(())
}

/// One normalised catalog row.
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogItem {
    pub source: String,
    pub id: String,
    pub title: String,
    pub description: String,
    pub downloads: Option<f64>,
    pub updated_at: Option<String>,
    pub url: String,
}

impl CatalogItem {
    pub fn to_value(&self) -> Value {
        json!({
            "source": self.source,
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "downloads": self.downloads.map(crate::js::number_value),
            "updatedAt": self.updated_at,
            "url": self.url,
        })
    }
}

fn text(v: Option<&Value>, max: usize) -> String {
    match v {
        Some(Value::String(s)) => utf16_prefix(s, max),
        _ => String::new(),
    }
}

fn count(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) if json_f64(n).is_finite() && json_f64(n) >= 0.0 => {
            Some(json_f64(n).trunc())
        }
        _ => None,
    }
}

/// Converts a catalog answer into at most 50 rows; malformed rows are dropped.
pub fn normalize_catalog(source: &str, body: &Value) -> Vec<CatalogItem> {
    let empty = Vec::new();
    let rows: &Vec<Value> = match body {
        Value::Array(a) => a,
        Value::Object(o) => match o.get("models") {
            Some(Value::Array(a)) => a,
            _ => &empty,
        },
        _ => &empty,
    };
    let mut out = Vec::new();
    for row in rows.iter().take(50) {
        let Some(r) = row.as_object() else {
            continue;
        };
        if source == "huggingface" {
            let id = text(nullish_or(r.get("id"), r.get("modelId")), 200);
            if !HF_ID.is_match(&id) {
                continue;
            }
            let tags: Vec<String> = match r.get("tags") {
                Some(Value::Array(t)) => t
                    .iter()
                    .filter_map(Value::as_str)
                    .take(6)
                    .map(str::to_string)
                    .collect(),
                _ => vec![],
            };
            let mut parts = vec![text(r.get("pipeline_tag"), 40)];
            parts.extend(tags);
            let description = parts
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            let updated = text(r.get("lastModified"), 40);
            out.push(CatalogItem {
                source: source.to_string(),
                title: id.clone(),
                description: utf16_prefix(&description, 300),
                downloads: count(r.get("downloads")),
                updated_at: if updated.is_empty() {
                    None
                } else {
                    Some(updated)
                },
                url: format!("https://huggingface.co/{id}"),
                id,
            });
        } else {
            let id = text(nullish_or(r.get("name"), r.get("id")), 130).to_lowercase();
            if !OLLAMA_ID.is_match(&id) {
                continue;
            }
            let updated = text(nullish_or(r.get("updated_at"), r.get("updatedAt")), 40);
            // Official models live under /library/; community models are published as namespace/name.
            let url = if id.contains('/') {
                format!("https://ollama.com/{id}")
            } else {
                format!("https://ollama.com/library/{id}")
            };
            out.push(CatalogItem {
                source: source.to_string(),
                title: id.clone(),
                description: text(r.get("description"), 300),
                downloads: count(nullish_or(r.get("pulls"), r.get("downloads"))),
                updated_at: if updated.is_empty() {
                    None
                } else {
                    Some(updated)
                },
                url,
                id,
            });
        }
    }
    out
}

/// Names (without tag) of the models in an Ollama `/api/tags` answer.
pub fn installed_names(tags: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(models) = tags.get("models").and_then(Value::as_array) {
        for m in models {
            if let Some(name) = m.get("name").and_then(Value::as_str) {
                out.insert(name.split(':').next().unwrap_or("").to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_checks_requests() {
        let r = catalog_request(Some(&json!("huggingface")), Some(&json!("  llama 3 "))).unwrap();
        assert_eq!(
            r.url,
            "https://huggingface.co/api/models?search=llama+3&limit=30&sort=downloads&direction=-1"
        );
        assert!(assert_catalog_url("huggingface", &r.url).is_ok());
        assert!(assert_catalog_url("huggingface", "https://huggingface.co:8443/x").is_err());
        assert!(assert_catalog_url("huggingface", "https://evil.example/x").is_err());
        assert!(catalog_request(Some(&json!("ollama")), None).is_err());
    }

    #[test]
    fn normalises_rows() {
        let body = json!([{"id": "org/model", "pipeline_tag": "text-generation", "tags": ["gguf", 3], "downloads": 12.7}, {"id": "bad id"}, 5]);
        let rows = normalize_catalog("huggingface", &body);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].description, "text-generation · gguf");
        assert_eq!(rows[0].downloads, Some(12.0));
        assert_eq!(rows[0].url, "https://huggingface.co/org/model");
    }
}
