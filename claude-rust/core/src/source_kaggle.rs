//! File: claude-rust/core/src/source_kaggle.rs
//! Purpose: the Kaggle Models chip of Discover (plan NTI-123, 2026-12-14): Kaggle's public model search
//!          (`www.kaggle.com/api/v1/models/list`, no key needed) as rows with the publisher, the licence of each
//!          variation, the frameworks offered (GGUF variations and their sizes shown first) and a link to the
//!          model's Kaggle page.
//!
//!          No download: Kaggle lists no SHA-256 for model files (the file list needs a signed-in key and gives
//!          names and sizes only, and downloads are archives), and NEXUS keeps no file from a source other than
//!          Hugging Face without a published SHA-256 (crate::hub_downloads, NIST SI-7). The person downloads on
//!          Kaggle, where its licence is accepted; row NTI-138 covers a token download if a hash source appears.
//! Inputs: search words from the window (checked by crate::hub::parse_query); Kaggle's answer (untrusted JSON).
//! Outputs: Discover rows (source `kaggle`).
//! Security:
//!  - One fixed https address; the words are one URL-encoded query value (CWE-918, CWE-74).
//!  - Model refs are allow-listed (`owner/slug`, `[A-Za-z0-9._-]`) and the page link is built from the checked ref,
//!    never taken from the answer (CWE-601); texts are capped and control characters dropped (CWE-116, CWE-400);
//!    frameworks are mapped to a fixed list; private models are skipped.
//!
//! Dependencies: serde_json, url (already pinned).

use serde_json::{json, Value};

/// Largest answer read (descriptions are long: about 90 KB per model).
pub const MAX_ANSWER_BYTES: usize = 8 << 20;
/// Rows asked for.
const PAGE_SIZE: usize = 20;
/// Variations read per model.
const MAX_INSTANCES: usize = 200;

/// The search address for `words` (empty words list Kaggle's default order).
pub fn search_url(words: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    if !words.trim().is_empty() {
        s.append_pair("search", words.trim());
    }
    s.append_pair("pageSize", &PAGE_SIZE.to_string());
    format!("https://www.kaggle.com/api/v1/models/list?{}", s.finish())
}

/// A Kaggle model ref `owner/slug`: 3 to 120 characters, one `/`, letters, digits, `.`, `_`, `-`.
pub fn check_ref(r: &str) -> Option<&str> {
    let ok = (3..=120).contains(&r.len())
        && r.matches('/').count() == 1
        && !r.starts_with(['/', '.', '-'])
        && !r.ends_with('/')
        && !r.contains("..")
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'));
    ok.then_some(r)
}

/// The model's Kaggle page, built from a checked ref.
pub fn page_url(r: &str) -> Option<String> {
    check_ref(r).map(|r| format!("https://www.kaggle.com/models/{r}"))
}

fn cut(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Kaggle framework names mapped to fixed labels; unknown names are counted as "other".
fn framework_label(f: &str) -> &'static str {
    match f.to_ascii_lowercase().as_str() {
        "gguf" => "GGUF",
        "transformers" => "Transformers",
        "pytorch" => "PyTorch",
        "keras" => "Keras",
        "tensorflow1" | "tensorflow2" | "tensorflow" => "TensorFlow",
        "tflite" => "TFLite",
        "jax" | "flax" => "JAX",
        "onnx" => "ONNX",
        "gemmacpp" => "gemma.cpp",
        "tensorrtllm" => "TensorRT-LLM",
        "maxtext" => "MaxText",
        "pax" => "Pax",
        _ => "other",
    }
}

/// Turns Kaggle's answer into Discover rows.
///
/// Each row: `source: "kaggle"`, `id` (checked ref), `name`, `description` (subtitle), `url` (built page link),
/// `licences` (distinct licence names of its variations), `frameworks`, `gguf` (`[{variation, bytes}]`, smallest
/// first), `likes` (votes), `downloads` 0 (Kaggle gives none), `downloadable: false`.
pub fn normalize(answer: &Value) -> Vec<Value> {
    let mut rows = Vec::new();
    for m in answer
        .get("models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(PAGE_SIZE * 2)
    {
        if m.get("isPrivate").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(r) = m.get("ref").and_then(Value::as_str).and_then(check_ref) else {
            continue;
        };
        let Some(url) = page_url(r) else { continue };
        let mut licences: Vec<String> = Vec::new();
        let mut frameworks: Vec<&'static str> = Vec::new();
        let mut gguf: Vec<(String, u64)> = Vec::new();
        for i in m
            .get("instances")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_INSTANCES)
        {
            let lic = cut(i.get("licenseName"), 60);
            if !lic.is_empty() && !licences.contains(&lic) && licences.len() < 8 {
                licences.push(lic);
            }
            let fw = framework_label(i.get("framework").and_then(Value::as_str).unwrap_or(""));
            if !frameworks.contains(&fw) {
                frameworks.push(fw);
            }
            if fw == "GGUF" {
                let slug = cut(i.get("slug"), 80);
                let bytes = i.get("totalUncompressedBytes").and_then(Value::as_u64).unwrap_or(0);
                if !slug.is_empty() {
                    gguf.push((slug, bytes));
                }
            }
        }
        gguf.sort_by_key(|(_, b)| *b);
        gguf.truncate(12);
        let votes = m.get("voteCount").and_then(Value::as_u64).unwrap_or(0);
        rows.push(json!({
            "source": "kaggle",
            "id": r,
            "name": cut(m.get("title"), 120),
            "author": cut(m.get("author"), 80),
            "description": cut(m.get("subtitle"), 300),
            "url": url,
            "licences": &licences,
            "frameworks": frameworks,
            "gguf": gguf.iter().map(|(s, b)| json!({ "variation": s, "bytes": b })).collect::<Vec<_>>(),
            "likes": votes,
            "downloads": 0,
            // The shared row shape (HubSearchItem) needs these; Kaggle's list does not report them.
            "updatedAt": "",
            "task": "",
            "gated": false,
            "formats": [],
            "license": licences.join(", "),
            "downloadable": false,
        }));
        if rows.len() >= PAGE_SIZE {
            break;
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_address_is_fixed_and_encoded() {
        assert_eq!(search_url(""), "https://www.kaggle.com/api/v1/models/list?pageSize=20");
        let u = search_url("gemma 2b&x=1#y");
        assert!(
            u.starts_with("https://www.kaggle.com/api/v1/models/list?search=gemma+2b%26x%3D1%23y&"),
            "{u}"
        );
        assert_eq!(url::Url::parse(&u).unwrap().host_str(), Some("www.kaggle.com"));
    }

    #[test]
    fn refs_and_links_are_checked() {
        assert_eq!(
            page_url("google/gemma").as_deref(),
            Some("https://www.kaggle.com/models/google/gemma")
        );
        for bad in [
            "google",
            "a/b/c",
            "../x",
            "a/..",
            "a/b?x",
            "https://evil/x",
            "a/b c",
            "/a",
            "a/",
        ] {
            assert!(check_ref(bad).is_none(), "{bad}");
        }
    }

    /// A hostile answer: private rows skipped, bad refs dropped, links built (never copied), controls removed.
    #[test]
    fn answers_are_normalized_defensively() {
        let v = json!({ "models": [
            { "ref": "google/gemma", "title": "Gemma\u{0007}", "subtitle": "s", "author": "Google", "voteCount": 5,
              "url": "https://evil.example/", "instances": [
                { "framework": "gguf", "slug": "2b-it-q8", "licenseName": "Gemma", "totalUncompressedBytes": 3000 },
                { "framework": "gguf", "slug": "2b-it-q4", "licenseName": "Gemma", "totalUncompressedBytes": 1000 },
                { "framework": "pyTorch", "slug": "2b", "licenseName": "Apache 2.0" },
                { "framework": "weird", "slug": "w" } ] },
            { "ref": "x/private", "isPrivate": true },
            { "ref": "../../etc", "title": "bad" },
            { "title": "no ref" } ] });
        let rows = normalize(&v);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r["url"], "https://www.kaggle.com/models/google/gemma");
        assert_eq!(r["name"], "Gemma");
        assert_eq!(r["licences"], json!(["Gemma", "Apache 2.0"]));
        assert_eq!(r["frameworks"], json!(["GGUF", "PyTorch", "other"]));
        assert_eq!(r["gguf"][0]["variation"], "2b-it-q4");
        assert_eq!(r["downloadable"], false);
        assert!(normalize(&json!({"models": "nope"})).is_empty());
    }

    /// NTI-123 real run (opt-in, network): `NEXUS_REAL_KAGGLE=1` searches Kaggle anonymously through the real
    /// catalog client (https only, no redirects) and prints a short JSON summary of the normalized rows.
    #[tokio::test]
    #[ignore]
    async fn real_kaggle_search() {
        use crate::catalog_search::{Fetcher, ReqwestFetcher};
        if std::env::var("NEXUS_REAL_KAGGLE").ok().as_deref() != Some("1") {
            eprintln!("skipped: set NEXUS_REAL_KAGGLE=1");
            return;
        }
        let f = ReqwestFetcher::new().expect("client");
        let mut summary = Vec::new();
        for words in ["gemma", "llama gguf", ""] {
            let reply = f
                .get(search_url(words), std::time::Duration::from_secs(30), MAX_ANSWER_BYTES)
                .await
                .expect("reply");
            assert_eq!(reply.status, 200, "{words}");
            let v: Value = serde_json::from_str(&reply.text).expect("json");
            let rows = normalize(&v);
            assert!(!rows.is_empty(), "{words}: no rows");
            for r in &rows {
                assert!(check_ref(r["id"].as_str().unwrap()).is_some());
                assert!(r["url"].as_str().unwrap().starts_with("https://www.kaggle.com/models/"));
                assert!(
                    crate::links::is_allowed_external(r["url"].as_str().unwrap()),
                    "{}",
                    r["url"]
                );
                assert_eq!(r["downloadable"], false);
            }
            let gguf = rows
                .iter()
                .filter(|r| r["gguf"].as_array().is_some_and(|g| !g.is_empty()))
                .count();
            let licensed = rows
                .iter()
                .filter(|r| r["licences"].as_array().is_some_and(|l| !l.is_empty()))
                .count();
            summary.push(json!({"words": words, "rows": rows.len(), "withGguf": gguf, "withLicence": licensed,
                "first": rows.iter().take(3).map(|r| json!({"id": r["id"], "licences": r["licences"], "frameworks": r["frameworks"], "gguf": r["gguf"]})).collect::<Vec<_>>()}));
        }
        println!("NTI123_SUMMARY {}", serde_json::to_string(&summary).unwrap());
    }
}
