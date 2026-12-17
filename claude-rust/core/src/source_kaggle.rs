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

/// NTI-138: Redacting wrapper for a Kaggle API token (never printed in Debug/Display/logs).
#[derive(Clone)]
pub struct KaggleToken(String);

impl KaggleToken {
    pub fn new(raw: impl Into<String>) -> Result<Self, &'static str> {
        let s = raw.into();
        let t = s.trim();
        if t.is_empty() || t.len() > 512 || t.chars().any(|c| c.is_control()) {
            return Err("bad_token");
        }
        Ok(Self(t.to_string()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for KaggleToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KaggleToken([REDACTED])")
    }
}

impl std::fmt::Display for KaggleToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// NTI-138: Checked specification for a SHA-256-verified Kaggle model download.
#[derive(Debug, Clone)]
pub struct KaggleDownloadSpec {
    pub model_ref: String,
    pub framework: String,
    pub variation: String,
    pub version: u32,
    pub expected_sha256: String,
    pub licence_accepted: bool,
}

/// NTI-138: Receipt emitted after verifying SHA-256 and writing the model file (never contains the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KaggleDownloadReceipt {
    pub model_ref: String,
    pub sha256: String,
    pub bytes: usize,
    pub dest_path: std::path::PathBuf,
}

fn check_slug_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Builds the fixed `https://www.kaggle.com/api/v1/models/.../download` URL after checking
/// `licence_accepted`, `model_ref`, `framework`, `variation`, and `expected_sha256`.
pub fn download_url(spec: &KaggleDownloadSpec) -> Result<String, &'static str> {
    if !spec.licence_accepted {
        return Err("licence_not_accepted");
    }
    let mref = check_ref(&spec.model_ref).ok_or("bad_model_ref")?;
    if !check_slug_part(&spec.framework) || !check_slug_part(&spec.variation) || spec.version == 0 {
        return Err("bad_variation");
    }
    if !crate::lean_check::is_sha256(&spec.expected_sha256) {
        return Err("missing_or_bad_sha256");
    }
    Ok(format!(
        "https://www.kaggle.com/api/v1/models/{mref}/{}/{}/{}/download",
        spec.framework, spec.variation, spec.version
    ))
}

/// Returns the Authorization header ONLY when `target_url` is strictly `https://www.kaggle.com/...`.
/// Refuses any other host or scheme so the token never leaks off-origin (CWE-522 / CWE-200).
pub fn build_auth_header(target_url: &str, token: &KaggleToken) -> Result<String, &'static str> {
    let parsed = url::Url::parse(target_url).map_err(|_| "bad_url")?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("www.kaggle.com") {
        return Err("untrusted_host");
    }
    Ok(format!("Bearer {}", token.as_str()))
}

/// Verifies `bytes` against `spec.expected_sha256` (fail-closed) and writes to `dest_path`
/// only when `licence_accepted == true` and the SHA-256 matches byte-for-byte.
pub fn verify_and_write_download(
    spec: &KaggleDownloadSpec,
    token: &KaggleToken,
    bytes: &[u8],
    dest_path: &std::path::Path,
) -> Result<KaggleDownloadReceipt, &'static str> {
    let url = download_url(spec)?;
    let _auth = build_auth_header(&url, token)?;

    let actual = crate::lean_check::sha256_hex(bytes);
    if actual != spec.expected_sha256 {
        return Err("sha256_mismatch");
    }

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "io_error")?;
    }
    std::fs::write(dest_path, bytes).map_err(|_| "io_error")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(KaggleDownloadReceipt {
        model_ref: spec.model_ref.clone(),
        sha256: actual,
        bytes: bytes.len(),
        dest_path: dest_path.to_path_buf(),
    })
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

    #[test]
    fn nti138_stub_token_download_verifies_sha256_and_refuses_tampered_bytes() {
        let token = KaggleToken::new("kg_stub_secret_token_do_not_leak").expect("token");
        let payload = b"gguf-model-bytes-v1";
        let expected_sha = crate::lean_check::sha256_hex(payload);

        let spec = KaggleDownloadSpec {
            model_ref: "google/gemma-3".into(),
            framework: "gguf".into(),
            variation: "2b-it-q4".into(),
            version: 1,
            expected_sha256: expected_sha.clone(),
            licence_accepted: true,
        };

        let mut dest = std::env::temp_dir();
        dest.push(format!("nexus_nti138_test_{}.gguf", std::process::id()));
        let _ = std::fs::remove_file(&dest);

        let receipt =
            verify_and_write_download(&spec, &token, payload, &dest).expect("verified write");
        assert_eq!(receipt.sha256, expected_sha);
        assert_eq!(receipt.bytes, payload.len());
        assert_eq!(std::fs::read(&dest).unwrap(), payload);

        // Tampered byte must be refused and must not overwrite or create a file.
        let bad_dest = std::env::temp_dir().join(format!("nexus_nti138_bad_{}.gguf", std::process::id()));
        let _ = std::fs::remove_file(&bad_dest);
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0xff;
        assert_eq!(
            verify_and_write_download(&spec, &token, &tampered, &bad_dest).unwrap_err(),
            "sha256_mismatch"
        );
        assert!(!bad_dest.exists());

        let _ = std::fs::remove_file(&dest);
    }

    #[test]
    fn nti138_token_never_leaks_and_is_host_pinned() {
        let raw = "kg_stub_9999_never_log";
        let token = KaggleToken::new(raw).expect("token");
        assert!(!format!("{token:?}").contains(raw));
        assert!(!format!("{token}").contains(raw));

        assert!(build_auth_header("https://www.kaggle.com/api/v1/models/a/b/download", &token).is_ok());
        assert_eq!(
            build_auth_header("https://evil.example/api/v1/models/a/b/download", &token).unwrap_err(),
            "untrusted_host"
        );
        assert_eq!(
            build_auth_header("http://www.kaggle.com/api/v1/models/a/b/download", &token).unwrap_err(),
            "untrusted_host"
        );
    }

    #[test]
    fn nti138_refuses_unaccepted_licence_or_missing_sha256() {
        let spec_no_licence = KaggleDownloadSpec {
            model_ref: "google/gemma-3".into(),
            framework: "gguf".into(),
            variation: "2b-it-q4".into(),
            version: 1,
            expected_sha256: "a".repeat(64),
            licence_accepted: false,
        };
        assert_eq!(download_url(&spec_no_licence).unwrap_err(), "licence_not_accepted");

        let spec_no_hash = KaggleDownloadSpec {
            licence_accepted: true,
            expected_sha256: "not-a-sha256".into(),
            ..spec_no_licence
        };
        assert_eq!(download_url(&spec_no_hash).unwrap_err(), "missing_or_bad_sha256");
    }
}
