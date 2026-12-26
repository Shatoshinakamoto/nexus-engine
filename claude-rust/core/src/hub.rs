//! File: claude-rust/core/src/hub.rs
//!
//! Purpose: the rules behind the Models › Discover page (plan NTI-31, docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md):
//! what the person typed (a keyword, an exact `owner/repo`, or a pasted Hugging Face address), the fixed Hub API
//! addresses for search, repository details, the file list and the model card, and the variant list built from the
//! repository's files with a fit badge per variant. Behaviour follows LM Studio's public Discover docs; nothing was
//! reverse engineered (NTI REA rule). No network code lives here; crate::hub_bridge fetches through
//! crate::catalog_search::Fetcher and crate::hub_downloads downloads.
//! Inputs: text typed or pasted by the person (untrusted); JSON answers from huggingface.co (untrusted).
//! Outputs: validated queries and URLs on the fixed host; at most [`MAX_RESULTS`] search rows and
//! [`MAX_VARIANTS`] variants with type-checked, length-capped fields.
//! Security:
//!  - One fixed host, https only; repo ids, revisions and file paths are matched against allow-list patterns before
//!    they are put into a URL, and every path segment is percent-encoded (CWE-918, CWE-22, CWE-74).
//!  - A pasted address is parsed strictly: https, host exactly `huggingface.co`, no user info or port, only the
//!    `/<owner>/<repo>[/(blob|resolve|tree)/<rev>/<path>]` shapes (CWE-601, CWE-20).
//!  - Answers are type-checked; strings are cut to fixed lengths; counts are capped (CWE-20, CWE-400).
//!  - Pickle-based files (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`) are listed as "not loadable": NEXUS never unpickles
//!    (CWE-502). The model card is returned as plain text for the window to show as text, never as HTML (CWE-79).
//!  - The fit verdict is the same formula as nexus-runtime `fit_facts::verdict` (`nexus-fit`), checked against a
//!    shared fixture in tests, so the badge cannot drift from the runtime's own answer.
//!
//! Dependencies: regex, serde_json, url (already in this crate); no new crates.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Value};
use url::Url;

/// The only host the Discover page talks to.
pub const HUB_HOST: &str = "huggingface.co";
/// Most search rows returned to the window.
pub const MAX_RESULTS: usize = 50;
/// Most variants listed for one repository.
pub const MAX_VARIANTS: usize = 200;
/// Most files read from one repository's file list.
pub const MAX_TREE_FILES: usize = 4_000;
/// Longest search text.
pub const MAX_QUERY_CHARS: usize = 200;
/// Longest model card returned (characters).
pub const MAX_CARD_CHARS: usize = 64 * 1024;

static REPO_PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$").expect("static pattern"));
/// A revision: `main` or another branch-like name, or a 40-hex commit.
static REVISION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}|[0-9a-f]{40})$").expect("static pattern"));
/// One segment of a file path inside a repository.
static PATH_PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._+=@ -]{0,199}$").expect("static pattern"));
static SHA256_HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("static pattern"));
/// Quant labels in GGUF file names: Q4_K_M, Q8_0, IQ4_XS, F16, BF16, Q4_0_4_4, TQ1_0, MXFP4 ...
static QUANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[-_.])((?:I?Q[1-8](?:_[0-9A-Z]{1,2}){0,3})|TQ[12]_0|MXFP4|BF16|F16|F32|FP16|FP32)(?:[-_.]|$)")
        .expect("static pattern")
});
/// Split GGUF sets: `name-00001-of-00003.gguf`.
static GGUF_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*)-(\d{5})-of-(\d{5})\.gguf$").expect("static pattern"));

/// A repository on the Hub, validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoId {
    pub owner: String,
    pub name: String,
}

impl RepoId {
    /// Checks `owner/name`. Neither part may be `.`/`..`-like or start with a dot or dash.
    pub fn parse(text: &str) -> Option<RepoId> {
        let (owner, name) = text.split_once('/')?;
        // SECURITY: allow-list pattern per part; `..` and `--` sequences refused so nothing reads as a path (CWE-22).
        let ok = |p: &str| REPO_PART.is_match(p) && !p.contains("..") && !p.ends_with('.');
        (ok(owner) && ok(name)).then(|| RepoId {
            owner: owner.into(),
            name: name.into(),
        })
    }

    /// `owner/name`.
    pub fn id(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

/// What the person typed into the Discover search box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubQuery {
    /// Free words, searched on the Hub.
    Keyword(String),
    /// An exact repository (`owner/repo` or a pasted repository address).
    Repo(RepoId),
    /// A pasted address of one file: the repository opens with that file's variant selected.
    File {
        repo: RepoId,
        revision: String,
        path: String,
    },
}

/// Checks a path inside a repository: segments of allowed characters, no `.`/`..`, at most 8 levels.
pub fn check_repo_path(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    // SECURITY: no empty, dot or dot-dot segments, no backslashes or drive letters, bounded depth (CWE-22).
    if parts.is_empty() || parts.len() > 8 || path.len() > 512 {
        return None;
    }
    parts
        .iter()
        .all(|p| PATH_PART.is_match(p) && *p != "." && *p != ".." && !p.ends_with(' '))
        .then(|| path.to_string())
}

/// Checks a revision (`main`, a branch-like name or a commit).
pub fn check_revision(rev: &str) -> Option<String> {
    (REVISION.is_match(rev) && !rev.contains("..")).then(|| rev.to_string())
}

/// Reads the search box: a pasted Hugging Face address, an exact `owner/repo`, or keywords.
/// @returns Err with a message for the person when the text cannot be used.
pub fn parse_query(text: &str) -> Result<HubQuery, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("Type a model name, owner/model, or paste a Hugging Face address.".into());
    }
    if t.chars().count() > MAX_QUERY_CHARS {
        return Err(format!("Search text can be at most {MAX_QUERY_CHARS} characters."));
    }
    if t.chars().any(char::is_control) {
        return Err("Search text cannot contain control characters.".into());
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("huggingface.co/") {
        return parse_address(t);
    }
    if !t.contains(' ') && t.matches('/').count() == 1 {
        if let Some(repo) = RepoId::parse(t) {
            return Ok(HubQuery::Repo(repo));
        }
    }
    Ok(HubQuery::Keyword(t.to_string()))
}

/// Parses a pasted address strictly (see the module header).
fn parse_address(t: &str) -> Result<HubQuery, String> {
    let full = if t.to_ascii_lowercase().starts_with("huggingface.co/") {
        format!("https://{t}")
    } else {
        t.to_string()
    };
    let bad = || "Only https://huggingface.co/<owner>/<model> addresses can be opened here.".to_string();
    let u = Url::parse(&full).map_err(|_| bad())?;
    // SECURITY: exact scheme and host, no credentials, no port (CWE-601, CWE-918).
    if u.scheme() != "https"
        || u.host_str() != Some(HUB_HOST)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.port().is_some()
    {
        return Err(bad());
    }
    let segs: Vec<String> = u
        .path_segments()
        .ok_or_else(bad)?
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    if segs.len() < 2 {
        return Err(bad());
    }
    let repo = RepoId::parse(&format!("{}/{}", segs[0], segs[1])).ok_or_else(bad)?;
    if segs.len() == 2 {
        return Ok(HubQuery::Repo(repo));
    }
    match segs[2].as_str() {
        "blob" | "resolve" if segs.len() >= 5 => {
            let revision = check_revision(&segs[3]).ok_or_else(bad)?;
            let path = check_repo_path(&segs[4..].join("/")).ok_or_else(bad)?;
            Ok(HubQuery::File { repo, revision, path })
        }
        "tree" | "blob" | "resolve" | "discussions" | "commits" => Ok(HubQuery::Repo(repo)),
        _ => Err(bad()),
    }
}

/// Decodes `%XX` escapes; refuses invalid UTF-8 and decoded `/`, `\` or control characters (CWE-22, CWE-20).
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.contains('/') && !s.contains('\\') && !s.chars().any(char::is_control)).then_some(s)
}

/// Encodes one path segment for a URL.
fn enc(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// Encodes a checked repository path segment by segment.
fn enc_path(path: &str) -> String {
    path.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// Search sort orders the Hub API offers (LM Studio lists the same choices).
pub fn check_sort(sort: &str) -> Option<&'static str> {
    match sort {
        "downloads" | "" => Some("downloads"),
        "likes" => Some("likes"),
        "lastModified" | "updated" => Some("lastModified"),
        "trending" | "trendingScore" => Some("trendingScore"),
        // NTI-127: newest first.
        "newest" | "createdAt" => Some("createdAt"),
        _ => None,
    }
}

/// Format filters the Discover page offers: Hub library tags.
pub fn check_format(format: &str) -> Option<Option<&'static str>> {
    match format {
        "" | "any" => Some(None),
        "gguf" => Some(Some("gguf")),
        "safetensors" => Some(Some("safetensors")),
        "mlx" => Some(Some("mlx")),
        // NTI-127: more formats NEXUS loads (ONNX, the pre-quantised GPTQ/AWQ/FP8 checkpoints NFL-4 decodes,
        // diffusion pipelines and LoRA adapters), each a Hub tag.
        "onnx" => Some(Some("onnx")),
        "gptq" => Some(Some("gptq")),
        "awq" => Some(Some("awq")),
        "fp8" => Some(Some("fp8")),
        "diffusers" => Some(Some("diffusers")),
        "lora" => Some(Some("lora")),
        _ => None,
    }
}

/// Publishers offered as one-click picks in Discover (NTI-116). These are Hugging Face accounts that publish
/// ready-to-run conversions; `lmstudio-community` is the account LM Studio's own catalog points at, so its models
/// are reachable here without touching LM Studio's Hub (whose terms limit it to LM Studio's software).
pub const PUBLISHER_PICKS: [(&str, &str); 8] = [
    ("lmstudio-community", "GGUF and MLX conversions picked for LM Studio"),
    ("ggml-org", "llama.cpp project's reference GGUFs"),
    ("bartowski", "Wide range of GGUF quantisations"),
    ("unsloth", "GGUF and dynamic quants, often first for new models"),
    ("mlx-community", "MLX conversions for Apple Silicon"),
    ("Qwen", "Qwen models from the publisher"),
    ("google", "Gemma models from the publisher"),
    ("microsoft", "Phi models from the publisher"),
];

/// Checks a publisher (Hub account) name for the `author` filter; same allow-list as a repository part.
/// @returns `Some(None)` for no filter, `Some(Some(name))` for a valid name, `None` for an invalid one.
pub fn check_author(author: &str) -> Option<Option<String>> {
    let a = author.trim();
    if a.is_empty() {
        return Some(None);
    }
    // SECURITY: allow-list pattern; the value is sent as one encoded query parameter (CWE-20, CWE-74).
    (REPO_PART.is_match(a) && !a.contains("..") && !a.ends_with('.')).then(|| Some(a.to_string()))
}

/// A capability filter (NTI-116), mapped to what the Hub can filter on. Vision and embedding use the Hub's task
/// field; tool use and reasoning use tags the uploader chose, so they are best effort and labelled "tagged".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    Vision,
    Embedding,
    ToolUse,
    Reasoning,
    /// NTI-127 modalities beyond LM Studio's chat focus.
    Rerank,
    SpeechToText,
    TextToSpeech,
    ImageGen,
    VideoGen,
}

impl Capability {
    /// The `(parameter, value)` pair added to the Hub search request.
    pub fn param(self) -> (&'static str, &'static str) {
        match self {
            Capability::Vision => ("pipeline_tag", "image-text-to-text"),
            Capability::Embedding => ("pipeline_tag", "feature-extraction"),
            Capability::ToolUse => ("filter", "tool-use"),
            Capability::Reasoning => ("filter", "reasoning"),
            Capability::Rerank => ("pipeline_tag", "text-ranking"),
            Capability::SpeechToText => ("pipeline_tag", "automatic-speech-recognition"),
            Capability::TextToSpeech => ("pipeline_tag", "text-to-speech"),
            Capability::ImageGen => ("pipeline_tag", "text-to-image"),
            Capability::VideoGen => ("pipeline_tag", "text-to-video"),
        }
    }
}

/// Checks the capability filter: `""`/`any`, `vision`, `embedding`, `tools`, `reasoning`.
pub fn check_capability(c: &str) -> Option<Option<Capability>> {
    match c {
        "" | "any" => Some(None),
        "vision" => Some(Some(Capability::Vision)),
        "embedding" => Some(Some(Capability::Embedding)),
        "tools" => Some(Some(Capability::ToolUse)),
        "reasoning" => Some(Some(Capability::Reasoning)),
        "rerank" => Some(Some(Capability::Rerank)),
        "speech-to-text" => Some(Some(Capability::SpeechToText)),
        "text-to-speech" => Some(Some(Capability::TextToSpeech)),
        "image" => Some(Some(Capability::ImageGen)),
        "video" => Some(Some(Capability::VideoGen)),
        _ => None,
    }
}

/// Search options besides the words (NTI-116).
#[derive(Clone, Debug, Default)]
pub struct SearchOpts {
    pub format: Option<&'static str>,
    pub sort: &'static str,
    pub author: Option<String>,
    pub capability: Option<Capability>,
    pub limit: usize,
    /// NTI-127: one licence id (from the licence registry) the source can filter on itself.
    pub licence: Option<String>,
    /// NTI-127: leave out gated (login / licence-click) repositories.
    pub ungated: bool,
}

/// The search request URL on the fixed host. `query` must already be a keyword from [`parse_query`].
pub fn search_url(query: &str, format: Option<&str>, sort: &str, limit: usize) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("search", query);
    if let Some(f) = format {
        s.append_pair("filter", f);
    }
    finish_search(s, sort, limit)
}

/// The search request URL with publisher and capability filters. An empty `query` with an author lists that
/// publisher's models (browsing, as LM Studio's catalog does for its curated account).
///
/// Security: every value goes through the form encoder as one parameter; the host is fixed (CWE-74, CWE-918).
pub fn search_url_with(query: &str, o: &SearchOpts) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    if !query.is_empty() {
        s.append_pair("search", query);
    }
    if let Some(a) = &o.author {
        s.append_pair("author", a);
    }
    if let Some(f) = o.format {
        s.append_pair("filter", f);
    }
    if let Some(c) = o.capability {
        let (k, v) = c.param();
        s.append_pair(k, v);
    }
    if let Some(l) = &o.licence {
        s.append_pair("filter", &format!("license:{l}"));
    }
    if o.ungated {
        s.append_pair("gated", "false");
    }
    let sort = if o.sort.is_empty() { "downloads" } else { o.sort };
    finish_search(s, sort, o.limit)
}

fn finish_search(mut s: url::form_urlencoded::Serializer<'_, String>, sort: &str, limit: usize) -> String {
    s.append_pair("sort", sort);
    s.append_pair("direction", "-1");
    s.append_pair("limit", &limit.clamp(1, MAX_RESULTS).to_string());
    for e in [
        "author",
        "downloads",
        "likes",
        "lastModified",
        "pipeline_tag",
        "gated",
        "tags",
        // NTI-127: parameter count, context length and architecture for the size and fit filters.
        "gguf",
        "safetensors",
    ] {
        s.append_pair("expand[]", e);
    }
    format!("https://{HUB_HOST}/api/models?{}", s.finish())
}

/// Repository details (likes, downloads, licence, gated, last update).
pub fn info_url(repo: &RepoId) -> String {
    format!("https://{HUB_HOST}/api/models/{}/{}", enc(&repo.owner), enc(&repo.name))
}

/// The recursive file list at a revision; each LFS file carries its SHA-256 (`lfs.oid`).
pub fn tree_url(repo: &RepoId, revision: &str) -> String {
    format!(
        "https://{HUB_HOST}/api/models/{}/{}/tree/{}?recursive=true",
        enc(&repo.owner),
        enc(&repo.name),
        enc(revision)
    )
}

/// The model card (README.md) as raw text.
pub fn card_url(repo: &RepoId, revision: &str) -> String {
    format!(
        "https://{HUB_HOST}/{}/{}/raw/{}/README.md",
        enc(&repo.owner),
        enc(&repo.name),
        enc(revision)
    )
}

/// The download address of one file (redirects to the Hub's CDN, checked by crate::hub_downloads).
pub fn resolve_url(repo: &RepoId, revision: &str, path: &str) -> String {
    format!(
        "https://{HUB_HOST}/{}/{}/resolve/{}/{}",
        enc(&repo.owner),
        enc(&repo.name),
        enc(revision),
        enc_path(path)
    )
}

/// The repository page (the "Model Card ↗" button), rebuilt from the validated id (CWE-601).
pub fn page_url(repo: &RepoId) -> String {
    format!("https://{HUB_HOST}/{}/{}", enc(&repo.owner), enc(&repo.name))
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

/// The parameter count a search row reports (NTI-127): the GGUF header total, else the safetensors total.
/// Values above 10 trillion are treated as unknown (no real model is that large; guards the size math).
fn params_of(m: &Value) -> Option<u64> {
    ["gguf", "safetensors"]
        .iter()
        .find_map(|k| m.get(*k).and_then(|g| g.get("total")).and_then(Value::as_u64))
        .filter(|n| *n > 0 && *n <= 10_000_000_000_000)
}

/// Normalises a search answer into at most [`MAX_RESULTS`] rows.
pub fn normalize_search(answer: &Value) -> Vec<Value> {
    let Some(list) = answer.as_array() else { return vec![] };
    list.iter()
        .filter_map(|m| {
            let repo = RepoId::parse(m.get("id").and_then(Value::as_str)?)?;
            let tags: Vec<String> = m
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .take(40)
                        .map(|t| t.chars().take(64).collect())
                        .collect()
                })
                .unwrap_or_default();
            let formats: Vec<&str> = ["gguf", "safetensors", "mlx", "onnx"]
                .into_iter()
                .filter(|f| tags.iter().any(|t| t == f))
                .collect();
            Some(json!({
                "id": repo.id(),
                "source": "huggingface",
                "author": repo.owner,
                "likes": count(m.get("likes")),
                "downloads": count(m.get("downloads")),
                "updatedAt": cut(m.get("lastModified"), 32),
                "task": cut(m.get("pipeline_tag"), 64),
                "gated": m.get("gated").is_some_and(|g| g.as_bool() == Some(true) || g.is_string()),
                "formats": formats,
                "license": tags.iter().find_map(|t| t.strip_prefix("license:")).unwrap_or(""),
                "url": page_url(&repo),
                "params": params_of(m),
                "contextLength": m.get("gguf").and_then(|g| g.get("context_length")).and_then(Value::as_u64),
                "architecture": cut(m.get("gguf").and_then(|g| g.get("architecture")), 32),
            }))
        })
        .take(MAX_RESULTS)
        .collect()
}

/// Normalises repository details.
pub fn normalize_info(repo: &RepoId, info: &Value) -> Value {
    let card = info.get("cardData");
    let field = |key: &str| card.and_then(|c| c.get(key)).and_then(Value::as_str).unwrap_or("");
    // LTX-E26: a card with its own terms says `license: other` and names them in `license_name`.
    let license = match (field("license"), field("license_name")) {
        ("other", name) if !name.is_empty() => name,
        (l, _) => l,
    };
    json!({
        "id": repo.id(),
        "likes": count(info.get("likes")),
        "downloads": count(info.get("downloads")),
        "updatedAt": cut(info.get("lastModified"), 32),
        "task": cut(info.get("pipeline_tag"), 64),
        "gated": info.get("gated").is_some_and(|g| g.as_bool() == Some(true) || g.is_string()),
        "license": license.chars().take(64).collect::<String>(),
        "baseModel": card.and_then(|c| c.get("base_model")).and_then(Value::as_str).map(|s| s.chars().take(128).collect::<String>()),
        "commit": info.get("sha").and_then(Value::as_str).filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        "url": page_url(repo),
    })
}

/// One file of a repository as the tree API lists it, validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoFile {
    pub path: String,
    pub size: u64,
    /// SHA-256 of an LFS file (the Hub's `lfs.oid`); None for small git files.
    pub sha256: Option<String>,
}

/// Reads the tree answer; drops entries with unsafe paths, keeps at most [`MAX_TREE_FILES`].
pub fn parse_tree(answer: &Value) -> Vec<RepoFile> {
    let Some(list) = answer.as_array() else { return vec![] };
    list.iter()
        .filter(|e| e.get("type").and_then(Value::as_str) == Some("file"))
        .filter_map(|e| {
            let path = check_repo_path(e.get("path").and_then(Value::as_str)?)?;
            let size = e.get("size").and_then(Value::as_u64)?;
            let sha256 = e
                .get("lfs")
                .and_then(|l| l.get("oid"))
                .and_then(Value::as_str)
                .filter(|h| SHA256_HEX.is_match(h))
                .map(str::to_string);
            Some(RepoFile { path, size, sha256 })
        })
        .take(MAX_TREE_FILES)
        .collect()
}

/// What a file is for the variant list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Gguf,
    /// A GGUF vision projector (`mmproj-*.gguf`): a companion file, not a model on its own.
    Mmproj,
    Safetensors,
    Nxm,
    /// Pickle-based weights: listed, never loadable (CWE-502).
    Pickle,
    /// Small companion files a safetensors model needs (config, tokenizer).
    Companion,
    Other,
}

/// Classifies a file by its name.
pub fn file_kind(path: &str) -> FileKind {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if name.ends_with(".gguf") {
        if name.contains("mmproj") {
            FileKind::Mmproj
        } else {
            FileKind::Gguf
        }
    } else if name.ends_with(".safetensors") {
        FileKind::Safetensors
    } else if name.ends_with(".nxm") {
        FileKind::Nxm
    } else if [".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"]
        .iter()
        .any(|e| name.ends_with(e))
    {
        FileKind::Pickle
    } else if name.ends_with(".json")
        || name.ends_with(".model")
        || name.ends_with(".tiktoken")
        || name == "merges.txt"
        || name == "vocab.txt"
    {
        FileKind::Companion
    } else {
        FileKind::Other
    }
}

/// The quant label in a GGUF file name, upper case (`Q4_K_M`), or None.
pub fn quant_label(path: &str) -> Option<String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name
        .strip_suffix(".gguf")
        .or_else(|| name.strip_suffix(".GGUF"))
        .unwrap_or(name);
    let stem = GGUF_SPLIT
        .captures(name)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or(stem);
    QUANT
        .captures_iter(stem)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_uppercase())
}

/// Memory-fit verdict for one model on this machine: the exact formula of nexus-runtime
/// `fit_facts::verdict` (resident x 1.10 + KV at ctx + 256 MiB; `fits` within 70 % of available RAM, `tight` up to
/// 85 %, `wont-fit` above). `basis` says which numbers were known.
pub fn fit_verdict(resident: u64, kv_per_token: u64, ctx: u64, available: u64) -> &'static str {
    let kv = kv_per_token.saturating_mul(ctx);
    // SECURITY: u128 math, no overflow on large answers (CWE-190).
    let need = (resident as u128 * 110 / 100) + kv as u128 + (256u128 << 20);
    let avail = available as u128;
    if need * 100 <= avail * 70 {
        "fits"
    } else if need * 100 <= avail * 85 {
        "tight"
    } else {
        "wont-fit"
    }
}

/// The badge text for a verdict (LM Studio's wording style, NEXUS's CPU-first meaning).
pub fn fit_badge(verdict: &str) -> &'static str {
    match verdict {
        "fits" => "Fits this PC",
        "tight" => "Tight fit",
        _ => "Likely too large",
    }
}

/// Builds the variant list of a repository. GGUF files are one variant each (split sets joined); all safetensors
/// shards (+ companions) form one variant; `.nxm` files are one each; pickle files are listed as not loadable.
/// `available` is this computer's available memory, used for the fit badge (basis `file-size`, as `nexus-fit`
/// answers when no header was read). The recommended variant is the largest loadable one that fits.
pub fn variants(files: &[RepoFile], available: Option<u64>, ctx: u64) -> Vec<Value> {
    // (group key, label, kind, files)
    let mut groups: BTreeMap<String, (String, &'static str, Vec<&RepoFile>)> = BTreeMap::new();
    let mut companions: Vec<&RepoFile> = Vec::new();
    let mut mmproj: Vec<&RepoFile> = Vec::new();
    for f in files {
        match file_kind(&f.path) {
            FileKind::Gguf => {
                let name = f.path.rsplit('/').next().unwrap_or(&f.path);
                let key = match GGUF_SPLIT.captures(&f.path) {
                    Some(c) => format!("gguf:{}", &c[1]),
                    None => format!("gguf:{}", f.path),
                };
                let label = quant_label(name).unwrap_or_else(|| "GGUF".into());
                groups.entry(key).or_insert_with(|| (label, "gguf", vec![])).2.push(f);
            }
            FileKind::Mmproj => mmproj.push(f),
            FileKind::Safetensors => {
                let dir = f.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let label = if dir.is_empty() {
                    "safetensors".to_string()
                } else {
                    format!("safetensors ({dir})")
                };
                groups
                    .entry(format!("st:{dir}"))
                    .or_insert_with(|| (label, "safetensors", vec![]))
                    .2
                    .push(f);
            }
            FileKind::Nxm => {
                groups
                    .entry(format!("nxm:{}", f.path))
                    .or_insert_with(|| ("NXM".into(), "nxm", vec![]))
                    .2
                    .push(f);
            }
            FileKind::Pickle => {
                groups
                    .entry(format!("pickle:{}", f.path))
                    .or_insert_with(|| ("pickle".into(), "pickle", vec![]))
                    .2
                    .push(f);
            }
            FileKind::Companion => companions.push(f),
            FileKind::Other => {}
        }
    }
    let mut out: Vec<Value> = groups
        .into_iter()
        .map(|(key, (label, kind, mut fs))| {
            fs.sort_by(|a, b| a.path.cmp(&b.path));
            // A safetensors variant needs its folder's config and tokenizer files too.
            if kind == "safetensors" {
                let dir = key.trim_start_matches("st:");
                for c in &companions {
                    let cdir = c.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    if cdir == dir {
                        fs.push(c);
                    }
                }
            }
            let size: u64 = fs.iter().map(|f| f.size).fold(0u64, u64::saturating_add);
            let loadable = kind != "pickle";
            let verdict = available.filter(|_| loadable).map(|a| fit_verdict(size, 0, ctx, a));
            let name = fs.first().map(|f| f.path.rsplit('/').next().unwrap_or(&f.path).to_string()).unwrap_or_default();
            json!({
                "id": key,
                "label": label,
                "kind": kind,
                "name": name,
                "sizeBytes": size,
                "files": fs.iter().map(|f| json!({"path": f.path, "size": f.size, "sha256": f.sha256})).collect::<Vec<_>>(),
                "loadable": loadable,
                "note": if loadable { Value::Null } else { json!("Pickle file: NEXUS never loads these (they can run code).") },
                "fit": verdict.map(|v| json!({"verdict": v, "badge": fit_badge(v), "basis": "file-size", "ctx": ctx})),
                "recommended": false,
            })
        })
        .take(MAX_VARIANTS)
        .collect();
    // Vision projectors ride along with every GGUF variant so a vision model loads whole.
    if !mmproj.is_empty() {
        for v in out.iter_mut().filter(|v| v["kind"] == "gguf") {
            v["projectors"] = json!(mmproj
                .iter()
                .map(|f| json!({"path": f.path, "size": f.size, "sha256": f.sha256}))
                .collect::<Vec<_>>());
        }
    }
    // Recommended: the largest loadable variant whose verdict is "fits".
    if let Some(i) = out
        .iter()
        .enumerate()
        .filter(|(_, v)| v["fit"]["verdict"] == "fits")
        .max_by_key(|(_, v)| v["sizeBytes"].as_u64().unwrap_or(0))
        .map(|(i, _)| i)
    {
        out[i]["recommended"] = json!(true);
    }
    // Largest first is less useful than quality order; LM Studio lists small to large.
    out.sort_by_key(|v| (v["kind"] == "pickle", v["sizeBytes"].as_u64().unwrap_or(0)));
    out
}

/// The model card as plain text, cut to [`MAX_CARD_CHARS`]; YAML front matter removed (it is shown as fields).
pub fn card_text(raw: &str) -> String {
    let body = match raw.strip_prefix("---\n") {
        Some(rest) => rest
            .split_once("\n---")
            .map(|(_, b)| b.trim_start_matches(['\n', '-']))
            .unwrap_or(raw),
        None => raw,
    };
    // SECURITY: control characters other than newline and tab removed; the window renders this as text (CWE-79).
    body.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(MAX_CARD_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nti116_publisher_and_capability_filters() {
        let o = SearchOpts {
            format: Some("gguf"),
            sort: "downloads",
            author: check_author("lmstudio-community").unwrap(),
            capability: check_capability("vision").unwrap(),
            limit: 20,
            ..Default::default()
        };
        let u = search_url_with("", &o);
        assert!(u.starts_with("https://huggingface.co/api/models?author=lmstudio-community&filter=gguf"), "{u}");
        assert!(u.contains("pipeline_tag=image-text-to-text") && !u.contains("search="), "{u}");
        let t = search_url_with("qwen", &SearchOpts { capability: Some(Capability::ToolUse), limit: 5, ..Default::default() });
        assert!(t.contains("search=qwen") && t.contains("filter=tool-use") && t.contains("sort=downloads"), "{t}");
        // SECURITY: hostile author names never reach the URL (CWE-74).
        for bad in ["a&b=c", "../x", "a/b", "x.", "-x", "a b"] {
            assert_eq!(check_author(bad), None, "{bad}");
        }
        assert_eq!(check_author(" "), Some(None));
        assert_eq!(check_capability("shell"), None);
        for (p, _) in PUBLISHER_PICKS {
            assert!(check_author(p).unwrap().is_some(), "{p}");
        }
    }

    #[test]
    fn nti127_more_formats_modalities_licence_and_size_fields() {
        for f in ["onnx", "gptq", "awq", "fp8", "diffusers", "lora"] {
            assert_eq!(check_format(f), Some(Some(f)), "{f}");
        }
        assert_eq!(check_format("pickle"), None);
        assert_eq!(check_sort("newest"), Some("createdAt"));
        for (c, v) in [
            ("rerank", "text-ranking"),
            ("speech-to-text", "automatic-speech-recognition"),
            ("text-to-speech", "text-to-speech"),
            ("image", "text-to-image"),
            ("video", "text-to-video"),
        ] {
            assert_eq!(check_capability(c).unwrap().unwrap().param(), ("pipeline_tag", v), "{c}");
        }
        let o = SearchOpts { licence: Some("mit".into()), ungated: true, limit: 5, ..Default::default() };
        let u = search_url_with("qwen", &o);
        assert!(u.contains("filter=license%3Amit") && u.contains("gated=false"), "{u}");
        assert!(u.contains("expand%5B%5D=gguf") && u.contains("expand%5B%5D=safetensors"), "{u}");
        let rows = normalize_search(&json!([
            {"id": "a/gguf", "gguf": {"total": 7615616512u64, "context_length": 131072, "architecture": "qwen2"}},
            {"id": "a/st", "safetensors": {"total": 494032768u64}},
            {"id": "a/huge", "safetensors": {"total": u64::MAX}},
            {"id": "a/none"}
        ]));
        assert_eq!(rows[0]["params"], 7615616512u64);
        assert_eq!(rows[0]["contextLength"], 131072);
        assert_eq!(rows[0]["architecture"], "qwen2");
        assert_eq!(rows[1]["params"], 494032768u64);
        assert_eq!(rows[2]["params"], Value::Null, "absurd counts are unknown");
        assert_eq!(rows[3]["params"], Value::Null);
    }

    #[test]
    fn query_kinds() {
        assert_eq!(
            parse_query("qwen coder").unwrap(),
            HubQuery::Keyword("qwen coder".into())
        );
        assert_eq!(
            parse_query("Qwen/Qwen2.5-0.5B-Instruct-GGUF").unwrap(),
            HubQuery::Repo(RepoId {
                owner: "Qwen".into(),
                name: "Qwen2.5-0.5B-Instruct-GGUF".into()
            })
        );
        assert_eq!(
            parse_query(
                "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/blob/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
            )
            .unwrap(),
            HubQuery::File {
                repo: RepoId {
                    owner: "Qwen".into(),
                    name: "Qwen2.5-0.5B-Instruct-GGUF".into()
                },
                revision: "main".into(),
                path: "qwen2.5-0.5b-instruct-q4_k_m.gguf".into()
            }
        );
        assert!(matches!(parse_query("huggingface.co/a/b").unwrap(), HubQuery::Repo(_)));
        assert!(matches!(
            parse_query("https://huggingface.co/a/b/tree/main").unwrap(),
            HubQuery::Repo(_)
        ));
    }

    #[test]
    fn hostile_addresses_are_refused() {
        for bad in [
            "https://evil.example/Qwen/x",
            "https://huggingface.co.evil.example/a/b",
            "https://user:pw@huggingface.co/a/b",
            "https://huggingface.co:8443/a/b",
            "http://huggingface.co/a/b",
            "https://huggingface.co/a/b/blob/main/..%2F..%2Fetc%2Fpasswd",
            "https://huggingface.co/a/b/blob/main/../../x.gguf",
            "https://huggingface.co/a/b/resolve/main/%2e%2e/x",
            "https://huggingface.co/../b",
            "https://huggingface.co/a/b/settings",
            "https://huggingface.co/a",
            "javascript:alert(1)",
        ] {
            // Refused, or at most the bare repository: never a file outside it.
            match parse_query(bad) {
                Ok(HubQuery::File { path, .. }) => panic!("{bad} gave file {path}"),
                Ok(HubQuery::Repo(r)) => assert_eq!(r.id(), "a/b", "{bad}"),
                _ => {}
            }
        }
        assert!(RepoId::parse("../etc").is_none());
        assert!(RepoId::parse("a/..").is_none());
        assert!(RepoId::parse("-a/b").is_none());
        assert!(check_repo_path("a/../b").is_none());
        assert!(check_repo_path("/abs").is_none());
        assert!(check_repo_path("a\\b").is_none());
        assert!(check_revision("main").is_some());
        assert!(check_revision("../x").is_none());
        assert!(parse_query(&"x".repeat(201)).is_err());
        assert!(parse_query("a\u{7}b").is_err());
    }

    #[test]
    fn urls_stay_on_the_fixed_host() {
        let r = RepoId::parse("Qwen/Qwen2.5-0.5B-Instruct-GGUF").unwrap();
        for u in [
            info_url(&r),
            tree_url(&r, "main"),
            card_url(&r, "main"),
            resolve_url(&r, "main", "sub dir/a+b.gguf"),
            search_url("a&b=c", Some("gguf"), "downloads", 999),
        ] {
            let p = Url::parse(&u).unwrap();
            assert_eq!(p.host_str(), Some(HUB_HOST));
            assert_eq!(p.scheme(), "https");
        }
        assert!(resolve_url(&r, "main", "sub dir/a+b.gguf").ends_with("/resolve/main/sub%20dir/a%2Bb.gguf"));
        assert!(search_url("a&b=c", None, "likes", 999).contains("search=a%26b%3Dc"));
        assert!(search_url("x", None, "likes", 999).contains("limit=50"));
    }

    #[test]
    fn quant_labels() {
        for (n, q) in [
            ("qwen2.5-0.5b-instruct-q4_k_m.gguf", "Q4_K_M"),
            ("Llama-3.2-1B-Instruct-Q8_0.gguf", "Q8_0"),
            ("model-IQ4_XS.gguf", "IQ4_XS"),
            ("model.f16.gguf", "F16"),
            ("gemma-BF16-00001-of-00002.gguf", "BF16"),
            ("Qwen3-Q4_K_M-00001-of-00003.gguf", "Q4_K_M"),
        ] {
            assert_eq!(quant_label(n).as_deref(), Some(q), "{n}");
        }
        assert_eq!(quant_label("model.gguf"), None);
    }

    #[test]
    fn variants_group_and_flag() {
        let sha = |c: char| Some(c.to_string().repeat(64));
        let files = vec![
            RepoFile {
                path: "m-Q4_K_M.gguf".into(),
                size: 4 << 30,
                sha256: sha('a'),
            },
            RepoFile {
                path: "m-Q8_0.gguf".into(),
                size: 8 << 30,
                sha256: sha('b'),
            },
            RepoFile {
                path: "big/m-F16-00001-of-00002.gguf".into(),
                size: 8 << 30,
                sha256: sha('c'),
            },
            RepoFile {
                path: "big/m-F16-00002-of-00002.gguf".into(),
                size: 8 << 30,
                sha256: sha('d'),
            },
            RepoFile {
                path: "mmproj-m-f16.gguf".into(),
                size: 600 << 20,
                sha256: sha('e'),
            },
            RepoFile {
                path: "pytorch_model.bin".into(),
                size: 1 << 30,
                sha256: sha('f'),
            },
            RepoFile {
                path: "model.safetensors".into(),
                size: 2 << 30,
                sha256: sha('1'),
            },
            RepoFile {
                path: "config.json".into(),
                size: 900,
                sha256: None,
            },
            RepoFile {
                path: "README.md".into(),
                size: 900,
                sha256: None,
            },
        ];
        let v = variants(&files, Some(12 << 30), 4096);
        let labels: Vec<&str> = v.iter().map(|x| x["label"].as_str().unwrap()).collect();
        assert_eq!(labels, ["safetensors", "Q4_K_M", "Q8_0", "F16", "pickle"]);
        let f16 = v.iter().find(|x| x["label"] == "F16").unwrap();
        assert_eq!(f16["files"].as_array().unwrap().len(), 2);
        assert_eq!(f16["sizeBytes"], json!(16u64 << 30));
        assert_eq!(f16["fit"]["verdict"], "wont-fit");
        let st = v.iter().find(|x| x["kind"] == "safetensors").unwrap();
        assert_eq!(st["files"].as_array().unwrap().len(), 2, "config.json rides along");
        let pk = v.iter().find(|x| x["kind"] == "pickle").unwrap();
        assert_eq!(pk["loadable"], false);
        assert!(pk["fit"].is_null());
        // 12 GiB available: 4 GiB fits (4.4+0.25 <= 8.4), 8 GiB tight (9.05 <= 10.2) -> Q4_K_M is the largest "fits".
        let rec: Vec<&str> = v
            .iter()
            .filter(|x| x["recommended"] == true)
            .map(|x| x["label"].as_str().unwrap())
            .collect();
        assert_eq!(rec, ["Q4_K_M"]);
        assert_eq!(
            v.iter().find(|x| x["label"] == "Q8_0").unwrap()["fit"]["verdict"],
            "tight"
        );
        assert!(v.iter().find(|x| x["label"] == "Q4_K_M").unwrap()["projectors"].is_array());
    }

    /// The badge must match nexus-fit: the same cases as nexus-runtime `fit_facts::tests::verdict_bands` and the
    /// shared fixture `claude-rust/parity/fit-verdict-cases.json` (checked by both crates).
    #[test]
    fn verdict_matches_nexus_fit_fixture() {
        let gib = 1u64 << 30;
        assert_eq!(fit_verdict(gib, 0, 0, 16 * gib), "fits");
        assert_eq!(fit_verdict(10 * gib, 0, 0, 16 * gib), "tight");
        assert_eq!(fit_verdict(15 * gib, 0, 0, 16 * gib), "wont-fit");
        assert_eq!(fit_verdict(u64::MAX, u64::MAX, u64::MAX, 16 * gib), "wont-fit");
        let text = include_str!("../../parity/fit-verdict-cases.json");
        let cases: Value = serde_json::from_str(text).unwrap();
        let list = cases["cases"].as_array().unwrap();
        assert!(list.len() >= 20);
        for c in list {
            let got = fit_verdict(
                c["resident"].as_u64().unwrap(),
                c["kvPerToken"].as_u64().unwrap(),
                c["ctx"].as_u64().unwrap(),
                c["available"].as_u64().unwrap(),
            );
            assert_eq!(got, c["verdict"].as_str().unwrap(), "{c}");
        }
    }

    #[test]
    fn search_rows_are_checked() {
        let a = json!([
            {"id": "Qwen/Qwen2.5-0.5B-Instruct-GGUF", "likes": 171, "downloads": 757812, "lastModified": "2024-09-20T06:20:24.000Z", "pipeline_tag": "text-generation", "tags": ["gguf", "license:apache-2.0"]},
            {"id": "../../etc", "likes": 1},
            {"id": 5},
            {"id": "a/b", "likes": "x", "pipeline_tag": "<script>"},
        ]);
        let rows = normalize_search(&a);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["formats"], json!(["gguf"]));
        assert_eq!(rows[0]["license"], "apache-2.0");
        assert_eq!(rows[1]["likes"], 0);
        assert_eq!(rows[1]["url"], "https://huggingface.co/a/b");
    }

    #[test]
    fn card_text_strips_front_matter_and_controls() {
        assert_eq!(card_text("---\nlicense: x\n---\n# Hi\u{1b}[31m"), "# Hi[31m");
        assert_eq!(card_text("plain").len(), 5);
    }
}
