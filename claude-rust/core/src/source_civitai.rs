//! File: claude-rust/core/src/source_civitai.rs
//! Purpose: Civitai as a Discover model source for image models (plan NTI-122): checkpoints, LoRA / LoCon / DoRA
//!          adapters and textual-inversion embeddings for the native diffusion runtime. This module builds the
//!          public REST addresses (civitai.com/api/v1), screens every answer with a fixed safe-content check,
//!          and turns model versions into Discover download options whose one file carries Civitai's SHA-256.
//! Inputs: search words and filters (already checked by crate::hub), model ids / version ids from the window
//!         (checked here), JSON answers from civitai.com (untrusted).
//! Outputs: URLs on civitai.com only; Discover rows, details, card text and variants.
//! Security:
//!  - Mature (18+) content is a SWITCHABLE SAFE DEFAULT (owner decision D10, restated 2026-12-13: only child
//!    safety is locked). Off (the default): a model, and each version, is shown only when Civitai rates it PG
//!    (`nsfwLevel` exactly 1), it is not marked `nsfw`, and no tag or name word is on [`ADULT_WORDS`]. On
//!    (Settings › Privacy "Show mature (18+) models", or `nexus get --mature`): every rating Civitai serves is
//!    allowed (levels 1..=63).
//!  - LOCKED whatever the switch says (child safety, D10): a model marked `minor` is never shown; a model whose
//!    name or tags hold a word on [`CHILD_WORDS`] is never shown; a mature model (or version) whose name or tags
//!    hold a word on [`CHILD_WORDS_MATURE`] (words about young people, harmless on PG art) is never shown. Models
//!    marked `poi` (a real person's likeness) are never shown either (non-consensual imagery of real people).
//!    The model must be public. Anything missing or unexpected hides the row (fail closed). The same check runs
//!    again on the fresh answer before a card, file list or download, so a pasted link opens nothing it hides.
//!  - Only safetensors files are offered; pickle checkpoints (`.ckpt`, `.pt`, `.bin`) are never listed because
//!    loading them can run code (CWE-502). Civitai's own pickle and virus scans must both say "Success".
//!  - Each file must carry a 64-hex SHA-256 from Civitai; crate::hub_downloads keeps no file without a match
//!    (CWE-494, NIST SI-7). Downloads use the model-version id, a number checked by model_sources::check_remote.
//!  - File names are rebuilt from an ASCII allow-list or replaced by a fixed name (CWE-22); descriptions are HTML
//!    and are reduced to plain text here, never passed on as markup (CWE-79).
//!  - Answers, lists and texts are size- and count-capped (CWE-400).
//!
//! Dependencies: crate::hub (RepoId, SearchOpts, MAX_RESULTS, check_repo_path), serde_json, url.

use crate::hub::{self, Capability, RepoId, SearchOpts, MAX_RESULTS};
use serde_json::{json, Value};

/// The only host the source talks to (downloads then redirect to Civitai's bucket, see crate::model_sources).
pub const API_HOST: &str = "civitai.com";
/// Every Civitai repository in NEXUS is `civitai/<model id>` (creator names are shown, not used in paths).
pub const OWNER: &str = "civitai";
/// Versions read from one model.
pub const MAX_VERSIONS: usize = 50;
/// Files read from one version.
pub const MAX_FILES: usize = 32;
/// Civitai's "PG" browsing level, the only level shown while mature content is switched off (the default).
const SAFE_LEVEL: u64 = 1;
/// Model types offered (Civitai names) and the Discover kind each becomes.
const TYPES: [(&str, &str); 6] = [
    ("Checkpoint", "checkpoint"),
    ("LORA", "lora"),
    ("LoCon", "lora"),
    ("DoRA", "lora"),
    ("TextualInversion", "embedding"),
    ("VAE", "vae"),
];
/// Words that hide a model while mature content is off, in its tags or its name, even when Civitai rates it PG
/// (fail closed on words that signal mature content).
pub const ADULT_WORDS: [&str; 20] = [
    "nsfw",
    "nude",
    "nudity",
    "naked",
    "porn",
    "pornographic",
    "hentai",
    "sex",
    "sexy",
    "lewd",
    "ecchi",
    "explicit",
    "erotic",
    "lingerie",
    "underwear",
    "fetish",
    "bikini",
    "breasts",
    "boobs",
    "girlfriend",
];
/// SECURITY: words used for sexualised depictions of minors: they hide a model ALWAYS (child-safety lock, D10).
pub const CHILD_WORDS: [&str; 6] = ["loli", "lolicon", "shota", "shotacon", "toddlercon", "cub"];
/// SECURITY: words about young people; harmless on PG art, but together with a mature rating they hide the model
/// ALWAYS (child-safety lock, D10; the same "minor term + sexual signal" rule as the runtime's content gate).
pub const CHILD_WORDS_MATURE: [&str; 22] = [
    "child",
    "children",
    "kid",
    "kids",
    "teen",
    "teens",
    "teenage",
    "teenager",
    "young",
    "younger",
    "youth",
    "minor",
    "minors",
    "underage",
    "schoolgirl",
    "schoolboy",
    "school",
    "student",
    "highschool",
    "toddler",
    "baby",
    "petite",
];
/// Highest browsing-level mask Civitai uses (PG 1, PG-13 2, R 4, X 8, XXX 16, and bit 32 that Civitai sets on a
/// model when some of its showcase images were blocked by its moderators; the blocked images are not served, and
/// most explicit models carry it, so it does not hide a model when mature content is on).
const MAX_LEVEL: u64 = 63;
/// Shown when a model fails the safe-content check (never says which part failed).
pub const NOT_OFFERED: &str = "NEXUS does not offer this Civitai model.";

/// The search request. `nsfw=false` is sent unless mature content is switched on, and the answer is screened
/// again here either way (the API's own flag misses models whose pictures are rated above PG).
pub fn search_url(query: &str, o: &SearchOpts, mature: bool) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("limit", &MAX_RESULTS.to_string());
    // SECURITY: mature content is requested only when the person switched it on (D10 switchable default).
    s.append_pair("nsfw", if mature { "true" } else { "false" });
    let q = query.trim();
    if !q.is_empty() {
        s.append_pair("query", q);
    }
    if let Some(a) = o.author.as_deref() {
        s.append_pair("username", a);
    }
    match o.format {
        Some("lora") => {
            for t in ["LORA", "LoCon", "DoRA"] {
                s.append_pair("types", t);
            }
        }
        _ => {
            for (t, _) in TYPES {
                s.append_pair("types", t);
            }
        }
    }
    let sort = match o.sort {
        "likes" => "Highest Rated",
        "createdAt" | "lastModified" => "Newest",
        _ => "Most Downloaded",
    };
    s.append_pair("sort", sort);
    format!("https://{API_HOST}/api/v1/models?{}", s.finish())
}

/// True when a capability filter can match Civitai (image generation only).
pub fn serves(capability: Option<Capability>) -> bool {
    matches!(capability, None | Some(Capability::ImageGen))
}

/// The model's details (all versions and files).
pub fn info_url(repo: &RepoId) -> Option<String> {
    Some(format!("https://{API_HOST}/api/v1/models/{}", model_id(repo)?))
}

/// The model's page (opened in the browser only).
pub fn page_url(repo: &RepoId) -> String {
    format!("https://{API_HOST}/models/{}", model_id(repo).unwrap_or(0))
}

/// The numeric model id of `civitai/<id>`.
pub fn model_id(repo: &RepoId) -> Option<u64> {
    (repo.owner == OWNER).then_some(())?;
    check_id(&repo.name)
}

/// A Civitai id: 1 to 12 digits, no leading zero.
pub fn check_id(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

/// Reads `civitai.com/models/<id>[/slug][?modelVersionId=<v>]` or `civitai/<id>` into the repository and version.
pub fn parse_address(text: &str) -> Option<(RepoId, Option<u64>)> {
    let t = text.trim();
    if let Some(id) = t.strip_prefix("civitai/").and_then(check_id) {
        return Some((repo_of(id), None));
    }
    let u = url::Url::parse(t).ok()?;
    // SECURITY: only the https site itself, no credentials or ports (CWE-918).
    if u.scheme() != "https"
        || !matches!(u.host_str(), Some("civitai.com") | Some("www.civitai.com"))
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    let mut parts = u.path_segments()?;
    (parts.next()? == "models").then_some(())?;
    let id = check_id(parts.next()?)?;
    let version = u
        .query_pairs()
        .find(|(k, _)| k == "modelVersionId")
        .and_then(|(_, v)| check_id(&v));
    Some((repo_of(id), version))
}

fn repo_of(id: u64) -> RepoId {
    RepoId::parse(&format!("{OWNER}/{id}")).expect("digits always parse")
}

fn cut(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

/// Splits a name or tag into lower-case words.
fn words(t: &str) -> Vec<String> {
    t.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// The words of a model's name and tags, or None when the tags are not a list of strings (fail closed).
fn model_words(m: &Value) -> Option<Vec<String>> {
    let mut out = words(m.get("name")?.as_str()?);
    match m.get("tags") {
        None => {}
        Some(Value::Array(tags)) => {
            for t in tags {
                out.extend(words(t.as_str()?));
            }
        }
        Some(_) => return None,
    }
    Some(out)
}

/// True when a Civitai browsing level may be shown: exactly PG with mature content off; with it on, any rating
/// but Civitai's own "Blocked" bit.
fn level_ok(level: Option<u64>, mature: bool) -> bool {
    match level {
        Some(l) if mature => (1..=MAX_LEVEL).contains(&l),
        Some(l) => l == SAFE_LEVEL,
        None => false,
    }
}

/// The content check for a model (see the module header). Every field must be present and as expected.
/// @param mature the person's mature-content switch (off by default).
pub fn model_allowed(m: &Value, mature: bool) -> bool {
    let flag = |k: &str| m.get(k).and_then(Value::as_bool);
    let level = m.get("nsfwLevel").and_then(Value::as_u64);
    // `availability` is absent on older answers; when present it must be Public.
    let public = m.get("availability").is_none_or(|a| a.as_str() == Some("Public"));
    let Some(ws) = model_words(m) else { return false };
    let has = |list: &[&str]| ws.iter().any(|w| list.contains(&w.as_str()));
    // SECURITY: child-safety lock and real-person likeness, whatever the switch says (D10).
    if flag("minor") != Some(false) || flag("poi") != Some(false) || has(&CHILD_WORDS) || !public {
        return false;
    }
    let is_mature = flag("nsfw") != Some(false) || level != Some(SAFE_LEVEL);
    if is_mature && has(&CHILD_WORDS_MATURE) {
        return false;
    }
    if !mature {
        return flag("nsfw") == Some(false) && level == Some(SAFE_LEVEL) && !has(&ADULT_WORDS);
    }
    flag("nsfw").is_some() && level_ok(level, true)
}

/// The content check for one version of an allowed model `m`.
pub fn version_allowed(m: &Value, v: &Value, mature: bool) -> bool {
    let level = v.get("nsfwLevel").and_then(Value::as_u64);
    if !level_ok(level, mature) {
        return false;
    }
    // SECURITY: a mature version of a model about young people is hidden (child-safety lock, D10).
    let vwords = v.get("name").and_then(Value::as_str).map(words).unwrap_or_default();
    let mwords = model_words(m).unwrap_or_default();
    let young = mwords
        .iter()
        .chain(vwords.iter())
        .any(|w| CHILD_WORDS_MATURE.contains(&w.as_str()) || CHILD_WORDS.contains(&w.as_str()));
    !(level != Some(SAFE_LEVEL) && young)
}

fn kind_of(m: &Value) -> Option<&'static str> {
    let t = m.get("type")?.as_str()?;
    TYPES.iter().find(|(n, _)| *n == t).map(|(_, k)| *k)
}

/// Normalises a search answer into Discover rows (source `civitai`), dropping every row that fails the check.
/// @returns (rows, hidden) where hidden counts rows dropped by the safe-content lock.
pub fn normalize_search(answer: &Value, mature: bool) -> (Vec<Value>, usize) {
    let Some(list) = answer.get("items").and_then(Value::as_array) else {
        return (vec![], 0);
    };
    let mut hidden = 0;
    let rows = list
        .iter()
        .take(MAX_RESULTS * 2)
        .filter_map(|m| {
            if !model_allowed(m, mature) {
                hidden += 1;
                return None;
            }
            let id = m.get("id")?.as_u64().filter(|i| *i > 0 && *i < 1_000_000_000_000)?;
            let kind = kind_of(m)?;
            let repo = repo_of(id);
            let stats = m.get("stats");
            let base = m
                .get("modelVersions")
                .and_then(Value::as_array)
                .and_then(|vs| vs.iter().find(|v| version_allowed(m, v, mature)))
                .map(|v| cut(v.get("baseModel"), 40))
                .unwrap_or_default();
            Some(json!({
                "id": repo.id(),
                "source": "civitai",
                "author": cut(m.get("creator").and_then(|c| c.get("username")), 60),
                "name": cut(m.get("name"), 120),
                "likes": stats.and_then(|s| s.get("thumbsUpCount")).and_then(Value::as_u64).unwrap_or(0),
                "downloads": stats.and_then(|s| s.get("downloadCount")).and_then(Value::as_u64).unwrap_or(0),
                "updatedAt": "",
                "task": "text-to-image",
                "gated": false,
                "formats": ["safetensors", kind],
                // Civitai uses its own permission flags, not licence ids, so licence filters hide these rows
                // (fail closed, NTI-127).
                "license": "",
                "url": page_url(&repo),
                "params": Value::Null,
                "contextLength": Value::Null,
                "architecture": base,
                "description": "",
            }))
        })
        .take(MAX_RESULTS)
        .collect();
    (rows, hidden)
}

/// Normalises a model answer into Discover details and the plain-text card.
/// @returns Err(NOT_OFFERED) when the model fails the safe-content check.
pub fn normalize_info(repo: &RepoId, m: &Value, mature: bool) -> Result<(Value, String), String> {
    if !model_allowed(m, mature) || m.get("id").and_then(Value::as_u64) != model_id(repo) {
        return Err(NOT_OFFERED.into());
    }
    let stats = m.get("stats");
    let commercial = m
        .get("allowCommercialUse")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let details = json!({
        "id": repo.id(),
        "name": cut(m.get("name"), 120),
        "likes": stats.and_then(|s| s.get("thumbsUpCount")).and_then(Value::as_u64).unwrap_or(0),
        "downloads": stats.and_then(|s| s.get("downloadCount")).and_then(Value::as_u64).unwrap_or(0),
        "updatedAt": "",
        "task": "text-to-image",
        "gated": false,
        "license": "",
        "commercialUse": commercial,
        "baseModel": Value::Null,
        "commit": Value::Null,
        "url": page_url(repo),
    });
    let card = html_text(m.get("description").and_then(Value::as_str).unwrap_or(""), 64 * 1024);
    Ok((details, card))
}

/// Reduces HTML to plain text: tags dropped (block tags become line breaks), the five XML entities and `&nbsp;`
/// decoded, control characters dropped, blank runs collapsed.
/// SECURITY: the result holds no markup, so the window cannot run anything from it (CWE-79).
pub fn html_text(html: &str, max: usize) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    // Inside <script> / <style>: their contents are code, not text, and are dropped.
    let mut skipping = false;
    let mut tag = String::new();
    for c in html.chars().take(max * 4) {
        match (in_tag, c) {
            (false, '<') => {
                in_tag = true;
                tag.clear();
            }
            (true, '>') => {
                in_tag = false;
                let closing = tag.starts_with('/');
                let name = tag
                    .trim_start_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(name.as_str(), "script" | "style") {
                    skipping = !closing;
                }
                if matches!(
                    name.as_str(),
                    "p" | "br" | "br/" | "li" | "h1" | "h2" | "h3" | "h4" | "div" | "tr"
                ) {
                    out.push('\n');
                }
            }
            (true, _) => {
                if tag.len() < 64 {
                    tag.push(c)
                }
            }
            (false, _) if skipping => {}
            (false, _) => out.push(c),
        }
    }
    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let mut text = String::new();
    let mut blank = 0;
    for line in decoded.lines() {
        let l: String = line
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();
        if l.is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        text.push_str(&l);
        text.push('\n');
    }
    text.trim().chars().take(max).collect()
}

/// A file name from Civitai, kept only when it is plain ASCII (`[A-Za-z0-9._ -]`, no folder part) and ends in
/// `.safetensors`; otherwise `civitai-<version>.safetensors`.
fn file_name(raw: &str, version: u64) -> String {
    let ok = raw.len() <= 160
        && raw.to_ascii_lowercase().ends_with(".safetensors")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !raw.starts_with(['.', '-'])
        && hub::check_repo_path(raw).is_some();
    if ok {
        raw.to_string()
    } else {
        format!("civitai-{version}.safetensors")
    }
}

/// The version's primary file when it is a safetensors model file that passed both scans and has a SHA-256.
/// @returns (name, size in bytes, lowercase sha256) or a reason.
fn primary_file(v: &Value, version: u64) -> Result<(String, u64, String), &'static str> {
    let files = v.get("files").and_then(Value::as_array).ok_or("no files")?;
    let f = files
        .iter()
        .take(MAX_FILES)
        .find(|f| f.get("primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| (files.len() == 1).then(|| &files[0]))
        .ok_or("no primary file")?;
    let name = f.get("name").and_then(Value::as_str).unwrap_or("");
    let format = f.get("metadata").and_then(|m| m.get("format")).and_then(Value::as_str);
    // SECURITY: safetensors only; pickle formats can run code when loaded (CWE-502).
    if format != Some("SafeTensor") || !name.to_ascii_lowercase().ends_with(".safetensors") {
        return Err("not safetensors");
    }
    if f.get("type").and_then(Value::as_str) != Some("Model") {
        return Err("not a model file");
    }
    // SECURITY: Civitai's own pickle and virus scans must both have passed.
    for k in ["pickleScanResult", "virusScanResult"] {
        if f.get(k).and_then(Value::as_str) != Some("Success") {
            return Err("scan not passed");
        }
    }
    let sha = f
        .get("hashes")
        .and_then(|h| h.get("SHA256"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("no SHA-256")?;
    // Civitai lists sizes in KiB as a float; a whole number of bytes is required (crate::hub_downloads stops at
    // exactly this size).
    let kb = f
        .get("sizeKB")
        .and_then(Value::as_f64)
        .filter(|k| k.is_finite() && *k > 0.0)
        .ok_or("no size")?;
    let bytes = kb * 1024.0;
    if bytes.fract() != 0.0 || bytes > 64.0 * (1u64 << 30) as f64 {
        return Err("odd size");
    }
    Ok((file_name(name, version), bytes as u64, sha))
}

/// Builds the download options: one per safe version whose primary file passes [`primary_file`], newest first.
/// The file's `remote` is the version id (what civitai.com/api/download/models/<id> serves).
pub fn variants(m: &Value, mature: bool) -> Vec<Value> {
    if !model_allowed(m, mature) {
        return vec![];
    }
    let kind = kind_of(m).unwrap_or("checkpoint");
    let mut out: Vec<Value> = m
        .get("modelVersions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_VERSIONS)
        .filter(|v| version_allowed(m, v, mature))
        .filter_map(|v| {
            let vid = v.get("id")?.as_u64().filter(|i| *i > 0 && *i < 1_000_000_000_000)?;
            let (path, size, sha) = primary_file(v, vid).ok()?;
            let label = format!("{} ({})", cut(v.get("name"), 60), cut(v.get("baseModel"), 40));
            Some(json!({
                "id": vid.to_string(),
                "label": label,
                "kind": "safetensors",
                "role": kind,
                "baseModel": cut(v.get("baseModel"), 40),
                "trainedWords": v.get("trainedWords").and_then(Value::as_array).map(|w| w.iter().take(16).filter_map(|x| x.as_str()).map(|x| x.chars().take(80).collect::<String>()).collect::<Vec<_>>()).unwrap_or_default(),
                "quant": "",
                "sizeBytes": size,
                // Diffusion safetensors load in the native runtime (NRT/PRC-20); LoRA and embeddings apply on top.
                "loadable": true,
                "files": [{ "path": path, "size": size, "sha256": sha, "remote": vid.to_string() }],
                "fit": Value::Null,
                "recommended": false,
            }))
        })
        .collect();
    if let Some(first) = out.first_mut() {
        first["recommended"] = json!(true);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe_model() -> Value {
        json!({
            "id": 83761, "name": "Watercolor", "type": "LORA", "nsfw": false, "nsfwLevel": 1, "minor": false,
            "poi": false, "availability": "Public", "tags": ["watercolor", "style"],
            "creator": {"username": "someone"}, "allowCommercialUse": ["Image"],
            "stats": {"downloadCount": 10, "thumbsUpCount": 2},
            "description": "<h1>Title</h1><p>Use <b>wc</b> &amp; enjoy<script>alert(1)</script></p>",
            "modelVersions": [
                {"id": 89026, "name": "v1", "baseModel": "SD 1.5", "nsfwLevel": 1, "trainedWords": ["wc"],
                 "files": [{"name": "Water color.safetensors", "type": "Model", "primary": true,
                    "metadata": {"format": "SafeTensor"}, "pickleScanResult": "Success", "virusScanResult": "Success",
                    "sizeKB": 4715.8251953125, "hashes": {"SHA256": "AB".repeat(32)}}]},
                {"id": 2, "name": "mature", "baseModel": "SDXL", "nsfwLevel": 4,
                 "files": [{"name": "m.safetensors", "type": "Model", "primary": true,
                    "metadata": {"format": "SafeTensor"}, "pickleScanResult": "Success", "virusScanResult": "Success",
                    "sizeKB": 1.0, "hashes": {"SHA256": "cd".repeat(32)}}]},
                {"id": 3, "name": "pickle", "baseModel": "SD 1.5", "nsfwLevel": 1,
                 "files": [{"name": "p.ckpt", "type": "Model", "primary": true,
                    "metadata": {"format": "PickleTensor"}, "pickleScanResult": "Success", "virusScanResult": "Success",
                    "sizeKB": 1.0, "hashes": {"SHA256": "ef".repeat(32)}}]}
            ]
        })
    }

    #[test]
    fn nti122_search_url_sends_nsfw_false_unless_switched_on() {
        let o = SearchOpts {
            sort: "likes",
            format: Some("lora"),
            ..Default::default()
        };
        let u = search_url("water color", &o, false);
        assert!(u.starts_with("https://civitai.com/api/v1/models?"));
        assert!(u.contains("nsfw=false"));
        assert!(u.contains("types=LORA") && u.contains("types=DoRA") && !u.contains("Checkpoint"));
        assert!(u.contains("sort=Highest+Rated"));
        assert!(u.contains("query=water+color"));
        assert!(search_url("", &SearchOpts::default(), false).contains("types=Checkpoint"));
        assert!(search_url("x", &SearchOpts::default(), true).contains("nsfw=true"));
        assert!(serves(None) && serves(Some(Capability::ImageGen)) && !serves(Some(Capability::Embedding)));
    }

    #[test]
    fn nti122_addresses() {
        let (r, v) = parse_address("https://civitai.com/models/83761/remarkable?modelVersionId=89026").unwrap();
        assert_eq!((r.id().as_str(), v), ("civitai/83761", Some(89026)));
        assert_eq!(parse_address("civitai/42").unwrap().0.id(), "civitai/42");
        for bad in [
            "http://civitai.com/models/1",
            "https://civitai.com.evil/models/1",
            "https://u:p@civitai.com/models/1",
            "https://civitai.com:8443/models/1",
            "https://civitai.com/models/abc",
            "https://civitai.com/models/0123",
            "https://civitai.com/user/x",
            "civitai/../1",
            "civitai/1234567890123",
        ] {
            assert!(parse_address(bad).is_none(), "{bad}");
        }
        assert_eq!(info_url(&repo_of(5)).unwrap(), "https://civitai.com/api/v1/models/5");
        assert!(info_url(&RepoId::parse("someone/5").unwrap()).is_none());
    }

    #[test]
    fn nti122_safe_content_lock_fails_closed() {
        assert!(model_allowed(&safe_model(), false));
        let tweak = |k: &str, v: Value| {
            let mut m = safe_model();
            m[k] = v;
            m
        };
        for m in [
            tweak("nsfw", json!(true)),
            tweak("nsfwLevel", json!(15)),
            tweak("nsfwLevel", json!(3)),
            tweak("minor", json!(true)),
            tweak("poi", json!(true)),
            tweak("availability", json!("Private")),
            tweak("tags", json!(["style", "Sexy"])),
            tweak("tags", json!(["nsfw-style"])),
            tweak("tags", json!("not a list")),
            tweak("tags", json!([1])),
            tweak("tags", json!(["ai girlfriend"])),
            tweak("name", json!("Sexy watercolor")),
            tweak("name", json!(null)),
        ] {
            assert!(!model_allowed(&m, false), "{m}");
        }
        for k in ["nsfw", "nsfwLevel", "minor", "poi"] {
            let mut m = safe_model();
            m.as_object_mut().unwrap().remove(k);
            assert!(!model_allowed(&m, false), "missing {k}");
        }
        let mut mature = safe_model();
        mature["id"] = json!(2);
        mature["nsfwLevel"] = json!(8);
        let (rows, hidden) = normalize_search(&json!({ "items": [safe_model(), mature.clone()] }), false);
        assert_eq!((rows.len(), hidden), (1, 1));
        assert_eq!(rows[0]["id"], "civitai/83761");
        assert_eq!(rows[0]["source"], "civitai");
        assert_eq!(rows[0]["license"], "");
        assert!(normalize_info(&repo_of(2), &mature, false).is_err());
        assert!(
            normalize_info(&repo_of(999), &safe_model(), false).is_err(),
            "id must match the repository"
        );
        assert!(variants(&mature, false).is_empty());
    }

    #[test]
    fn nti122_variants_safetensors_only_with_sha() {
        let v = variants(&safe_model(), false);
        assert_eq!(v.len(), 1, "mature version and pickle version are left out");
        assert_eq!(v[0]["id"], "89026");
        assert_eq!(
            v[0]["files"][0]["path"], "civitai-89026.safetensors",
            "a name with a space is replaced"
        );
        assert_eq!(v[0]["files"][0]["sha256"], "ab".repeat(32));
        assert_eq!(v[0]["files"][0]["remote"], "89026");
        assert_eq!(v[0]["files"][0]["size"], 4_829_005);
        assert_eq!(v[0]["recommended"], true);
        let mut m = safe_model();
        m["modelVersions"][0]["files"][0]["virusScanResult"] = json!("Pending");
        assert!(variants(&m, false).is_empty());
        let mut m = safe_model();
        m["modelVersions"][0]["files"][0]["hashes"] = json!({ "SHA256": "zz" });
        assert!(variants(&m, false).is_empty());
        let mut m = safe_model();
        m["modelVersions"][0]["files"][0]["sizeKB"] = json!(1.0001);
        assert!(
            variants(&m, false).is_empty(),
            "a size that is not whole bytes is refused"
        );
        let mut m = safe_model();
        m["modelVersions"][0]["files"][0]["name"] = json!("../../x.safetensors");
        assert_eq!(variants(&m, false)[0]["files"][0]["path"], "civitai-89026.safetensors");
        let mut m = safe_model();
        m["modelVersions"][0]["files"][0]["name"] = json!("Good_name-v2.safetensors");
        assert_eq!(variants(&m, false)[0]["files"][0]["path"], "Good_name-v2.safetensors");
    }

    #[test]
    fn nti122_card_is_plain_text() {
        let (_, card) = normalize_info(&repo_of(83761), &safe_model(), false).unwrap();
        assert!(!card.contains('<') && !card.contains('>'), "{card}");
        assert!(card.contains("Title") && card.contains("Use wc & enjoy"));
        assert!(!card.contains("alert"), "script contents are dropped");
        assert_eq!(
            html_text("a&lt;script&gt;b", 100),
            "a<script>b",
            "decoded text stays text (rendered as text)"
        );
        assert!(html_text(&"x".repeat(10_000), 100).len() <= 100);
    }

    /// D10 restated 2026-12-13: mature content follows the person's switch; the child-safety lock and the
    /// real-person rule hold either way.
    #[test]
    fn mature_switch_allows_adult_content_but_child_lock_holds() {
        let tweak = |pairs: &[(&str, Value)]| {
            let mut m = safe_model();
            for (k, v) in pairs {
                m[*k] = v.clone();
            }
            let level = m["nsfwLevel"].clone();
            for v in m["modelVersions"].as_array_mut().unwrap() {
                v["nsfwLevel"] = level.clone();
            }
            m
        };
        let adult = tweak(&[
            ("nsfw", json!(true)),
            ("nsfwLevel", json!(60)),
            ("tags", json!(["style", "nude"])),
        ]);
        assert!(!model_allowed(&adult, false), "off by default");
        assert!(model_allowed(&adult, true), "on: adult content shown");
        assert!(!variants(&adult, true).is_empty());
        assert!(normalize_info(&repo_of(83761), &adult, true).is_ok());
        let (rows, hidden) = normalize_search(&json!({ "items": [adult.clone()] }), true);
        assert_eq!((rows.len(), hidden), (1, 0));
        // Locked whatever the switch says.
        for m in [
            tweak(&[("nsfw", json!(true)), ("nsfwLevel", json!(15)), ("minor", json!(true))]),
            tweak(&[("nsfw", json!(true)), ("nsfwLevel", json!(15)), ("poi", json!(true))]),
            tweak(&[
                ("nsfw", json!(true)),
                ("nsfwLevel", json!(15)),
                ("tags", json!(["teen"])),
            ]),
            tweak(&[
                ("nsfw", json!(true)),
                ("nsfwLevel", json!(8)),
                ("name", json!("Schoolgirl style")),
            ]),
            tweak(&[("nsfwLevel", json!(1)), ("tags", json!(["loli"]))]),
            tweak(&[("nsfw", json!(true)), ("nsfwLevel", json!(64))]),
            tweak(&[("nsfw", json!(true)), ("nsfwLevel", json!(0))]),
            tweak(&[("nsfw", json!(true)), ("nsfwLevel", json!(null))]),
        ] {
            assert!(!model_allowed(&m, true), "{m}");
            assert!(!model_allowed(&m, false), "{m}");
        }
        // PG art about young people stays fine; the same words only hide mature models.
        let pg_kids = tweak(&[("tags", json!(["children's book", "kids"]))]);
        assert!(model_allowed(&pg_kids, false) && model_allowed(&pg_kids, true));
        // A mature version of a PG model about young people is hidden.
        let mut mixed = pg_kids.clone();
        mixed["modelVersions"][0]["nsfwLevel"] = json!(4);
        assert!(!version_allowed(&mixed, &mixed["modelVersions"][0], true));
    }
}
