// =============================================================================
// File: crates/nexus-runtime/src/open_knowledge.rs
// Purpose: Section A-8 / KNOW-01..04 — license-aware open-knowledge catalog
//          loader, keyword/category search, fail-closed training/share licence
//          gate, multi-format live feed importers (`fpb.json`, Markdown lists,
//          Open Textbook Library JSON, HTML `<a href>` ebook catalogs, Internet
//          Archive JSON API), and one-button JSONL manifest exporter.
// Security & Legal Controls:
//   - Fails closed on `verify-per-file`, `unknown`, and `NoDerivs` (`-ND`)
//     licences for training or hub redistribution (aligns with `NXDB-79`/`85`).
//   - Blocks non-commercial (`CC-BY-NC-*`) sources unless explicitly opted in.
//   - Enforces URL scheme `https://`, rejects `..` traversal & control chars,
//     and bounds catalog/import sizes (`CWE-20`, `CWE-22`, `CWE-400`).
// Dependencies: `serde`, `serde_json`.
// =============================================================================

//! License-gated open-knowledge catalog search, multi-format feed importers, and ingestion planning (`KNOW-01..04`).

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// Expected catalog schema tag.
pub const CATALOG_SCHEMA: &str = "nexus-open-knowledge-catalog/v1";
/// Maximum entries loaded from a catalog or feed import (`CWE-400`).
pub const MAX_CATALOG_SOURCES: usize = 10_000;
/// Maximum non-empty rows accepted from a user-selected JSONL dataset manifest.
/// The manifest is metadata only. It never downloads or executes a dataset.
pub const MAX_DATASET_MANIFEST_ROWS: usize = 50_000;
/// Maximum bytes in one JSONL manifest row (`CWE-400`).
pub const MAX_DATASET_MANIFEST_LINE_BYTES: usize = 1 << 20;

/// User-selected destination for matched open-knowledge sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestDestination {
    /// Fetch and store locally only (no indexing or dataset export).
    DownloadOnly,
    /// Index cleaned passages into a category database (`catdb` / `NXDB`).
    IndexKnowledgeDb,
    /// Emit a training JSONL dataset alongside a mandatory per-source licence manifest.
    PrepareTrainingJsonl,
}

/// Policy enforced before selecting sources for download, indexing, or training.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LicensePolicy {
    /// Allow `CC-BY-NC-*` / `commercial_ok: false` verified licences.
    pub allow_non_commercial: bool,
    /// Reject unverified / `verify-per-file` / `unknown` licences.
    pub require_verified_license: bool,
}

impl Default for LicensePolicy {
    fn default() -> Self {
        Self {
            allow_non_commercial: false,
            require_verified_license: true,
        }
    }
}

/// Root document of `registry/open-knowledge-sources-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenKnowledgeCatalog {
    pub schema: String,
    pub updated: String,
    pub sources: Vec<KnowledgeSource>,
}

/// One catalog entry with explicit licence and provenance metadata.
///
/// `license` is always the licence that gates use: for a code repository or a link list it is the licence of the
/// texts or data themselves (often `verify-per-file`), never the repository's own code licence (KNOW-14,
/// 2026-12-26). The optional fields say what a recorded licence covers and when it was read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSource {
    pub id: String,
    pub title: String,
    pub url: String,
    pub format: String,
    pub category: String,
    pub keywords: Vec<String>,
    pub license: String,
    pub license_verified: bool,
    pub commercial_ok: bool,
    /// What `license` covers: `content` (the works themselves) or `list` (only the list of links; each linked
    /// work has its own licence, given in `content_licence`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence_scope: Option<String>,
    /// For `list` entries: the licence of the linked works (usually `verify-per-file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_licence: Option<String>,
    /// Licence of the code repository or website that describes the content, shown for information only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_licence: Option<String>,
    /// Date (YYYY-MM-DD) the licence was read from the source; absent when it was not re-checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence_recorded: Option<String>,
    pub notes: String,
}

/// Planned action entry emitted for user confirmation (or opt-in auto-queue).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestPlan {
    pub destination: IngestDestination,
    pub require_confirmation: bool,
    pub accepted_ids: Vec<String>,
    pub refused: Vec<(String, String)>,
}

/// Error returned while validating a catalog or feed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    BadJson,
    BadCsv,
    WrongSchema,
    TooManySources,
    /// A manifest row (1-based count of non-empty rows) is longer than `MAX_DATASET_MANIFEST_LINE_BYTES`.
    LineTooLong(usize),
    InsecureUrl(String),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadJson => write!(f, "invalid open-knowledge catalog JSON"),
            Self::BadCsv => write!(f, "invalid open-knowledge dataset manifest CSV"),
            Self::WrongSchema => write!(f, "unexpected catalog schema"),
            Self::TooManySources => write!(
                f,
                "catalog exceeds the limit ({MAX_CATALOG_SOURCES} sources, {MAX_DATASET_MANIFEST_ROWS} manifest rows); nothing was imported"
            ),
            Self::LineTooLong(row) => write!(
                f,
                "manifest row {row} is longer than {MAX_DATASET_MANIFEST_LINE_BYTES} bytes; nothing was imported"
            ),
            Self::InsecureUrl(id) => write!(f, "source '{id}' must use https://"),
        }
    }
}

impl std::error::Error for CatalogError {}

/// Parses and validates an open-knowledge catalog document.
pub fn parse_catalog(json: &str) -> Result<OpenKnowledgeCatalog, CatalogError> {
    let cat: OpenKnowledgeCatalog =
        serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    if cat.schema != CATALOG_SCHEMA {
        return Err(CatalogError::WrongSchema);
    }
    if cat.sources.len() > MAX_CATALOG_SOURCES {
        return Err(CatalogError::TooManySources);
    }
    for s in &cat.sources {
        if !is_safe_https_url(&s.url) {
            return Err(CatalogError::InsecureUrl(s.id.clone()));
        }
    }
    Ok(cat)
}

/// Checks whether a source satisfies `policy` for `destination`.
///
/// - Training (`PrepareTrainingJsonl`) always refuses NoDerivs (`-ND` / `NoDerivs`) and
///   always requires a verified licence regardless of `policy.require_verified_license`.
pub fn check_license(
    src: &KnowledgeSource,
    policy: LicensePolicy,
    destination: IngestDestination,
) -> Option<&'static str> {
    let upper = src.license.to_ascii_uppercase();
    if destination == IngestDestination::PrepareTrainingJsonl
        && (upper.contains("-ND") || upper.contains("NODERIVS"))
    {
        return Some("no_derivatives");
    }
    // A link list's licence covers the list (titles and links), not the books or files it points to, so a list
    // never passes the training rule on its own licence: each linked item needs its own check (CWE-1059 honesty).
    if destination == IngestDestination::PrepareTrainingJsonl
        && src.licence_scope.as_deref() == Some("list")
    {
        return Some("list_licence_only");
    }
    let needs_verified =
        policy.require_verified_license || destination == IngestDestination::PrepareTrainingJsonl;
    if needs_verified
        && (!src.license_verified || src.license == "verify-per-file" || src.license == "unknown")
    {
        return Some("license_unverified");
    }
    if !policy.allow_non_commercial && !src.commercial_ok {
        return Some("non_commercial_only");
    }
    None
}

/// Searches catalog entries by case-insensitive keyword and optional exact category.
pub fn search_sources<'a>(
    catalog: &'a OpenKnowledgeCatalog,
    query: &str,
    category: Option<&str>,
) -> Vec<&'a KnowledgeSource> {
    let q = query.trim().to_ascii_lowercase();
    catalog
        .sources
        .iter()
        .filter(|s| {
            if let Some(cat) = category {
                let c = cat.trim();
                if !c.is_empty() && !s.category.eq_ignore_ascii_case(c) {
                    return false;
                }
            }
            if q.is_empty() {
                return true;
            }
            s.title.to_ascii_lowercase().contains(&q)
                || s.id.to_ascii_lowercase().contains(&q)
                || s.category.to_ascii_lowercase().contains(&q)
                || s.license.to_ascii_lowercase().contains(&q)
                || s.keywords
                    .iter()
                    .any(|k| k.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

/// Builds a gated ingestion plan for selected source IDs.
pub fn build_ingest_plan(
    catalog: &OpenKnowledgeCatalog,
    selected_ids: &[&str],
    destination: IngestDestination,
    policy: LicensePolicy,
    auto_approved: bool,
) -> IngestPlan {
    let mut accepted_ids = Vec::new();
    let mut refused = Vec::new();
    for &id in selected_ids {
        let Some(src) = catalog.sources.iter().find(|s| s.id == id) else {
            refused.push((id.to_string(), "unknown_source".to_string()));
            continue;
        };
        if let Some(reason) = check_license(src, policy, destination) {
            refused.push((id.to_string(), reason.to_string()));
            continue;
        }
        if !accepted_ids.contains(&src.id) {
            accepted_ids.push(src.id.clone());
        }
    }
    IngestPlan {
        destination,
        require_confirmation: !auto_approved,
        accepted_ids,
        refused,
    }
}

/// Emits deterministic JSONL manifest rows for all accepted sources in `plan` (`KNOW-04`).
/// Refused sources are never emitted.
pub fn export_ingest_manifest_jsonl(catalog: &OpenKnowledgeCatalog, plan: &IngestPlan) -> String {
    let mut lines = Vec::with_capacity(plan.accepted_ids.len());
    for id in &plan.accepted_ids {
        let Some(src) = catalog.sources.iter().find(|s| &s.id == id) else {
            continue;
        };
        let row = serde_json::json!({
            "id": src.id,
            "title": src.title,
            "url": src.url,
            "format": src.format,
            "category": src.category,
            "license": src.license,
            "license_verified": src.license_verified,
            "commercial_ok": src.commercial_ok,
            "licence_scope": src.licence_scope.as_deref().unwrap_or("content"),
            "content_licence": src.content_licence,
            "licence_recorded": src.licence_recorded,
            "destination": plan.destination,
            "require_confirmation": plan.require_confirmation,
        });
        lines.push(row.to_string());
    }
    lines.join("\n")
}

/// Imports `- [Title](https://...)` entries from `EbookFoundation/free-programming-books`
/// and `EbookFoundation/free-science-books` Markdown lists (`KNOW-03`).
///
/// Linked third-party books carry their own licences, so imported entries are marked
/// `verify-per-file` (`license_verified: false`, `commercial_ok: false`).
///
/// # Errors
/// `TooManySources` when the list holds more than `MAX_CATALOG_SOURCES` entries (nothing is imported then).
pub fn import_fpb_markdown(
    markdown: &str,
    category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let cat = category.trim().to_ascii_lowercase();
    let mut section_kw: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let mut seen_urls = HashSet::new();

    for raw_line in markdown.lines() {
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("### ") {
            let kw = slug_token(rest);
            if !kw.is_empty() {
                if section_kw.len() >= 2 {
                    section_kw.truncate(1);
                }
                section_kw.push(kw);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("## ") {
            section_kw.clear();
            let kw = slug_token(rest);
            if !kw.is_empty() {
                section_kw.push(kw);
            }
            continue;
        }
        let Some(item) = line.strip_prefix("* ").or_else(|| line.strip_prefix("- ")) else {
            continue;
        };
        let Some((title, url, tail)) = parse_md_link_with_tail(item) else {
            continue;
        };
        if !is_safe_https_url(url) || !seen_urls.insert(url.to_string()) {
            continue;
        }
        let fmt_tag = detect_inline_format(tail);
        let id = format!("fpb-{}-{:08x}", slug_token(title), fnv1a_32(url.as_bytes()));
        let mut keywords = vec![cat.clone()];
        keywords.extend(section_kw.iter().cloned());
        if fmt_tag != "linked-book" {
            keywords.push(fmt_tag.to_string());
        }
        keywords.retain(|k| !k.is_empty());
        keywords.dedup();
        out.push(KnowledgeSource {
            id,
            title: title.trim().to_string(),
            url: url.trim().to_string(),
            format: fmt_tag.to_string(),
            category: cat.clone(),
            keywords,
            license: "verify-per-file".to_string(),
            license_verified: false,
            commercial_ok: false,
            notes: "Imported from EbookFoundation Markdown catalog (index CC-BY-4.0 / CC0-1.0); verify individual book licence before training or redistribution.".to_string(),
            ..Default::default()
        });
    }
    Ok(out)
}

/// Imports entries from `EbookFoundation/free-programming-books-search` `fpb.json`
/// (`{"type":"root","children":[{"type":"books","children":[{"language":{"code":"en"}, "sections":[...]}]}]}`).
pub fn import_fpb_json(
    json: &str,
    language_filter: Option<&str>,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let val: serde_json::Value = serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    let mut out = Vec::new();
    let mut seen_urls = HashSet::new();
    let Some(groups) = val.get("children").and_then(|v| v.as_array()) else {
        return Err(CatalogError::WrongSchema);
    };
    for grp in groups {
        let gtype = grp.get("type").and_then(|v| v.as_str()).unwrap_or("books");
        let Some(langs) = grp.get("children").and_then(|v| v.as_array()) else {
            continue;
        };
        for lang_node in langs {
            let lang_code = lang_node
                .get("language")
                .and_then(|l| l.get("code"))
                .and_then(|c| c.as_str())
                .unwrap_or("en");
            if let Some(want) = language_filter {
                if !lang_code.eq_ignore_ascii_case(want.trim()) {
                    continue;
                }
            }
            if let Some(sections) = lang_node.get("sections").and_then(|s| s.as_array()) {
                for sec in sections {
                    collect_fpb_section(sec, gtype, lang_code, &mut seen_urls, &mut out);
                    if out.len() >= MAX_CATALOG_SOURCES {
                        return Err(CatalogError::TooManySources);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn collect_fpb_section(
    sec: &serde_json::Value,
    group_type: &str,
    lang_code: &str,
    seen_urls: &mut HashSet<String>,
    out: &mut Vec<KnowledgeSource>,
) {
    if out.len() >= MAX_CATALOG_SOURCES {
        return;
    }
    let sec_name = sec.get("section").and_then(|v| v.as_str()).unwrap_or("");
    let sec_kw = slug_token(sec_name);
    if let Some(entries) = sec.get("entries").and_then(|v| v.as_array()) {
        for e in entries {
            if out.len() >= MAX_CATALOG_SOURCES {
                return;
            }
            let title = e.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
            let url = e.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
            if title.is_empty() || !is_safe_https_url(url) || !seen_urls.insert(url.to_string()) {
                continue;
            }
            let author = e
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let notes_vec: Vec<&str> = e
                .get("notes")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let joined_notes = notes_vec.join(", ");
            let fmt = detect_inline_format(&joined_notes);
            let mut keywords = vec![
                "programming".to_string(),
                group_type.to_ascii_lowercase(),
                lang_code.to_ascii_lowercase(),
            ];
            if !sec_kw.is_empty() {
                keywords.push(sec_kw.clone());
            }
            keywords.dedup();
            let note_suffix = if author.is_empty() {
                String::new()
            } else {
                format!(" Author: {author}.")
            };
            out.push(KnowledgeSource {
                id: format!("fpbj-{}-{:08x}", slug_token(title), fnv1a_32(url.as_bytes())),
                title: title.to_string(),
                url: url.to_string(),
                format: fmt.to_string(),
                category: "programming".to_string(),
                keywords,
                license: "verify-per-file".to_string(),
                license_verified: false,
                commercial_ok: false,
                notes: format!(
                    "Imported from EbookFoundation fpb.json (CC-BY-4.0 index).{note_suffix} Verify individual book licence before training."
                ),
                ..Default::default()
            });
        }
    }
    if let Some(subs) = sec.get("subsections").and_then(|v| v.as_array()) {
        for sub in subs {
            collect_fpb_section(sub, group_type, lang_code, seen_urls, out);
        }
    }
}

/// Imports textbooks from Open Textbook Library (`open.umn.edu/opentextbooks/textbooks.json`
/// or single-book `/textbooks/<id>.json`).
///
/// Maps OTL license names directly to SPDX tags and enforces fail-closed `NoDerivs` handling.
pub fn import_otl_json(json: &str) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let val: serde_json::Value = serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    let data = val.get("data").ok_or(CatalogError::WrongSchema)?;
    let items: Vec<&serde_json::Value> = if let Some(arr) = data.as_array() {
        arr.iter().collect()
    } else if data.is_object() {
        vec![data]
    } else {
        return Err(CatalogError::WrongSchema);
    };
    let mut out = Vec::new();
    for item in items {
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        let id_num = item.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if id_num == 0 || title.is_empty() {
            continue;
        }
        // Prefer an https PDF/eBook/Online format URL, falling back to canonical OTL https URL.
        let mut chosen_url = String::new();
        let mut chosen_fmt = "open-textbook".to_string();
        if let Some(fmts) = item.get("formats").and_then(|v| v.as_array()) {
            for pref in ["PDF", "eBook", "XML", "Online"] {
                if let Some(f) = fmts.iter().find(|f| {
                    f.get("type")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case(pref))
                        && f.get("url")
                            .and_then(|u| u.as_str())
                            .is_some_and(is_safe_https_url)
                }) {
                    chosen_url = f["url"].as_str().unwrap_or("").trim().to_string();
                    chosen_fmt = pref.to_ascii_lowercase();
                    break;
                }
            }
        }
        if chosen_url.is_empty() {
            if let Some(u) = item.get("url").and_then(|v| v.as_str()) {
                if is_safe_https_url(u) {
                    chosen_url = u.trim().to_string();
                }
            }
        }
        if chosen_url.is_empty() {
            chosen_url = format!("https://open.umn.edu/opentextbooks/textbooks/{id_num}");
        }
        let raw_lic = item.get("license").and_then(|v| v.as_str()).unwrap_or("");
        let (license, license_verified, commercial_ok) = map_otl_license(raw_lic);

        let mut subjects: Vec<String> = item
            .get("subjects")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.get("name").and_then(|n| n.as_str()))
                    .map(slug_token)
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let category = subjects
            .first()
            .cloned()
            .unwrap_or_else(|| "academic-textbooks".to_string());
        subjects.push("open-textbook".to_string());
        subjects.dedup();
        let isbn = item.get("isbn13").and_then(|v| v.as_str()).unwrap_or("");
        out.push(KnowledgeSource {
            id: format!("otl-{id_num}"),
            title: title.to_string(),
            url: chosen_url,
            format: chosen_fmt,
            category,
            keywords: subjects,
            license,
            license_verified,
            commercial_ok,
            notes: format!(
                "Open Textbook Library #{id_num} (ISBN {isbn}, OTL license '{raw_lic}')."
            ),
            ..Default::default()
        });
    }
    Ok(out)
}

fn map_otl_license(raw: &str) -> (String, bool, bool) {
    match raw.trim() {
        "Attribution" => ("CC-BY-4.0".to_string(), true, true),
        "Attribution-ShareAlike" => ("CC-BY-SA-4.0".to_string(), true, true),
        "Attribution-NonCommercial" => ("CC-BY-NC-4.0".to_string(), true, false),
        "Attribution-NonCommercial-ShareAlike" => ("CC-BY-NC-SA-4.0".to_string(), true, false),
        "Attribution-NoDerivs" => ("CC-BY-ND-4.0".to_string(), true, false),
        "Attribution-NonCommercial-NoDerivs" => ("CC-BY-NC-ND-4.0".to_string(), true, false),
        "Public Domain" | "CC0" => ("CC0-1.0".to_string(), true, true),
        _ => ("verify-per-file".to_string(), false, false),
    }
}

/// Imports HTML `<a href="...pdf|epub">` entries (such as `justinhartman/ui-ux-design-library`'s
/// category `README.md` pages) resolved against a safe `https://` repository root (`CWE-22`).
///
/// Always marks imported files `verify-per-file` (`license_verified: false`, `commercial_ok: false`).
pub fn import_html_anchor_catalog(
    html: &str,
    repo_raw_root_https: &str,
    category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let root = repo_raw_root_https.trim().trim_end_matches('/');
    if !is_safe_https_url(root) {
        return Err(CatalogError::InsecureUrl(root.to_string()));
    }
    let cat = slug_token(category);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut rest = html;
    while let Some(idx) = rest.find("href=\"") {
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        let after = &rest[idx + 6..];
        let Some(end_q) = after.find('"') else {
            break;
        };
        let href = after[..end_q].trim();
        rest = &after[end_q + 1..];
        let lower = href.to_ascii_lowercase();
        if !(lower.ends_with(".pdf") || lower.ends_with(".epub")) {
            continue;
        }
        let Some(resolved) = resolve_repo_href(root, href) else {
            continue;
        };
        if !seen.insert(resolved.clone()) {
            continue;
        }
        let leaf = href.rsplit('/').next().unwrap_or(href);
        let decoded = percent_decode_title(leaf);
        let fmt = if lower.ends_with(".epub") {
            "epub"
        } else {
            "pdf"
        };
        out.push(KnowledgeSource {
            id: format!("html-{}-{:08x}", slug_token(&decoded), fnv1a_32(resolved.as_bytes())),
            title: decoded,
            url: resolved,
            format: fmt.to_string(),
            category: if cat.is_empty() {
                "general-knowledge".to_string()
            } else {
                cat.clone()
            },
            keywords: vec![cat.clone(), fmt.to_string()],
            license: "verify-per-file".to_string(),
            license_verified: false,
            commercial_ok: false,
            notes: "Imported from HTML anchor catalog; per-file copyright verification required before training or redistribution.".to_string(),
            ..Default::default()
        });
    }
    Ok(out)
}

/// Imports items from Internet Archive `advancedsearch.php?output=json` (`response.docs[]`).
///
/// Only explicit `publicdomain` / `cc0` / `licenses/by/` / `licenses/by-sa/` URLs are marked
/// `license_verified: true`; everything else fails closed to `verify-per-file`.
pub fn import_internet_archive_json(
    json: &str,
    default_category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let val: serde_json::Value = serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    let docs = val
        .get("response")
        .and_then(|r| r.get("docs"))
        .and_then(|d| d.as_array())
        .ok_or(CatalogError::WrongSchema)?;
    let cat = slug_token(default_category);
    let mut out = Vec::new();
    for doc in docs {
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        let ident = doc
            .get("identifier")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let title = doc
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(ident)
            .trim();
        if ident.is_empty()
            || title.is_empty()
            || !ident
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            continue;
        }
        let lic_url = doc
            .get("licenseurl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let (license, verified, commercial_ok) =
            if lic_url.contains("publicdomain/zero") || lic_url.contains("publicdomain/mark") {
                ("CC0-1.0".to_string(), true, true)
            } else if lic_url.contains("licenses/by/4.0") || lic_url.contains("licenses/by/3.0") {
                ("CC-BY-4.0".to_string(), true, true)
            } else if lic_url.contains("licenses/by-sa/") {
                ("CC-BY-SA-4.0".to_string(), true, true)
            } else if lic_url.contains("licenses/by-nc-sa/") {
                ("CC-BY-NC-SA-4.0".to_string(), true, false)
            } else if lic_url.contains("licenses/by-nc/") && !lic_url.contains("nd") {
                ("CC-BY-NC-4.0".to_string(), true, false)
            } else {
                ("verify-per-file".to_string(), false, false)
            };
        let url = format!("https://archive.org/details/{ident}");
        out.push(KnowledgeSource {
            id: format!("ia-{}", slug_token(ident)),
            title: title.to_string(),
            url,
            format: "ia-item".to_string(),
            category: if cat.is_empty() {
                "general-knowledge".to_string()
            } else {
                cat.clone()
            },
            keywords: vec![cat.clone(), "internet-archive".to_string()],
            license,
            license_verified: verified,
            commercial_ok,
            notes: format!("Internet Archive item '{ident}' (licenseurl: '{lic_url}')."),
            ..Default::default()
        });
    }
    Ok(out)
}

/// Imports a user-selected JSONL manifest for datasets, model metadata, code
/// corpora, benchmarks, media indexes, or other structured sources.
///
/// The manifest format is intentionally small and source-neutral. Each row
/// must contain `id` (or `dataset_id`), an HTTPS `url` (or `source_url`), and
/// may provide `title`, `format`, `category`, `keywords`, `license`,
/// `license_verified`, and `commercial_ok`. Missing rights metadata fails
/// closed to `verify-per-file`. Rows are metadata only and are never fetched
/// or executed by this importer.
pub fn import_dataset_manifest_jsonl(
    jsonl: &str,
    default_category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let default_cat = slug_token(default_category);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut rows = 0;
    for raw in jsonl.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        rows += 1;
        if rows > MAX_DATASET_MANIFEST_ROWS {
            return Err(CatalogError::TooManySources);
        }
        if line.len() > MAX_DATASET_MANIFEST_LINE_BYTES {
            return Err(CatalogError::LineTooLong(rows));
        }
        let row: serde_json::Value =
            serde_json::from_str(line).map_err(|_| CatalogError::BadJson)?;
        let id = row
            .get("id")
            .or_else(|| row.get("dataset_id"))
            .or_else(|| row.get("source_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let url = row
            .get("url")
            .or_else(|| row.get("source_url"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if id.is_empty()
            || id.len() > 128
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            || !is_safe_https_url(url)
            || !seen.insert(id.to_string())
        {
            continue;
        }
        let title = row
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(id);
        let format = row
            .get("format")
            .or_else(|| row.get("file_format"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("dataset-manifest");
        let category = row
            .get("category")
            .and_then(|v| v.as_str())
            .map(slug_token)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                if default_cat.is_empty() {
                    "open-datasets".to_string()
                } else {
                    default_cat.clone()
                }
            });
        let mut keywords = vec![
            "dataset".to_string(),
            category.clone(),
            format.to_ascii_lowercase(),
        ];
        if let Some(values) = row.get("keywords").and_then(|v| v.as_array()) {
            for keyword in values.iter().filter_map(|v| v.as_str()) {
                let keyword = slug_token(keyword);
                if !keyword.is_empty() && !keywords.contains(&keyword) {
                    keywords.push(keyword);
                }
            }
        }
        let raw_license = row
            .get("license")
            .or_else(|| row.get("license_spdx"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("verify-per-file");
        let verified = row
            .get("license_verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && !raw_license.eq_ignore_ascii_case("unknown")
            && !raw_license.eq_ignore_ascii_case("verify-per-file");
        let commercial_ok = verified
            && row
                .get("commercial_ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let notes = row
            .get("notes")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("Imported from a user-selected JSONL manifest; verify the item rights and provenance before training or redistribution.");
        // SECURITY/honesty: a manifest larger than the cap is refused as a whole instead of cut short without a
        // word (the person would think every row was imported; CWE-770 bound kept).
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        out.push(KnowledgeSource {
            id: id.to_string(),
            title: title.to_string(),
            url: url.to_string(),
            format: format.to_string(),
            category,
            keywords,
            license: raw_license.to_string(),
            license_verified: verified,
            commercial_ok,
            notes: notes.to_string(),
            ..Default::default()
        });
    }
    Ok(out)
}

/// Imports a bounded CSV dataset manifest using the same rights/provenance gate as JSONL.
///
/// The first row is a header. Quoted commas and doubled quotes are supported; malformed rows,
/// control characters and over-wide records fail closed. Values remain metadata only: this
/// adapter never fetches, executes, or infers training permission from a catalog licence.
pub fn import_dataset_manifest_csv(
    csv: &str,
    default_category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let records = parse_bounded_csv_records(csv)?;
    let Some(headers) = records.first() else {
        return Err(CatalogError::WrongSchema);
    };
    if headers.is_empty() || headers.len() > 128 || headers.iter().any(|h| h.trim().is_empty()) {
        return Err(CatalogError::WrongSchema);
    }
    let mut jsonl = String::new();
    for record in records.iter().skip(1) {
        if record.len() != headers.len() {
            return Err(CatalogError::BadCsv);
        }
        let mut object = serde_json::Map::new();
        for (header, value) in headers.iter().zip(record) {
            let key = header.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let value = value.trim();
            let json_value = match key.as_str() {
                "keywords" | "tags" | "subjects" => serde_json::Value::Array(
                    value
                        .split([',', ';', '|'])
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(|v| serde_json::Value::String(v.to_string()))
                        .collect(),
                ),
                "license_verified" | "commercial_ok" => match value.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => serde_json::Value::Bool(true),
                    "false" | "0" | "no" | "" => serde_json::Value::Bool(false),
                    _ => serde_json::Value::String(value.to_string()),
                },
                _ => serde_json::Value::String(value.to_string()),
            };
            object.insert(key, json_value);
        }
        jsonl.push_str(&serde_json::Value::Object(object).to_string());
        jsonl.push('\n');
    }
    import_dataset_manifest_jsonl(&jsonl, default_category)
}

fn parse_bounded_csv_records(csv: &str) -> Result<Vec<Vec<String>>, CatalogError> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut record_bytes = 0usize;
    let mut chars = csv.chars().peekable();
    while let Some(ch) = chars.next() {
        record_bytes = record_bytes.saturating_add(ch.len_utf8());
        if record_bytes > MAX_DATASET_MANIFEST_LINE_BYTES {
            return Err(CatalogError::BadCsv);
        }
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    record_bytes = record_bytes.saturating_add(1);
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' if field.is_empty() => in_quotes = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\n' => {
                record.push(std::mem::take(&mut field));
                if !record.iter().all(|v| v.trim().is_empty()) {
                    records.push(std::mem::take(&mut record));
                } else {
                    record.clear();
                }
                record_bytes = 0;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                if !record.iter().all(|v| v.trim().is_empty()) {
                    records.push(std::mem::take(&mut record));
                } else {
                    record.clear();
                }
                record_bytes = 0;
            }
            _ if ch.is_control() => return Err(CatalogError::BadCsv),
            _ => field.push(ch),
        }
        if records.len() > MAX_DATASET_MANIFEST_ROWS + 1 {
            return Err(CatalogError::TooManySources);
        }
    }
    if in_quotes {
        return Err(CatalogError::BadCsv);
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        if !record.iter().all(|v| v.trim().is_empty()) {
            records.push(record);
        }
    }
    Ok(records)
}

/// Validates that a SQL query targeting a public read-only database (`Ensembl`, `UCSC`,
/// `RNAcentral`, `DuckDB httpfs`, `BigQuery`) is strictly a single read-only statement
/// (`SELECT`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN`, or `WITH ... SELECT`).
///
/// One trailing `;` is dropped, then the query goes through the open library's gate
/// (`nexus_library::sql_gate::check`), so this check and the library's public SQL client follow one rule: no
/// stacked statements, no comments, nothing that writes, locks, sleeps, reads files or runs the query through
/// `ANALYZE` (`EXPLAIN ANALYZE` executes it) (`CWE-89`, `CWE-400`).
pub fn validate_readonly_sql_query(sql: &str) -> Result<String, &'static str> {
    let trimmed = sql.trim();
    let trimmed = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();
    nexus_library::sql_gate::check(trimmed)
}

/// Imports public repository search hits from Codeberg's Forgejo/Gitea REST v1 API
/// (`GET https://codeberg.org/api/v1/repos/search?q=...&includeDesc=true`).
///
/// Missing or unrecognised licenses fail closed to `verify-per-file`; only explicitly
/// permissive identifiers (`MIT`, `Apache-2.0`, `CC0-1.0`, `CC-BY-4.0`, `BSD-3-Clause`,
/// `Unlicense`) are marked verified.
pub fn import_codeberg_repos_json(
    json: &str,
    default_category: &str,
) -> Result<Vec<KnowledgeSource>, CatalogError> {
    let val: serde_json::Value = serde_json::from_str(json).map_err(|_| CatalogError::BadJson)?;
    let data = val
        .get("data")
        .and_then(|d| d.as_array())
        .ok_or(CatalogError::WrongSchema)?;
    let cat = slug_token(default_category);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for repo in data {
        if out.len() >= MAX_CATALOG_SOURCES {
            return Err(CatalogError::TooManySources);
        }
        if repo
            .get("private")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let full = repo
            .get("full_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let url = repo
            .get("html_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if full.is_empty()
            || !url.starts_with("https://codeberg.org/")
            || !is_safe_https_url(url)
            || !seen.insert(url.to_string())
        {
            continue;
        }
        let desc = repo
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let raw_lic = repo
            .get("license")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let (license, verified, commercial_ok) = match raw_lic {
            "MIT" | "Apache-2.0" | "CC0-1.0" | "CC-BY-4.0" | "CC-BY-SA-4.0" | "BSD-3-Clause"
            | "BSD-2-Clause" | "Unlicense" => (raw_lic.to_string(), true, true),
            "CC-BY-NC-4.0" | "CC-BY-NC-SA-4.0" => (raw_lic.to_string(), true, false),
            _ => ("verify-per-file".to_string(), false, false),
        };
        let mut keywords = vec!["codeberg".to_string(), "foss".to_string()];
        if !cat.is_empty() {
            keywords.push(cat.clone());
        }
        out.push(KnowledgeSource {
            id: format!("cb-{}-{:08x}", slug_token(full), fnv1a_32(url.as_bytes())),
            title: full.to_string(),
            url: url.to_string(),
            format: "codeberg-repo".to_string(),
            category: if cat.is_empty() {
                "codeberg-forges".to_string()
            } else {
                cat.clone()
            },
            keywords,
            license,
            license_verified: verified,
            commercial_ok,
            notes: if desc.is_empty() {
                "Imported from Codeberg Forgejo REST API v1.".to_string()
            } else {
                format!("Codeberg: {desc}")
            },
            ..Default::default()
        });
    }
    Ok(out)
}

fn is_safe_https_url(u: &str) -> bool {
    let t = u.trim();
    t.starts_with("https://")
        && t.len() > "https://a.b".len()
        && !t.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn resolve_repo_href(root: &str, href: &str) -> Option<String> {
    if href.starts_with("https://") {
        return is_safe_https_url(href).then(|| href.to_string());
    }
    if href.contains(':') || href.starts_with("//") {
        return None;
    }
    // Strip a single leading `../` or `./` used inside category subfolders (e.g. `../Interaction%20Design/Book.pdf`),
    // then refuse any remaining `..` path segment (`CWE-22`).
    let mut rel = href.trim_start_matches("./");
    if let Some(stripped) = rel.strip_prefix("../") {
        rel = stripped;
    }
    rel = rel.trim_start_matches('/');
    if rel.is_empty()
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || rel.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(format!("{root}/{rel}"))
}

fn percent_decode_title(leaf: &str) -> String {
    let stem = leaf
        .strip_suffix(".pdf")
        .or_else(|| leaf.strip_suffix(".PDF"))
        .or_else(|| leaf.strip_suffix(".epub"))
        .or_else(|| leaf.strip_suffix(".EPUB"))
        .unwrap_or(leaf);
    stem.replace("%20", " ")
        .replace("%26", "&")
        .trim()
        .to_string()
}

fn detect_inline_format(notes: &str) -> &'static str {
    let u = notes.to_ascii_uppercase();
    if u.contains("PDF") {
        "pdf"
    } else if u.contains("EPUB") {
        "epub"
    } else if u.contains("HTML") {
        "html"
    } else {
        "linked-book"
    }
}

fn parse_md_link_with_tail(item: &str) -> Option<(&str, &str, &str)> {
    let rest = item.strip_prefix('[')?;
    let close_bracket = rest.find("](")?;
    let title = &rest[..close_bracket];
    if title.trim().is_empty() {
        return None;
    }
    let after = &rest[close_bracket + 2..];
    let close_paren = after.find(')')?;
    let url = after[..close_paren].trim();
    if url.is_empty() {
        return None;
    }
    let tail = &after[close_paren + 1..];
    Some((title.trim(), url, tail))
}

fn slug_token(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in s.chars() {
        if out.len() >= 40 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUNDLED: &str = include_str!("../../../registry/open-knowledge-sources-v1.json");

    #[test]
    fn bundled_catalog_parses_and_enforces_license_gate() {
        let cat = parse_catalog(BUNDLED).unwrap();
        assert!(cat.sources.len() >= 20);

        let hits = search_sources(&cat, "assembly", Some("computer-architecture"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "umn-computer-org-asm-1e");

        let sci = search_sources(&cat, "physics", Some("natural-sciences"));
        assert!(!sci.is_empty());

        let plan = build_ingest_plan(
            &cat,
            &[
                "ebookfoundation-free-programming-books",
                "openstax-calculus-bundle",
                "umn-computer-org-asm-1e",
                "justinhartman-ui-ux-design-library",
            ],
            IngestDestination::PrepareTrainingJsonl,
            LicensePolicy::default(),
            false,
        );
        assert!(plan.require_confirmation);
        // OpenStax's repository LICENSE is CC BY-NC-SA 4.0 (read 2026-12-26), so it needs the non-commercial switch.
        // Free Programming Books is a link list: its CC BY licence covers the list, not the linked books.
        assert!(plan.accepted_ids.is_empty(), "{:?}", plan.accepted_ids);
        assert!(plan.refused.contains(&(
            "ebookfoundation-free-programming-books".into(),
            "list_licence_only".into()
        )));
        assert!(plan.refused.contains(&(
            "umn-computer-org-asm-1e".into(),
            "non_commercial_only".into()
        )));
        assert!(plan.refused.contains(&(
            "openstax-calculus-bundle".into(),
            "non_commercial_only".into()
        )));
        let calc = cat
            .sources
            .iter()
            .find(|s| s.id == "openstax-calculus-bundle")
            .unwrap();
        assert_eq!(calc.license, "CC-BY-NC-SA-4.0");
        assert_eq!(calc.licence_recorded.as_deref(), Some("2026-12-26"));
        // A code repository's licence is not the content's: these corpora stay verify-per-file.
        for id in [
            "s2orc-semantic-scholar",
            "redpajama-open-corpus",
            "internet-archive-public-domain",
        ] {
            let s = cat.sources.iter().find(|s| s.id == id).unwrap();
            assert_eq!(s.license, "verify-per-file", "{id}");
            assert!(!s.license_verified && !s.commercial_ok, "{id}");
        }
        assert!(plan.refused.contains(&(
            "justinhartman-ui-ux-design-library".into(),
            "license_unverified".into()
        )));

        // A list may still be put on a download list; the manifest then says its licence covers the list only.
        let list_plan = build_ingest_plan(
            &cat,
            &[
                "ebookfoundation-free-programming-books",
                "justinhartman-ui-ux-design-library",
            ],
            IngestDestination::DownloadOnly,
            LicensePolicy::default(),
            false,
        );
        let jsonl = export_ingest_manifest_jsonl(&cat, &list_plan);
        assert_eq!(jsonl.lines().count(), 1);
        assert!(jsonl.contains("ebookfoundation-free-programming-books"));
        // The manifest says the licence covers the list, not the linked books.
        assert!(jsonl.contains(r#""licence_scope":"list""#));
        assert!(!jsonl.contains("justinhartman-ui-ux-design-library"));

        let plan_nc = build_ingest_plan(
            &cat,
            &[
                "umn-computer-org-asm-1e",
                "justinhartman-ui-ux-design-library",
            ],
            IngestDestination::PrepareTrainingJsonl,
            LicensePolicy {
                allow_non_commercial: true,
                require_verified_license: false,
            },
            true,
        );
        assert!(!plan_nc.require_confirmation);
        assert_eq!(plan_nc.accepted_ids, vec!["umn-computer-org-asm-1e"]);
        assert_eq!(plan_nc.refused.len(), 1);
    }

    #[test]
    fn rejects_non_https_source() {
        let bad = BUNDLED.replace("https://archive.org/", "http://archive.org/");
        assert!(matches!(
            parse_catalog(&bad),
            Err(CatalogError::InsecureUrl(_))
        ));
    }

    #[test]
    fn fpb_markdown_and_fpb_json_importers_work() {
        let sample_md = "\
## Rust
### Systems
* [The Rust Programming Language](https://doc.rust-lang.org/book/) - Klabnik (HTML)
- [Insecure HTTP Book](http://example.com/book.pdf)
- [Bad Scheme](javascript:alert(1))
";
        let imported = import_fpb_markdown(sample_md, "programming").unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].format, "html");
        assert_eq!(imported[0].license, "verify-per-file");

        let sample_json = r#"{
          "type": "root",
          "children": [{
            "type": "books",
            "children": [{
              "language": {"code": "en", "name": "English"},
              "sections": [{
                "section": "Rust",
                "entries": [
                  {"url": "https://doc.rust-lang.org/cargo/", "title": "The Cargo Book", "author": "Rust Team", "notes": ["PDF"]},
                  {"url": "http://insecure.example/x.pdf", "title": "Skip Me", "notes": []}
                ],
                "subsections": []
              }]
            }]
          }]
        }"#;
        let j_imp = import_fpb_json(sample_json, Some("en")).unwrap();
        assert_eq!(j_imp.len(), 1);
        assert_eq!(j_imp[0].title, "The Cargo Book");
        assert_eq!(j_imp[0].format, "pdf");
        assert_eq!(j_imp[0].license, "verify-per-file");
    }

    #[test]
    fn otl_html_and_internet_archive_importers_enforce_licenses_and_traversal() {
        let otl = r#"{
          "data": [
            {
              "id": 2110,
              "title": "Computer Organization and Assembly Language Programming",
              "isbn13": "9781648160264",
              "license": "Attribution-NonCommercial-ShareAlike",
              "subjects": [{"name": "Computer Science"}],
              "formats": [{"type": "PDF", "url": "https://uta.pressbooks.pub/computerorganization/open/download?type=pdf"}]
            },
            {
              "id": 9999,
              "title": "Strict NoDerivs Book",
              "isbn13": "9780000000000",
              "license": "Attribution-NoDerivs",
              "subjects": [{"name": "Law"}],
              "formats": []
            }
          ]
        }"#;
        let books = import_otl_json(otl).unwrap();
        assert_eq!(books.len(), 2);
        assert_eq!(books[0].license, "CC-BY-NC-SA-4.0");
        assert_eq!(books[0].format, "pdf");
        assert_eq!(
            check_license(
                &books[1],
                LicensePolicy {
                    allow_non_commercial: true,
                    require_verified_license: true
                },
                IngestDestination::PrepareTrainingJsonl
            ),
            Some("no_derivatives")
        );

        let html = r#"
          <a href="../Interaction%20Design/Demystifying%20Delightful%20Interaction%20Design.pdf" target="_blank">img</a>
          <a href="../../etc/passwd.pdf">escape</a>
          <a href="javascript:evil.pdf">xss</a>
        "#;
        let anchors = import_html_anchor_catalog(
            html,
            "https://raw.githubusercontent.com/justinhartman/ui-ux-design-library/main",
            "Interaction Design",
        )
        .unwrap();
        assert_eq!(anchors.len(), 1);
        assert_eq!(
            anchors[0].title,
            "Demystifying Delightful Interaction Design"
        );
        assert_eq!(anchors[0].license, "verify-per-file");

        let ia = r#"{
          "response": {
            "docs": [
              {"identifier": "euclid_elements_01", "title": "Elements", "licenseurl": "http://creativecommons.org/publicdomain/zero/1.0/"},
              {"identifier": "unknown_rights_99", "title": "Mystery", "licenseurl": ""}
            ]
          }
        }"#;
        let ia_books = import_internet_archive_json(ia, "mathematics").unwrap();
        assert_eq!(ia_books.len(), 2);
        assert_eq!(ia_books[0].license, "CC0-1.0");
        assert!(ia_books[0].license_verified && ia_books[0].commercial_ok);
        assert_eq!(ia_books[1].license, "verify-per-file");
        assert!(!ia_books[1].license_verified);
    }

    #[test]
    fn dataset_manifest_import_supports_multiple_formats_and_fails_closed_on_rights() {
        let manifest = r#"
{"id":"code-corpus","title":"Example code corpus","url":"https://datasets.example.test/code.parquet","format":"parquet","category":"code-corpora","keywords":["rust","go"],"license":"Apache-2.0","license_verified":true,"commercial_ok":true}
{"dataset_id":"model-db","source_url":"https://datasets.example.test/models.jsonl","format":"jsonl","license":"unknown"}
{"id":"bad-http","url":"http://datasets.example.test/nope.jsonl","format":"jsonl","license":"CC0-1.0","license_verified":true,"commercial_ok":true}
"#;
        let imported = import_dataset_manifest_jsonl(manifest, "open-datasets").unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].format, "parquet");
        assert_eq!(imported[0].category, "code-corpora");
        assert!(imported[0].license_verified && imported[0].commercial_ok);
        assert_eq!(imported[1].license, "unknown");
        assert!(!imported[1].license_verified);
        assert_eq!(
            check_license(
                &imported[1],
                LicensePolicy::default(),
                IngestDestination::PrepareTrainingJsonl
            ),
            Some("license_unverified")
        );
    }

    #[test]
    fn dataset_manifest_csv_supports_quoted_fields_and_fails_closed() {
        let csv = "id,title,url,format,category,keywords,license,license_verified,commercial_ok\n\
            code-1,\"Rust, Go corpus\",https://datasets.example.test/code.csv,csv,code-corpora,\"rust;go\",Apache-2.0,true,true\n\
            unknown,Unknown,https://datasets.example.test/unknown.jsonl,jsonl,llm-datasets,llm,unknown,false,false\n";
        let imported = import_dataset_manifest_csv(csv, "open-datasets").unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].title, "Rust, Go corpus");
        assert!(imported[0].license_verified && imported[0].commercial_ok);
        assert!(imported[0].keywords.contains(&"rust".to_string()));
        assert!(!imported[1].license_verified);

        let malformed =
            "id,title,url\n\"unterminated,Title,https://datasets.example.test/a.jsonl\n";
        assert_eq!(
            import_dataset_manifest_csv(malformed, "open-datasets"),
            Err(CatalogError::BadCsv)
        );
    }

    /// Over-limit manifests are refused as a whole instead of being cut short silently (review finding 2026-12-26).
    #[test]
    fn manifest_limits_refuse_instead_of_truncating() {
        let ok_row = r#"{"id":"a","url":"https://example.test/a.jsonl","license":"CC0-1.0"}"#;
        let long = format!(
            "{ok_row}\n{{\"id\":\"b\",\"url\":\"https://example.test/b\",\"notes\":\"{}\"}}",
            "x".repeat(MAX_DATASET_MANIFEST_LINE_BYTES)
        );
        assert!(matches!(
            import_dataset_manifest_jsonl(&long, "data"),
            Err(CatalogError::LineTooLong(2))
        ));
        let many: String = (0..=MAX_CATALOG_SOURCES)
            .map(|i| format!("{{\"id\":\"r{i}\",\"url\":\"https://example.test/{i}\"}}\n"))
            .collect();
        assert!(matches!(
            import_dataset_manifest_jsonl(&many, "data"),
            Err(CatalogError::TooManySources)
        ));
        let exact: String = (0..MAX_CATALOG_SOURCES)
            .map(|i| format!("{{\"id\":\"r{i}\",\"url\":\"https://example.test/{i}\"}}\n"))
            .collect();
        assert_eq!(
            import_dataset_manifest_jsonl(&exact, "data").unwrap().len(),
            MAX_CATALOG_SOURCES
        );
    }

    #[test]
    fn readonly_sql_gate_and_codeberg_importer_fail_closed() {
        assert!(validate_readonly_sql_query("SELECT gene_id FROM genes LIMIT 10").is_ok());
        assert!(validate_readonly_sql_query("SHOW TABLES;").is_ok());
        assert!(validate_readonly_sql_query("DROP TABLE genes").is_err());
        assert!(validate_readonly_sql_query("SELECT 1; DELETE FROM genes").is_err());
        assert!(validate_readonly_sql_query("SELECT * INTO OUTFILE '/tmp/x' FROM genes").is_err());
        assert!(validate_readonly_sql_query("SELECT 1 -- bypass").is_err());
        // EXPLAIN ANALYZE runs the query, so it is not read-only (review finding 2026-12-26).
        assert!(validate_readonly_sql_query("EXPLAIN ANALYZE SELECT 1").is_err());
        assert!(validate_readonly_sql_query("SELECT SLEEP(100)").is_err());
        assert!(validate_readonly_sql_query("EXPLAIN SELECT name FROM ontology").is_ok());

        let cb = r#"{
          "data": [
            {"full_name": "open/datasets", "html_url": "https://codeberg.org/open/datasets", "description": "Open sets", "license": "CC0-1.0", "private": false},
            {"full_name": "mystery/ebooks", "html_url": "https://codeberg.org/mystery/ebooks", "description": "", "license": "", "private": false},
            {"full_name": "secret/priv", "html_url": "https://codeberg.org/secret/priv", "description": "", "license": "MIT", "private": true},
            {"full_name": "evil/other", "html_url": "https://evil.example/a/b", "description": "", "license": "MIT", "private": false}
          ]
        }"#;
        let items = import_codeberg_repos_json(cb, "codeberg-forges").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].license, "CC0-1.0");
        assert!(items[0].license_verified && items[0].commercial_ok);
        assert_eq!(items[1].license, "verify-per-file");
        assert!(!items[1].license_verified);

        let cat = parse_catalog(BUNDLED).unwrap();
        assert_eq!(cat.sources.len(), 35);
    }
}
