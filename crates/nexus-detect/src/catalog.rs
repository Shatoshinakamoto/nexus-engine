// =============================================================================
// File: crates/nexus-detect/src/catalog.rs
// Security: NIST SP 800-53 SI-10, SA-4, CM-10 (software usage restrictions);
//           CWE-20, CWE-22, CWE-116, CWE-400, CWE-1333; OWASP ASVS L2 V5.1.
// Purpose: `NTI-22` / `NTI-61` tool, MCP-server and app catalog import. Turns
//          curated lists into catalog entries that each carry a licence and
//          where they came from (list, list commit, file, line):
//            - awesome-selfhosted-data (one YAML file per project, `licenses`,
//              `platforms`, `tags`; `NTI-61`), CC-BY-SA-3.0 list data;
//            - Markdown "awesome" lists (`- [name](url) ... - description`),
//              for example punkpeye/awesome-mcp-servers (MIT) and
//              sindresorhus/awesome (CC0-1.0), with each repository's licence
//              detected from its licence file text (fetched beforehand into a
//              cache folder by scripts/research/nti22_fetch_licences.py).
//          A search over the imported entries filters by kind and allowed
//          licences.
// Inputs:  list files and licence texts from disk (all untrusted).
// Outputs: `CatalogEntry` records (plain data, JSON lines). Nothing in an entry
//          is ever executed: there is no install command field at all.
// Trust boundary: third-party list content and third-party licence files.
// Security controls:
//   - List licence gate (CM-10): a list whose own licence forbids derived works
//     (NoDerivatives) or commercial use (NonCommercial) is refused before any
//     entry is read (for example hesreallyhim/awesome-claude-code is
//     CC-BY-NC-ND-4.0); share-alike lists keep their licence and attribution
//     on every entry.
//   - Fail closed on licences (CWE-20): only a single recognised licence family
//     becomes an SPDX id; no file, an unrecognised text or several families in
//     one file give `NOASSERTION` with the reason, never a guessed licence.
//   - Display-safe text (CWE-116): control and bidi characters are removed and
//     every string is length-capped; Markdown image badges are dropped.
//   - Bounded work (CWE-400): list files and licence texts are size-capped,
//     entry counts are capped, the YAML reader is a line-based subset reader
//     (no anchors, tags or object construction), and licence matching is plain
//     substring search (no regex backtracking, CWE-1333).
//   - Path safety (CWE-22): cache file names are built only from owner/repo
//     names that passed an allow-list.
// Dependencies: serde, serde_json (workspace-pinned). No new crate.
// =============================================================================

//! Tool / MCP / app catalog import with licence and source on every entry (`NTI-22`, `NTI-61`).

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Largest list file read (the biggest list seen, awesome-mcp-servers, is ~2 MB).
pub const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
/// Largest licence text read per repository.
pub const MAX_LICENCE_BYTES: u64 = 64 * 1024;
/// Most entries imported from one source.
pub const MAX_ENTRIES: usize = 50_000;
/// Longest kept description, characters.
pub const MAX_DESCRIPTION_CHARS: usize = 400;
/// Longest kept name, URL or tag, characters.
pub const MAX_SHORT_CHARS: usize = 200;

/// Where an entry came from.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SourceRef {
    /// The list repository, `owner/name`.
    pub list: String,
    /// The list's own licence (SPDX id); it governs the entry's name/description text.
    pub list_licence: String,
    /// Commit of the list that was read.
    pub commit: String,
    /// File inside the list repository.
    pub path: String,
    /// 1-based line (0 for whole-file YAML entries).
    pub line: usize,
}

/// One catalog entry.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CatalogEntry {
    /// Stable id: `<kind>:<owner/repo or slug>`.
    pub id: String,
    /// `mcp-server`, `self-hosted-app` or `list`.
    pub kind: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_code_url: Option<String>,
    pub description: String,
    /// The project's licence: an SPDX id or expression, or `NOASSERTION`.
    pub licence: String,
    /// How the licence was found: `list-data`, `licence-file`, `spdx-line`, `no-licence-file`,
    /// `unrecognised-text`, `several-licences`, `not-fetched`, `not-github`.
    pub licence_evidence: String,
    /// True when the licence is not an OSI/FSF free licence or is unknown (the person must check before use).
    pub licence_review: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
    pub source: SourceRef,
    /// Attribution text required by the list's licence (CC-BY family), shown wherever the entry is shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
}

/// Errors of the importer. Messages hold no local paths (CWE-209).
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CatalogError {
    #[error("list licence {0} does not allow a derived catalog (NoDerivatives / NonCommercial); link to the list instead")]
    ListLicenceRefused(String),
    #[error("input too large")]
    TooLarge,
    #[error("cannot read input: {0}")]
    Io(String),
}

/// SPDX ids treated as free/open licences (no review flag). Everything else, `NOASSERTION` included, is flagged.
const FREE: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "GPL-2.0",
    "GPL-3.0",
    "AGPL-3.0",
    "LGPL-2.1",
    "LGPL-3.0",
    "Unlicense",
    "CC0-1.0",
    "BSL-1.0",
    "EPL-2.0",
    "0BSD",
    "Zlib",
    "Artistic-2.0",
    "EUPL-1.2",
    "GPL-2.0-only",
    "GPL-3.0-only",
    "AGPL-3.0-only",
    "LGPL-3.0-only",
    "WTFPL",
    "MIT-0",
    "Python-2.0",
    "PostgreSQL",
];

/// Licence families recognised in a licence file: (SPDX id, phrases that must ALL appear in the normalised text).
/// Order matters only for readability; overlaps are resolved by [`SUBSUMES`].
const FINGERPRINTS: &[(&str, &[&str])] = &[
    // GNU family: anchored on the title line with its date, because each GNU text names the others in its body
    // (GPL-3.0 section 13 names the AGPL, its end names the LGPL; MPL-2.0 names LGPL-2.1 as a secondary licence).
    (
        "AGPL-3.0",
        &["gnu affero general public license version 3, 19 november 2007"],
    ),
    (
        "LGPL-3.0",
        &["gnu lesser general public license version 3, 29 june 2007"],
    ),
    (
        "LGPL-2.1",
        &["gnu lesser general public license version 2.1, february 1999"],
    ),
    (
        "GPL-3.0",
        &["gnu general public license version 3, 29 june 2007"],
    ),
    (
        "GPL-2.0",
        &["gnu general public license version 2, june 1991"],
    ),
    ("Apache-2.0", &["apache license", "version 2.0"]),
    ("MPL-2.0", &["mozilla public license", "2.0"]),
    (
        "MIT",
        &[
            "permission is hereby granted, free of charge",
            "the above copyright notice and this permission notice",
        ],
    ),
    (
        "ISC",
        &["permission to use, copy, modify, and/or distribute this software for any purpose"],
    ),
    (
        "BSD-3-Clause",
        &[
            "redistribution and use in source and binary forms",
            "neither the name",
        ],
    ),
    (
        "BSD-2-Clause",
        &[
            "redistribution and use in source and binary forms",
            "this list of conditions",
        ],
    ),
    (
        "Unlicense",
        &["this is free and unencumbered software released into the public domain"],
    ),
    ("CC0-1.0", &["cc0 1.0 universal"]),
    ("BSL-1.0", &["boost software license"]),
    ("EPL-2.0", &["eclipse public license", "2.0"]),
    ("Elastic-2.0", &["elastic license 2.0"]),
    ("BUSL-1.1", &["business source license"]),
    ("SSPL-1.0", &["server side public license"]),
    ("LicenseRef-PolyForm", &["polyform"]),
    ("LicenseRef-Commons-Clause", &["commons clause"]),
    ("CC-BY-NC-4.0", &["attribution-noncommercial"]),
    ("WTFPL", &["do what the fuck you want to public license"]),
    (
        "MIT-0",
        &[
            "mit no attribution",
            "permission is hereby granted, free of charge",
        ],
    ),
    (
        "CC-BY-SA-4.0",
        &["attribution-sharealike 4.0 international"],
    ),
    (
        "CC-BY-4.0",
        &["creative commons attribution 4.0 international"],
    ),
];

/// (more specific, less specific families it contains). A GPL text is quoted inside LGPL/AGPL texts; a BSD-2 phrase
/// set is inside BSD-3; a licence with a Commons Clause still contains its base licence (the clause wins: not free).
const SUBSUMES: &[(&str, &[&str])] = &[
    ("AGPL-3.0", &["GPL-3.0", "GPL-2.0"]),
    ("LGPL-3.0", &["GPL-3.0", "GPL-2.0", "LGPL-2.1"]),
    ("LGPL-2.1", &["GPL-2.0", "GPL-3.0"]),
    ("BSD-3-Clause", &["BSD-2-Clause"]),
    (
        "LicenseRef-Commons-Clause",
        &["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause"],
    ),
    ("Elastic-2.0", &["Apache-2.0"]),
    ("MIT-0", &["MIT"]),
    ("CC-BY-SA-4.0", &["CC-BY-4.0"]),
    ("CC-BY-NC-4.0", &["CC-BY-4.0"]),
    ("BUSL-1.1", &["Apache-2.0", "GPL-2.0", "GPL-3.0", "MPL-2.0"]),
    ("SSPL-1.0", &["AGPL-3.0", "GPL-3.0"]),
];

/// Lowercases and collapses whitespace (licence phrase matching ignores layout).
fn normalise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.extend(c.to_lowercase());
            space = false;
        }
    }
    out
}

/// Detects the licence of one licence file text. Returns (SPDX id or `NOASSERTION`, evidence label).
///
/// An `SPDX-License-Identifier:` line with one plain id wins; otherwise exactly one phrase family must match.
/// # Security
/// Fail closed: none or several families give `NOASSERTION` (CWE-20); linear substring search only (CWE-1333).
pub fn detect_licence_text(text: &str) -> (String, &'static str) {
    let bounded: String = text.chars().take(MAX_LICENCE_BYTES as usize).collect();
    for line in bounded.lines().take(40) {
        if let Some(rest) = line.split_once("SPDX-License-Identifier:").map(|(_, r)| r) {
            let id = rest.trim();
            if !id.is_empty()
                && id.len() <= 40
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-.+".contains(c))
            {
                return (id.to_string(), "spdx-line");
            }
        }
    }
    let norm = normalise(&bounded);
    let mut hits: Vec<&str> = FINGERPRINTS
        .iter()
        .filter(|(_, ps)| ps.iter().all(|p| norm.contains(p)))
        .map(|(id, _)| *id)
        .collect();
    let drop: Vec<&str> = hits
        .iter()
        .flat_map(|h| {
            SUBSUMES
                .iter()
                .filter(move |(k, _)| k == h)
                .flat_map(|(_, v)| v.iter().copied())
        })
        .collect();
    hits.retain(|h| !drop.contains(h));
    match hits.as_slice() {
        [one] => (one.to_string(), "licence-file"),
        [] => ("NOASSERTION".into(), "unrecognised-text"),
        _ => ("NOASSERTION".into(), "several-licences"),
    }
}

/// True when every SPDX id in `licence` (split on AND/OR/WITH and parentheses) is in the free list.
fn is_free(licence: &str) -> bool {
    let ids: Vec<&str> = licence
        .split(|c: char| c == '(' || c == ')' || c.is_whitespace())
        .filter(|t| !t.is_empty() && !matches!(*t, "AND" | "OR" | "WITH"))
        .collect();
    !ids.is_empty() && ids.iter().all(|id| FREE.contains(id))
}

/// Removes control and bidi-override characters and caps the length (CWE-116).
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200B}'..='\u{200F}'))
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The list-licence gate: refuses lists whose licence forbids a derived catalog.
pub fn check_list_licence(list_licence: &str) -> Result<(), CatalogError> {
    let l = list_licence.to_ascii_uppercase();
    if l.contains("-ND") || l.contains("-NC") || l == "NOASSERTION" {
        return Err(CatalogError::ListLicenceRefused(list_licence.to_string()));
    }
    Ok(())
}

/// Attribution line required by CC-BY-family list licences (`None` for MIT/CC0 lists, whose notice ships once).
fn attribution_for(list: &str, list_licence: &str) -> Option<String> {
    list_licence.starts_with("CC-BY").then(|| {
        format!("From {list} (https://github.com/{list}), licensed {list_licence}; changes: fields selected and normalised by NEXUS")
    })
}

fn read_capped(path: &Path, cap: u64) -> Result<String, CatalogError> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| CatalogError::Io(e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(CatalogError::Io("not a regular file".into()));
    }
    if meta.len() > cap {
        return Err(CatalogError::TooLarge);
    }
    let bytes = std::fs::read(path).map_err(|e| CatalogError::Io(e.kind().to_string()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// ---------------------------------------------------------------------------------------------------------------------
// awesome-selfhosted-data (NTI-61)
// ---------------------------------------------------------------------------------------------------------------------

/// Minimal YAML subset reader for awesome-selfhosted-data project files: top-level `key: scalar` and
/// `key:` + `  - item` lists. Nested maps are skipped. Quotes are removed (`''` inside single quotes becomes `'`).
/// SECURITY: no anchors, aliases, tags or type construction exist in this reader (no YAML deserialisation attack
/// surface), and it is linear in the input size (CWE-400, CWE-502).
pub fn yaml_subset(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut list_key: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('-') {
            list_key = None;
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                if v.is_empty() {
                    out.push((k.trim().to_string(), Vec::new()));
                    list_key = Some(out.len() - 1);
                } else {
                    out.push((k.trim().to_string(), vec![unquote(v)]));
                }
            }
        } else if let (Some(i), Some(item)) = (list_key, line.trim_start().strip_prefix("- ")) {
            if line.starts_with("  - ") || line.starts_with("- ") {
                out[i].1.push(unquote(item.trim()));
            }
        }
    }
    out
}

fn unquote(v: &str) -> String {
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        v[1..v.len() - 1].replace("''", "'")
    } else if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v[1..v.len() - 1].replace("\\\"", "\"")
    } else {
        v.to_string()
    }
}

/// Imports awesome-selfhosted-data: every `software/*.yml` becomes a `self-hosted-app` entry with the list's own
/// licence data (`licenses`), platforms and tags. `known_ids` are the identifiers from the list's `licenses.yml` and
/// `licenses-nonfree.yml`: an id outside them is kept but flagged for review.
pub fn import_selfhosted(
    dir: &Path,
    commit: &str,
    known_ids: &[String],
) -> Result<Vec<CatalogEntry>, CatalogError> {
    let list = "awesome-selfhosted/awesome-selfhosted-data";
    let list_licence = "CC-BY-SA-3.0";
    check_list_licence(list_licence)?;
    let sw = dir.join("software");
    let mut files: Vec<_> = std::fs::read_dir(&sw)
        .map_err(|e| CatalogError::Io(e.kind().to_string()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".yml"))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    let mut out = Vec::new();
    for f in files.into_iter().take(MAX_ENTRIES) {
        let text = read_capped(&sw.join(&f), 256 * 1024)?;
        let kv = yaml_subset(&text);
        let get = |k: &str| {
            kv.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let one = |k: &str| get(k).into_iter().next().unwrap_or_default();
        let slug = f.trim_end_matches(".yml").to_string();
        let lic_ids: Vec<String> = get("licenses")
            .iter()
            .map(|s| spdx_like(&clean(s, 60)))
            .filter(|s| !s.is_empty())
            .collect();
        let (licence, evidence) = if lic_ids.is_empty() {
            ("NOASSERTION".to_string(), "list-data")
        } else {
            // The list gives every licence that covers part of the project: all apply, hence AND.
            (lic_ids.join(" AND "), "list-data")
        };
        let unknown_id = lic_ids
            .iter()
            .any(|id| !known_ids.iter().any(|k| spdx_like(k) == *id));
        let name = clean(&one("name"), MAX_SHORT_CHARS);
        let archived = one("archived") == "true";
        let mut tags: Vec<String> = get("tags")
            .iter()
            .map(|t| clean(t, MAX_SHORT_CHARS))
            .collect();
        if archived {
            tags.push("archived".into());
        }
        out.push(CatalogEntry {
            id: format!("self-hosted-app:{slug}"),
            kind: "self-hosted-app".into(),
            name: if name.is_empty() { slug.clone() } else { name },
            url: clean(&one("website_url"), MAX_SHORT_CHARS),
            source_code_url: Some(clean(&one("source_code_url"), MAX_SHORT_CHARS))
                .filter(|s| !s.is_empty()),
            description: clean(&one("description"), MAX_DESCRIPTION_CHARS),
            licence_review: unknown_id || !is_free(&licence),
            licence,
            licence_evidence: evidence.into(),
            tags,
            platforms: get("platforms")
                .iter()
                .map(|t| clean(t, MAX_SHORT_CHARS))
                .collect(),
            source: SourceRef {
                list: list.into(),
                list_licence: list_licence.into(),
                commit: commit.into(),
                path: format!("software/{f}"),
                line: 0,
            },
            attribution: attribution_for(list, list_licence),
        });
    }
    Ok(out)
}

/// Makes a list's licence identifier SPDX-shaped: SPDX characters are kept as they are; an identifier with other
/// characters (awesome-selfhosted writes `⊘ Proprietary`) becomes `LicenseRef-<ascii letters, digits and dashes>`.
pub fn spdx_like(id: &str) -> String {
    if !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.+".contains(c))
    {
        return id.to_string();
    }
    let ascii: String = id
        .split_whitespace()
        .map(|w| {
            w.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect::<String>()
        })
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if ascii.is_empty() {
        String::new()
    } else {
        format!("LicenseRef-{ascii}")
    }
}

/// Reads the `identifier:` values of awesome-selfhosted-data's licence files.
pub fn selfhosted_licence_ids(dir: &Path) -> Vec<String> {
    let mut ids = Vec::new();
    for f in ["licenses.yml", "licenses-nonfree.yml"] {
        if let Ok(t) = read_capped(&dir.join(f), 1024 * 1024) {
            ids.extend(
                t.lines()
                    .filter_map(|l| {
                        l.trim_start_matches("- ")
                            .trim()
                            .strip_prefix("identifier:")
                    })
                    .map(|v| unquote(v.trim())),
            );
        }
    }
    ids
}

// ---------------------------------------------------------------------------------------------------------------------
// Markdown awesome lists (NTI-22)
// ---------------------------------------------------------------------------------------------------------------------

/// Options of a Markdown list import.
pub struct MarkdownList<'a> {
    /// `owner/name` of the list repository.
    pub list: &'a str,
    /// The list's own licence (SPDX id).
    pub list_licence: &'a str,
    pub commit: &'a str,
    /// File inside the list repository (for the source reference).
    pub path: &'a str,
    /// Entry kind given to every entry (`mcp-server`, `list`, ...).
    pub kind: &'a str,
    /// Folder of `<owner>__<repo>.txt` / `.none` licence files, if licences were fetched.
    pub licence_cache: Option<&'a Path>,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// Splits `https://github.com/<owner>/<repo>[/...]` into validated (owner, repo).
pub fn github_repo(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let mut it = rest.split(['/', '#', '?']);
    let o = it.next()?;
    let r = it.next()?.trim_end_matches(".git");
    (valid_name(o) && valid_name(r)).then(|| (o.to_string(), r.to_string()))
}

/// Emoji legend of awesome-mcp-servers mapped to plain tags.
const LEGEND: &[(&str, &str)] = &[
    ("🐍", "python"),
    ("📇", "typescript"),
    ("🏎️", "go"),
    ("🦀", "rust"),
    ("#️⃣", "csharp"),
    ("☕", "java"),
    ("🌊", "c-cpp"),
    ("💎", "ruby"),
    ("🏠", "local"),
    ("☁️", "cloud"),
    ("📟", "embedded"),
    ("🍎", "macos"),
    ("🪟", "windows"),
    ("🐧", "linux"),
    ("🎖️", "official"),
];

/// Drops Markdown images (`![alt](src)` and badge links `[![...](...)](...)`) from a line.
fn strip_images(line: &str) -> String {
    let mut s = line.to_string();
    // Badge links first: [![..](..)](..)
    while let Some(i) = s.find("[![") {
        let Some(j) = s[i..]
            .find("](")
            .and_then(|a| s[i + a + 2..].find(")](").map(|b| i + a + 2 + b + 3))
        else {
            break;
        };
        let Some(k) = s[j..].find(')') else { break };
        s.replace_range(i..j + k + 1, "");
    }
    while let Some(i) = s.find("![") {
        let Some(a) = s[i..].find("](") else { break };
        let Some(b) = s[i + a..].find(')') else { break };
        s.replace_range(i..i + a + b + 1, "");
    }
    s
}

/// Removes `<...>` tag fragments from one heading line (plain text scan, no regex: linear time, CWE-1333).
/// A `<` with no closing `>` is kept as text.
fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        match rest[i..].find('>') {
            Some(j) => rest = &rest[i + j + 1..],
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Imports one Markdown list. Entry lines start with `- [name](url)`; the description is the text after the first
/// ` - ` that follows the link; the nearest `##`/`###` heading becomes a tag (category).
pub fn import_markdown(text: &str, o: &MarkdownList) -> Result<Vec<CatalogEntry>, CatalogError> {
    check_list_licence(o.list_licence)?;
    if text.len() as u64 > MAX_LIST_BYTES {
        return Err(CatalogError::TooLarge);
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut heading = String::new();
    for (i, raw) in text.lines().enumerate() {
        if out.len() >= MAX_ENTRIES {
            break;
        }
        let t = raw.trim_start();
        if let Some(h) = t.strip_prefix("## ").or_else(|| t.strip_prefix("### ")) {
            // Inline HTML such as `<a name="x"></a>` anchors is dropped so the tag is the visible heading text.
            let h = strip_tags(h);
            heading = clean(h.trim_start_matches(|c: char| !c.is_alphanumeric()), 80);
            continue;
        }
        let Some(rest) = t.strip_prefix("- [") else {
            continue;
        };
        let Some(close) = rest.find("](") else {
            continue;
        };
        let name = clean(&rest[..close], MAX_SHORT_CHARS);
        let after = &rest[close + 2..];
        let Some(end) = after.find(')') else { continue };
        let url = clean(&after[..end], MAX_SHORT_CHARS);
        if !url.starts_with("https://") || name.is_empty() {
            continue;
        }
        let tail = strip_images(&after[end + 1..]);
        let (marks, desc) = match tail.find(" - ") {
            Some(p) => (&tail[..p], tail[p + 3..].to_string()),
            None => (tail.as_str(), String::new()),
        };
        let mut tags: Vec<String> = LEGEND
            .iter()
            .filter(|(e, _)| marks.contains(e))
            .map(|(_, t)| t.to_string())
            .collect();
        if !heading.is_empty() {
            tags.insert(0, heading.clone());
        }
        let gh = github_repo(&url);
        let key = gh
            .as_ref()
            .map(|(a, b)| format!("{}/{}", a.to_ascii_lowercase(), b.to_ascii_lowercase()))
            .unwrap_or(url.clone());
        if !seen.insert(key.clone()) {
            continue; // the same project listed under two headings: keep the first
        }
        let (licence, evidence) = match (&gh, o.licence_cache) {
            (None, _) => ("NOASSERTION".to_string(), "not-github"),
            (Some(_), None) => ("NOASSERTION".to_string(), "not-fetched"),
            (Some((a, b)), Some(cache)) => {
                let base = cache.join(format!("{a}__{b}"));
                if let Ok(t) = read_capped(&base.with_extension("txt"), MAX_LICENCE_BYTES) {
                    let (l, e) = detect_licence_text(&t);
                    (l, e)
                } else if base.with_extension("none").exists() {
                    ("NOASSERTION".to_string(), "no-licence-file")
                } else {
                    ("NOASSERTION".to_string(), "not-fetched")
                }
            }
        };
        out.push(CatalogEntry {
            id: format!("{}:{key}", o.kind),
            kind: o.kind.into(),
            name,
            source_code_url: gh.as_ref().map(|_| url.clone()),
            url,
            description: clean(desc.trim(), MAX_DESCRIPTION_CHARS),
            licence_review: !is_free(&licence),
            licence,
            licence_evidence: evidence.into(),
            tags,
            platforms: Vec::new(),
            source: SourceRef {
                list: o.list.into(),
                list_licence: o.list_licence.into(),
                commit: o.commit.into(),
                path: o.path.into(),
                line: i + 1,
            },
            attribution: attribution_for(o.list, o.list_licence),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------------------------------------------------

/// Search filter.
#[derive(Default)]
pub struct Query<'a> {
    pub text: &'a str,
    pub kind: Option<&'a str>,
    /// When set, only entries whose licence is one of these SPDX ids (case-insensitive) are returned.
    pub allow_licences: Option<&'a [String]>,
    pub limit: usize,
}

/// Ranks entries by query words found in name (3 points), tags (2) and description (1); ties keep catalog order.
pub fn search<'e>(entries: &'e [CatalogEntry], q: &Query) -> Vec<&'e CatalogEntry> {
    let words: Vec<String> = q
        .text
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .filter(|w| w.len() <= 64)
        .take(16)
        .collect();
    let mut scored: Vec<(u32, usize, &CatalogEntry)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| q.kind.is_none_or(|k| e.kind == k))
        .filter(|(_, e)| {
            q.allow_licences
                .is_none_or(|a| a.iter().any(|l| l.eq_ignore_ascii_case(&e.licence)))
        })
        .filter_map(|(i, e)| {
            let (n, d) = (e.name.to_lowercase(), e.description.to_lowercase());
            let tags = e.tags.join(" ").to_lowercase();
            let s: u32 = words
                .iter()
                .map(|w| {
                    3 * n.contains(w.as_str()) as u32
                        + 2 * tags.contains(w.as_str()) as u32
                        + d.contains(w.as_str()) as u32
                })
                .sum();
            (words.is_empty() || s > 0).then_some((s, i, e))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(q.limit.max(1))
        .map(|(_, _, e)| e)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn licence_texts() {
        let mit = "MIT License\n\nCopyright (c) 2026 X\n\nPermission is hereby granted, free of charge, to any person\nobtaining a copy ... The above copyright notice and this permission notice shall be included";
        assert_eq!(detect_licence_text(mit), ("MIT".into(), "licence-file"));
        let agpl = "GNU AFFERO GENERAL PUBLIC LICENSE\n Version 3, 19 November 2007\n ... GNU General Public License ... version 3, 29 June 2007";
        assert_eq!(detect_licence_text(agpl).0, "AGPL-3.0");
        // A GPL-3.0 text names the AGPL and the LGPL in its body: still GPL-3.0 (bug found by the first full import).
        let gpl3 = "GNU GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007\n ... 13. Use with the GNU Affero General Public License. ... version 3 ... use the GNU Lesser General Public License instead";
        assert_eq!(detect_licence_text(gpl3).0, "GPL-3.0");
        let mpl = "Mozilla Public License Version 2.0\n ... GNU Lesser General Public License, Version 2.1 ... GNU General Public License, Version 2.0";
        assert_eq!(detect_licence_text(mpl).0, "MPL-2.0");
        let cc = "MIT License ... Permission is hereby granted, free of charge, ... the above copyright notice and this permission notice ... \"Commons Clause\" License Condition v1.0";
        assert_eq!(detect_licence_text(cc).0, "LicenseRef-Commons-Clause");
        assert_eq!(detect_licence_text("All rights reserved.").0, "NOASSERTION");
        assert_eq!(
            detect_licence_text("// SPDX-License-Identifier: MPL-2.0\n").1,
            "spdx-line"
        );
        // Two unrelated families in one file: fail closed.
        let both = format!("{mit}\n\nApache License\nVersion 2.0, January 2004");
        assert_eq!(
            detect_licence_text(&both),
            ("NOASSERTION".into(), "several-licences")
        );
    }

    #[test]
    fn list_licence_gate() {
        assert!(check_list_licence("CC-BY-NC-ND-4.0").is_err());
        assert!(check_list_licence("CC-BY-SA-3.0").is_ok());
        assert!(check_list_licence("MIT").is_ok());
        assert!(check_list_licence("NOASSERTION").is_err());
    }

    #[test]
    fn yaml_subset_reads_project_file() {
        let y = "name: 'It''s'\nwebsite_url: https://a.example\nlicenses:\n  - MIT\n  - GPL-3.0\ncurrent_release:\n  tag: v1\nplatforms:\n  - Go\narchived: false\n";
        let kv = yaml_subset(y);
        assert_eq!(kv[0], ("name".into(), vec!["It's".into()]));
        assert_eq!(
            kv.iter().find(|k| k.0 == "licenses").unwrap().1,
            vec!["MIT", "GPL-3.0"]
        );
        assert!(
            kv.iter()
                .find(|k| k.0 == "current_release")
                .unwrap()
                .1
                .is_empty(),
            "nested maps are skipped"
        );
    }

    #[test]
    fn markdown_entries_carry_licence_and_source() {
        let md = "## 🔗 Aggregators\n- [acme/tool](https://github.com/acme/tool) [![acme/tool MCP server](https://glama.ai/b.svg)](https://glama.ai/x) 🐍 🏠 - Does things.\n- [x](javascript:alert(1)) - refused\n- [acme/tool](https://github.com/acme/tool) - duplicate\n- [site](https://example.com) - not github\n";
        let o = MarkdownList {
            list: "l/l",
            list_licence: "MIT",
            commit: "abc",
            path: "README.md",
            kind: "mcp-server",
            licence_cache: None,
        };
        let e = import_markdown(md, &o).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].description, "Does things.");
        assert_eq!(e[0].tags, vec!["Aggregators", "python", "local"]);
        assert_eq!(
            (e[0].licence.as_str(), e[0].licence_evidence.as_str()),
            ("NOASSERTION", "not-fetched")
        );
        assert_eq!(e[0].source.line, 2);
        assert_eq!(e[1].licence_evidence, "not-github");
        assert!(e.iter().all(|x| x.licence_review));
        let nd = MarkdownList {
            list_licence: "CC-BY-NC-ND-4.0",
            ..o
        };
        assert!(import_markdown(md, &nd).is_err());
    }

    #[test]
    fn list_ids_become_spdx_shaped() {
        assert_eq!(spdx_like("GPL-3.0"), "GPL-3.0");
        assert_eq!(spdx_like("\u{2298} Proprietary"), "LicenseRef-Proprietary");
        assert_eq!(spdx_like("\u{2298}"), "");
    }

    #[test]
    fn clean_removes_bidi_and_controls() {
        assert_eq!(clean("a\u{202E}b\u{0007}c", 10), "abc");
        assert_eq!(clean("abcdef", 3), "abc");
    }

    #[test]
    fn search_ranks_and_filters() {
        let mk = |n: &str, d: &str, l: &str| CatalogEntry {
            id: n.into(),
            kind: "mcp-server".into(),
            name: n.into(),
            url: String::new(),
            source_code_url: None,
            description: d.into(),
            licence: l.into(),
            licence_evidence: "licence-file".into(),
            licence_review: false,
            tags: vec![],
            platforms: vec![],
            source: SourceRef {
                list: "l".into(),
                list_licence: "MIT".into(),
                commit: "c".into(),
                path: "p".into(),
                line: 1,
            },
            attribution: None,
        };
        let es = vec![
            mk("pg", "postgres database tool", "MIT"),
            mk("postgres-mcp", "db", "AGPL-3.0"),
        ];
        let r = search(
            &es,
            &Query {
                text: "postgres",
                limit: 5,
                ..Default::default()
            },
        );
        assert_eq!(r[0].name, "postgres-mcp");
        let allow = vec!["mit".to_string()];
        let r = search(
            &es,
            &Query {
                text: "postgres",
                allow_licences: Some(&allow),
                limit: 5,
                ..Default::default()
            },
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "pg");
    }

    #[test]
    fn heading_html_anchor_is_dropped() {
        assert_eq!(
            strip_tags("\u{1F517} <a name=\"aggregators\"></a>Aggregators"),
            "\u{1F517} Aggregators"
        );
        assert_eq!(strip_tags("a < b"), "a < b");
    }
}
