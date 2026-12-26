//! File: claude-rust/core/src/settings_bundle.rs
//!
//! Purpose: the NEXUS settings bundle (`nexus-settings/1`): one JSON document that carries a person's project
//! settings to another computer or another person, as a plain file, an offline code or a short share code
//! (crate::settings_pack). Sections: desktop config, routing policy, projects (instructions, knowledge, repos,
//! credits, checks, coordinator rules/settings/resources/memory via crate::coord::portable), connections,
//! local connectors, project memory files (docs/project-memory layout) and, only on request, secrets.
//! Feature page: docs/features/settings-export-and-share.md.
//!
//! Inputs: the stores of this computer (trusted) for export; a bundle from someone else (UNTRUSTED) for import.
//! Outputs: a bundle value; for import the lists of store actions to apply (the plan the person reads first is made
//! by crate::settings_plan from the same functions).
//!
//! Security:
//!  - Profiles: `full` keeps everything except secret values; `redacted` also removes local paths, internal ids,
//!    e-mail addresses, UUIDs, hosting ids, private hosts and words on the deny list (rule ids R01..R08 are the
//!    same as scripts/sync_project_memory.py so both tools agree; R09 home paths and R10 secret-looking strings
//!    are added here). CWE-200, CWE-359.
//!  - Secret VALUES are never written in clear: they are only exported when the person asks and gives a
//!    passphrase, inside an AES-256-GCM envelope keyed by PBKDF2 (crate::settings_pack; CWE-312, CWE-522).
//!    Secret-looking strings found in ordinary text are counted as warnings in `full` and removed in `redacted`.
//!  - Import is allow-listed and size-capped (CWE-20, CWE-400): unknown keys are dropped, every value later
//!    goes through the existing validators (crate::config, crate::develop::apply, crate::coord::apply,
//!    crate::connections::check_connection, crate::mcp_stdio::check_local).
//!  - Import acts as the person only after the person confirmed the plan (NIST AC-3, AC-6). It never turns
//!    Connections on, never approves a check (checks arrive unapproved), never starts a local connector, and
//!    never replaces an existing secret without saying so in the plan (CWE-862, CWE-1188).
//!  - What the redacted profile took out of the desktop settings is never written over the receiver's own value
//!    ([`next_config`]): a placeholder is not a program path or a folder (CWE-20).
//!  - Start options that fit only one computer ([`COMPUTER_OPTIONS`]) are neither exported nor imported, so a file
//!    from elsewhere cannot stop the receiver's runtime from starting (CWE-20, NIST SI-10).
//!  - Imported text that steers models (instructions, rules, memory) is shown in the plan so the person sees what
//!    future threads will be told (persistent prompt-injection risk, OWASP LLM01).
//!
//! Dependencies: serde_json, regex, sha2; crate::settings_pack, crate::develop, crate::coord, crate::connections,
//! crate::mcp_stdio.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::coord::{self, Coord};
use crate::develop::Board;
use crate::settings_pack as sp;

/// Format id of a bundle.
pub const FORMAT: &str = "nexus-settings/1";
/// Largest bundle accepted for import (bytes of JSON).
pub const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
/// Most memory files in one bundle (same cap as the docs/project-memory layout).
pub const MAX_MEMORY_FILES: usize = 200;
/// Largest memory file.
pub const MAX_MEMORY_FILE_BYTES: usize = 64 * 1024;
/// Most secrets in one bundle.
pub const MAX_SECRETS: usize = 64;

/// The sections a bundle can hold.
pub const SECTIONS: [&str; 7] = [
    "desktopConfig",
    "routing",
    "projects",
    "connections",
    "localConnectors",
    "memory",
    "secrets",
];

/// Export profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Full,
    Redacted,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        match s {
            "full" => Some(Profile::Full),
            "redacted" => Some(Profile::Redacted),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Full => "full",
            Profile::Redacted => "redacted",
        }
    }
}

/// What to export.
#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub profile: Profile,
    /// Sections to include (names from [`SECTIONS`]); `secrets` is only honoured with a passphrase.
    pub sections: BTreeSet<String>,
    /// Only this project (id or exact name); None = every project that is not archived.
    pub project: Option<String>,
    /// Passphrase for the secrets envelope; required when `sections` has `secrets`.
    pub passphrase: Option<String>,
    /// Extra words to remove in the redacted profile (rule R01), lower-cased.
    pub extra_terms: BTreeSet<String>,
    /// ISO time written to `createdAt`.
    pub created_at: String,
    /// App name and version written to `app`.
    pub app: String,
}

impl ExportOptions {
    /// Every section except secrets, redacted.
    pub fn redacted_default(created_at: &str, app: &str) -> ExportOptions {
        ExportOptions {
            profile: Profile::Redacted,
            sections: SECTIONS
                .iter()
                .filter(|s| **s != "secrets")
                .map(|s| s.to_string())
                .collect(),
            project: None,
            passphrase: None,
            extra_terms: BTreeSet::new(),
            created_at: created_at.into(),
            app: app.into(),
        }
    }
}

/// The stores read for an export. Each is optional: a missing store is a missing section.
#[derive(Clone, Debug, Default)]
pub struct Sources {
    /// The validated desktop config (crate::config_store export).
    pub desktop_config: Option<Value>,
    pub board: Option<Board>,
    pub coord: Option<Coord>,
    /// Vault slot `connections` (crate::connections::State::to_value).
    pub connections: Option<Value>,
    /// Vault slot `local-connectors` (crate::mcp_stdio::State::to_value).
    pub local_connectors: Option<Value>,
    /// Documenter settings by board project id, already in the portable form (crate::docs_kit::portable_settings).
    pub documenter: BTreeMap<String, Value>,
    /// Project memory files: (path relative to docs/project-memory, text).
    pub memory_files: Vec<(String, String)>,
    /// Secret values by name; filled by the caller only when the person asked for secrets.
    pub secrets: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------------------------------------------
// Redaction (same ids as scripts/sync_project_memory.py)
// ---------------------------------------------------------------------------------------------------------------

/// SHA-256 of lower-cased deny-list words (copied from scripts/sync_project_memory.py so both tools agree; the
/// words themselves are not published). CWE-359.
const DENY_TERM_SHA256: [&str; 4] = [
    "02218d8f87efd7b2adf9fc4ad624f7cb941027111e371ec37c68a30517ba82f8",
    "0a22715ad8c235e514f82168eb43bc7eaaae068c67b9cf5267bb0d8d0c1ae111",
    "936c8fdcbac6279f19049ec83ce55f19cc0fff0c16f422210b22ae21ad629441",
    "a5276c096000b933f6e6bdc2d2e8940e3ee0dd9b35877644d2ec4aab8a898e7f",
];

static TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9][A-Za-z0-9-]*").expect("token regex"));

/// Pattern rules: (id, pattern, replacement). The regex crate is linear-time (no ReDoS, CWE-1333).
static RULES: LazyLock<Vec<(&'static str, Regex, &'static str)>> = LazyLock::new(|| {
    let r = |p: &str| Regex::new(p).expect("redaction regex");
    vec![
        (
            "R02",
            r(r#"\b[A-Za-z]:\\(?:[^\s`'")\],;]*[^\s`'")\],;.])?"#),
            "<pc-path>",
        ),
        (
            "R03",
            r(r#"%TEMP%\\(?:[^\s`'")\],;]*[^\s`'")\],;.])?"#),
            "<pc-temp-path>",
        ),
        // R04 (bare drive letters) needs look-around; see redact_r04.
        (
            "R05",
            r(r"\b(?:cmsg|chan|cse|session|user)_[A-Za-z0-9]{12,}\b"),
            "<internal-id>",
        ),
        (
            "R06",
            r(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
            "<email>",
        ),
        (
            "R07",
            r(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
            "<reference-id>",
        ),
        ("R08", r(r"\bdpl_[A-Za-z0-9]{8,}\b"), "<hosting-id>"),
        // Added here: home folders on Linux and macOS (they name the account).
        ("R09", r(r#"(?:/home|/Users)/[^/\s`'"),;]+"#), "<home>"),
    ]
});

/// Long base64 or hex runs, the second half of R10.
static LONG_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[A-Fa-f0-9]{40,}|[A-Za-z0-9+/]{40,}={0,2})").expect("static pattern")
});

/// R10: replaces secret-looking strings and counts them: the token shapes of `nexus-redact` (one list for the whole
/// engine) and long base64/hex runs. Removing a false positive in the redacted profile is the safe failure (CWE-200,
/// CWE-798).
fn redact_r10(text: &str) -> (String, u64) {
    let (t, tokens) = nexus_redact::replace_tokens(text, "<secret>");
    let runs = LONG_RUN.find_iter(&t).count();
    (
        LONG_RUN.replace_all(&t, "<secret>").into_owned(),
        (tokens + runs) as u64,
    )
}

fn is_denied(word: &str, extra: &BTreeSet<String>) -> bool {
    let low = word.to_lowercase();
    if extra.contains(&low) {
        return true;
    }
    let h: String = Sha256::digest(low.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    DENY_TERM_SHA256.contains(&h.as_str())
}

/// R04: `A:`, `C:` or `D:` not preceded by a word character, `\` or `/`, and followed by white space, `/`, `)`,
/// `.`, `,`, `;` or the end (the Python rule's look-around, done by hand because the regex crate has none).
fn redact_r04(text: &str, counts: &mut BTreeMap<String, u64>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut n = 0;
    while i < b.len() {
        let c = b[i];
        if matches!(c, b'A' | b'C' | b'D') && i + 1 < b.len() && b[i + 1] == b':' {
            let prev_ok = i == 0 || {
                let p = b[i - 1];
                !(p.is_ascii_alphanumeric() || p == b'_' || p == b'\\' || p == b'/' || p >= 0x80)
            };
            let next_ok = i + 2 >= b.len()
                || matches!(
                    b[i + 2],
                    b' ' | b'\t' | b'\n' | b'\r' | b'/' | b')' | b'.' | b',' | b';'
                );
            if prev_ok && next_ok {
                out.push_str("<drive>");
                i += 2;
                n += 1;
                continue;
            }
        }
        // Copy one whole UTF-8 character.
        let len = utf8_len(c);
        out.push_str(&text[i..(i + len).min(text.len())]);
        i += len;
    }
    if n > 0 {
        *counts.entry("R04".into()).or_default() += n;
    }
    out
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// Applies every redaction rule to `text`, adding hit counts per rule id.
pub fn redact_text(
    text: &str,
    counts: &mut BTreeMap<String, u64>,
    extra: &BTreeSet<String>,
) -> String {
    let mut hits = 0u64;
    let t = TOKEN_RE.replace_all(text, |m: &regex::Captures| {
        if is_denied(&m[0], extra) {
            hits += 1;
            "<redacted-name>".to_string()
        } else {
            m[0].to_string()
        }
    });
    if hits > 0 {
        *counts.entry("R01".into()).or_default() += hits;
    }
    let mut t = t.into_owned();
    // Python order: R02, R03, R04, R05..R08; then the two rules added here.
    for (id, re, repl) in RULES.iter() {
        if *id == "R05" {
            t = redact_r04(&t, counts);
        }
        let n = re.find_iter(&t).count() as u64;
        if n > 0 {
            t = re.replace_all(&t, *repl).into_owned();
            *counts.entry((*id).into()).or_default() += n;
        }
    }
    let (t, n) = redact_r10(&t);
    if n > 0 {
        *counts.entry("R10".into()).or_default() += n;
    }
    t
}

/// Counts secret-looking strings without changing anything (warnings in the full profile).
fn count_secret_like(v: &Value) -> u64 {
    match v {
        Value::String(s) => redact_r10(s).1,
        Value::Array(a) => a.iter().map(count_secret_like).sum(),
        Value::Object(o) => o.values().map(count_secret_like).sum(),
        _ => 0,
    }
}

/// Redacts every string in a JSON value (object keys are left as they are; they are schema names).
fn redact_value(v: &mut Value, counts: &mut BTreeMap<String, u64>, extra: &BTreeSet<String>) {
    match v {
        Value::String(s) => *s = redact_text(s, counts, extra),
        Value::Array(a) => a.iter_mut().for_each(|x| redact_value(x, counts, extra)),
        Value::Object(o) => o.values_mut().for_each(|x| redact_value(x, counts, extra)),
        _ => {}
    }
}

/// True for a host that only makes sense inside one network (an IP literal, `localhost` or a private suffix).
fn is_private_host(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return true;
    };
    match u.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            d == "localhost"
                || [
                    ".local",
                    ".lan",
                    ".internal",
                    ".home",
                    ".corp",
                    ".intranet",
                    ".localdomain",
                ]
                .iter()
                .any(|s| d.ends_with(s))
                || !d.contains('.')
        }
        Some(_) => true, // IPv4 / IPv6 literal
        None => true,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------------------------

fn project_matches(p: &crate::develop::Project, filter: &Option<String>) -> bool {
    match filter {
        Some(f) => p.id == *f || p.name == *f,
        None => !p.archived,
    }
}

/// Builds a bundle.
/// @returns the bundle value, or a message (e.g. secrets asked without a passphrase).
/// Security: see the module header; secret values only ever leave inside a passphrase envelope.
pub fn build(src: &Sources, opts: &ExportOptions) -> Result<Value, String> {
    let want = |s: &str| opts.sections.contains(s);
    let redacted = opts.profile == Profile::Redacted;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();
    let mut sections = Map::new();

    if want("desktopConfig") {
        if let Some(cfg) = &src.desktop_config {
            let mut c = cfg.clone();
            // SECURITY: optional features stay on the computer where someone switched them on: an address, a key name
            // or an authorization statement of one person must not act for another (UIX-11, CWE-1188, CWE-200).
            if let Some(o) = c.as_object_mut() {
                o.remove("extras");
            }
            // In both profiles: these options would not fit the computer that imports the file.
            if let Some(args) = runtime_args_mut(&mut c) {
                let (travel, stay) = split_args(args);
                if !stay.is_empty() {
                    notes.push(format!("not in the file, because they fit only this computer: {}", option_names(&stay)));
                }
                *args = travel;
            }
            if redacted {
                // Machine-specific places: model folders and the engine database.
                if let Some(o) = c.as_object_mut() {
                    if o.contains_key("modelRoots") {
                        o.insert("modelRoots".into(), json!([]));
                    }
                    if o.contains_key("engineStatePath") {
                        o.insert("engineStatePath".into(), Value::Null);
                    }
                }
                redact_value(&mut c, &mut counts, &opts.extra_terms);
            }
            sections.insert("desktopConfig".into(), c);
        }
    }

    if want("routing") {
        if let Some(b) = &src.board {
            sections.insert(
                "routing".into(),
                serde_json::to_value(&b.routing).map_err(|_| "routing".to_string())?,
            );
        }
    }

    if want("projects") {
        if let Some(b) = &src.board {
            let mut list = Vec::new();
            let mut names = BTreeSet::new();
            for p in b
                .projects
                .iter()
                .filter(|p| project_matches(p, &opts.project))
            {
                let credits: Vec<Value> = b
                    .credits
                    .iter()
                    .filter(|c| c.project_id == p.id)
                    .map(|c| {
                        json!({ "name": c.name, "url": c.url, "licence": c.licence, "kind": c.kind,
                                "usedIn": c.used_in, "evidence": c.evidence })
                    })
                    .collect();
                // SECURITY: checks travel without approval or run history; the receiver approves them again.
                let checks: Vec<Value> = b
                    .checks
                    .iter()
                    .filter(|c| c.project_id == p.id)
                    .map(|c| {
                        json!({ "name": c.name, "argv": c.argv, "workdir": c.workdir,
                                "timeoutSecs": c.timeout_secs })
                    })
                    .collect();
                let mut entry = json!({
                    "name": p.name,
                    "description": p.description,
                    "instructions": p.instructions,
                    "knowledge": p.knowledge,
                    "repos": p.repos,
                    "docsFolder": p.docs_folder,
                    "workspaces": if redacted { Vec::new() } else { p.workspaces.clone() },
                    "credits": credits,
                    "checks": checks,
                });
                if let Some(c) = &src.coord {
                    entry["coordinator"] = coord::portable(c, &p.id);
                }
                if let Some(d) = src.documenter.get(&p.id) {
                    entry["documenter"] = d.clone();
                }
                if redacted {
                    redact_value(&mut entry, &mut counts, &opts.extra_terms);
                }
                // An import finds a project by its name, so two projects with one name (or with one name left after
                // the redaction) get a number here; `check` refuses a file that names a project twice.
                let name = str_of(&entry, "name");
                let mut unique = name.clone();
                for n in 2.. {
                    if names.insert(unique.clone()) {
                        break;
                    }
                    let start: String = name.chars().take(crate::develop::MAX_TITLE - 12).collect();
                    unique = format!("{start} ({n})");
                }
                if unique != name {
                    notes.push(format!(
                        "two projects are called \"{}\"; one is in the file as \"{unique}\"",
                        short(&name, 60)
                    ));
                    entry["name"] = json!(unique);
                }
                list.push(entry);
            }
            if opts.project.is_some() && list.is_empty() {
                return Err("No project with that id or name.".into());
            }
            sections.insert("projects".into(), Value::Array(list));
        }
    }

    if want("connections") {
        if let Some(v) = &src.connections {
            let st = crate::connections::State::from_value(v);
            let mut items = Vec::new();
            for c in &st.items {
                let mut x = c.to_value();
                if redacted && is_private_host(&c.base_url) {
                    // A host inside one network names that network; leave the entry out.
                    *counts.entry("private-host".into()).or_default() += 1;
                    continue;
                }
                if redacted {
                    redact_value(&mut x, &mut counts, &opts.extra_terms);
                }
                items.push(x);
            }
            // SECURITY: the on/off switch is not exported; import never turns network access on.
            sections.insert("connections".into(), json!({ "items": items }));
        }
    }

    if want("localConnectors") {
        if let Some(v) = &src.local_connectors {
            let st = crate::mcp_stdio::State::from_value(v);
            let mut items = Vec::new();
            for l in &st.items {
                let mut x = l.to_value();
                if let Some(o) = x.as_object_mut() {
                    o.remove("digest");
                    if redacted {
                        o.insert("folders".into(), json!([]));
                    }
                }
                if redacted {
                    redact_value(&mut x, &mut counts, &opts.extra_terms);
                }
                items.push(x);
            }
            sections.insert("localConnectors".into(), json!({ "items": items }));
        }
    }

    if want("memory") && !src.memory_files.is_empty() {
        let mut files = Vec::new();
        for (path, text) in src.memory_files.iter().take(MAX_MEMORY_FILES) {
            if !is_memory_path(path) || text.len() > MAX_MEMORY_FILE_BYTES {
                notes.push(
                    "a memory file was left out (its name or size breaks the layout rules)"
                        .to_string(),
                );
                continue;
            }
            let t = if redacted {
                redact_text(text, &mut counts, &opts.extra_terms)
            } else {
                text.clone()
            };
            files.push(json!({ "path": path, "text": t }));
        }
        sections.insert(
            "memory".into(),
            json!({ "schema": "nexus-project-memory/v1", "files": files }),
        );
    }

    let mut bundle = json!({
        "format": FORMAT,
        "profile": opts.profile.as_str(),
        "createdAt": opts.created_at,
        "app": opts.app,
        "sections": Value::Object(sections),
        "secrets": Value::Null,
        "redactions": counts,
        "notes": notes,
    });

    // Warn about secret-looking strings kept in a full export (they were removed in a redacted one).
    if !redacted {
        let n = count_secret_like(&bundle["sections"]);
        if n > 0 {
            bundle["notes"].as_array_mut().map(|a| {
                a.push(json!(format!(
                    "{n} secret-looking string(s) are in ordinary text; use the redacted profile to remove them"
                )))
            });
        }
    }

    if want("secrets") {
        let pass = opts
            .passphrase
            .as_deref()
            .filter(|p| p.chars().count() >= 12)
            .ok_or(
                "Secrets are only exported encrypted: give a passphrase of at least 12 characters.",
            )?;
        if src.secrets.len() > MAX_SECRETS {
            return Err(format!("At most {MAX_SECRETS} secrets."));
        }
        let names: Vec<&String> = src.secrets.keys().collect();
        let plain = serde_json::to_vec(&src.secrets).map_err(|_| "secrets".to_string())?;
        let packed = sp::pack(&plain).map_err(str::to_string)?;
        // SECURITY: AES-256-GCM, PBKDF2-HMAC-SHA256 600k rounds (CWE-312, CWE-916).
        let env = sp::seal_envelope(&packed, sp::Kdf::Passphrase, None, Some(pass))
            .map_err(str::to_string)?;
        bundle["secrets"] = json!({ "names": names, "envelope": sp::to_code(&env) });
    }
    Ok(bundle)
}

/// True for a path of the docs/project-memory layout: `README.md`, `PROJECT-INSTRUCTIONS.md`, `STANDING-RULES.md`,
/// `manifest.json`, or `memory/<slug>.md` (no folders, no `..`; CWE-22).
pub fn is_memory_path(p: &str) -> bool {
    if matches!(
        p,
        "README.md" | "PROJECT-INSTRUCTIONS.md" | "STANDING-RULES.md" | "manifest.json"
    ) {
        return true;
    }
    let Some(name) = p
        .strip_prefix("memory/")
        .and_then(|n| n.strip_suffix(".md"))
    else {
        return false;
    };
    name == "MEMORY"
        || (!name.is_empty()
            && name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
}

/// Pretty JSON text of a bundle (the plain file format).
pub fn to_file_text(bundle: &Value) -> String {
    let mut s = serde_json::to_string_pretty(bundle).unwrap_or_default();
    s.push('\n');
    s
}

/// The compact form used inside packed codes: canonical JSON (sorted keys, no spaces), so equal settings give
/// equal bytes and the dictionary sees the same key order every time.
pub fn to_compact(bundle: &Value) -> Result<Vec<u8>, String> {
    crate::canonical::canonical_json(bundle)
        .map(String::into_bytes)
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------------------------------------------

/// Reads anything a person may paste or open: a plain bundle file, an offline code, packed bytes or an envelope.
/// @param passphrase for passphrase envelopes.
/// @param token for envelopes fetched with a share code.
/// @returns the bundle value (not yet checked; call [`check`]).
pub fn read_any(
    data: &[u8],
    passphrase: Option<&str>,
    token: Option<&sp::ShareToken>,
) -> Result<Value, String> {
    if data.len() > sp::MAX_CODE_CHARS {
        return Err("The file is too large to be NEXUS settings.".into());
    }
    let trimmed = std::str::from_utf8(data).ok().map(str::trim);
    let bytes: Vec<u8> = match trimmed {
        Some(t) if t.starts_with('{') => return parse_json(t.as_bytes()),
        Some(t) if t.len() >= 4 && t[..4].eq_ignore_ascii_case(sp::CODE_PREFIX) => {
            sp::from_code(t).map_err(str::to_string)?
        }
        _ => data.to_vec(),
    };
    let packed = if sp::is_envelope(&bytes) {
        sp::open_envelope(&bytes, token.map(|t| t.bytes()), passphrase).map_err(str::to_string)?
    } else {
        bytes
    };
    let plain = sp::unpack(&packed).map_err(str::to_string)?;
    parse_json(&plain)
}

fn parse_json(b: &[u8]) -> Result<Value, String> {
    if b.len() > MAX_BUNDLE_BYTES {
        return Err("The settings are larger than 4 MiB.".into());
    }
    serde_json::from_slice(b).map_err(|_| "This is not a NEXUS settings file.".to_string())
}

/// Checks an incoming bundle and keeps only known sections (CWE-20). Values inside sections are checked again by
/// each store's own validator when they are applied.
pub fn check(v: &Value) -> Result<Value, String> {
    let o = v.as_object().ok_or("This is not a NEXUS settings file.")?;
    if o.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err("This settings file has an unknown format (expected nexus-settings/1).".into());
    }
    let profile = o
        .get("profile")
        .and_then(Value::as_str)
        .and_then(Profile::parse)
        .ok_or("The settings file has an unknown profile.")?;
    let mut sections = Map::new();
    if let Some(s) = o.get("sections").and_then(Value::as_object) {
        for name in SECTIONS.iter().filter(|n| **n != "secrets") {
            if let Some(x) = s.get(*name) {
                sections.insert((*name).into(), x.clone());
            }
        }
    }
    if let Some(projects) = sections.get_mut("projects").and_then(Value::as_array_mut) {
        // SECURITY: one spelling and one entry per project from here on. The stores trim a name, so " Demo" would
        // make a second "Demo" next to the one the plan shows, and a second entry could change what the first one
        // announced (CWE-451, CWE-20).
        let mut seen = BTreeSet::new();
        for p in projects.iter_mut().filter(|p| p.is_object()) {
            let name = str_of(p, "name").trim().to_string();
            if !seen.insert(name.clone()) {
                return Err(format!(
                    "This file names the project \"{}\" twice. Rename one of them where the file was made and export again.",
                    short(&name, 60)
                ));
            }
            p["name"] = json!(name);
        }
    }
    let secrets = match o.get("secrets") {
        Some(Value::Object(s)) => {
            let env = s
                .get("envelope")
                .and_then(Value::as_str)
                .ok_or("bad secrets")?;
            let names: Vec<String> = s
                .get("names")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if names.len() > MAX_SECRETS || env.len() > 1024 * 1024 {
                return Err("The secrets part is too large.".into());
            }
            json!({ "names": names, "envelope": env })
        }
        _ => Value::Null,
    };
    let text = |k: &str, max: usize| -> String {
        o.get(k)
            .and_then(Value::as_str)
            .map(|s| s.chars().filter(|c| !c.is_control()).take(max).collect())
            .unwrap_or_default()
    };
    Ok(json!({
        "format": FORMAT,
        "profile": profile.as_str(),
        "createdAt": text("createdAt", 40),
        "app": text("app", 80),
        "sections": sections,
        "secrets": secrets,
        "redactions": o.get("redactions").filter(|r| r.is_object()).cloned().unwrap_or(json!({})),
    }))
}

/// Opens the secrets part of a checked bundle, and checks that every key can be stored and is on the file's list.
/// Callers open it before the first store is written, so a wrong passphrase changes nothing.
/// @returns name -> value; the caller stores them and must not log them (CWE-532).
pub fn open_secrets(bundle: &Value, passphrase: &str) -> Result<BTreeMap<String, String>, String> {
    let env = bundle["secrets"]["envelope"]
        .as_str()
        .ok_or("This settings file has no secrets.")?;
    let bytes = sp::from_code(env).map_err(str::to_string)?;
    let packed = sp::open_envelope(&bytes, None, Some(passphrase)).map_err(str::to_string)?;
    let plain = sp::unpack(&packed).map_err(str::to_string)?;
    let map: BTreeMap<String, String> =
        serde_json::from_slice(&plain).map_err(|_| "The secrets part is damaged.".to_string())?;
    if map.len() > MAX_SECRETS {
        return Err("The secrets part is too large.".into());
    }
    // SECURITY: the question names the keys from the plain list in the file; what is saved comes from the encrypted
    // part. A sender can write anything into the list, so both must hold the same names (CWE-451, CWE-345).
    let listed: BTreeSet<&str> = bundle["secrets"]["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if listed != map.keys().map(String::as_str).collect() {
        return Err("The list of keys in this file does not match the keys inside it, so nothing was imported.".into());
    }
    // Checked here, so the key store cannot refuse one after other settings were already saved.
    for (name, value) in &map {
        crate::secrets::check_secret(name, value).map_err(|e| format!("Key {}: {}", short(name, 64), e.message))?;
    }
    Ok(map)
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn short(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{t}…")
    } else {
        t
    }
}

/// Develop-board actions for the projects and routing of a checked bundle, applied as the person.
/// Each entry is (action, payload); `projectId` "@name" means "the project with this name" and is resolved by
/// [`apply_board`].
pub fn board_actions(bundle: &Value) -> Vec<(String, Value)> {
    let s = &bundle["sections"];
    let mut out = Vec::new();
    for p in s
        .get("projects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = str_of(p, "name");
        let mut payload = json!({
            "name": name,
            "description": str_of(p, "description"),
            "instructions": str_of(p, "instructions"),
        });
        for k in ["knowledge", "repos", "workspaces"] {
            if let Some(v) = p
                .get(k)
                .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            {
                payload[k] = v.clone();
            }
        }
        if let Some(d) = p
            .get("docsFolder")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
        {
            payload["docsFolder"] = json!(d);
        }
        out.push(("@project".into(), payload));
        let pid = format!("@{name}");
        for c in p
            .get("credits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mut x = c.clone();
            x["projectId"] = json!(pid);
            out.push(("creditAdd".into(), x));
        }
        for c in p
            .get("checks")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mut x = c.clone();
            x["projectId"] = json!(pid);
            out.push(("checkAdd".into(), x));
        }
    }
    if let Some(r) = s.get("routing") {
        out.push(("routingSet".into(), json!({ "policy": r })));
    }
    out
}

/// Applies [`board_actions`] to a board as the person. A project with the same name is updated, otherwise one
/// is created. Credits and checks already present (same name) are skipped.
/// @returns one line per change; the first failing validator stops the import with its message.
pub fn apply_board(b: &mut Board, bundle: &Value, now: f64) -> Result<Vec<String>, String> {
    use crate::develop::{apply, Actor};
    let redacted = is_redacted(bundle);
    let mut done = Vec::new();
    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    for (action, mut p) in board_actions(bundle) {
        if action == "@project" {
            let name = str_of(&p, "name");
            if let Some(existing) = b
                .projects
                .iter()
                .find(|x| x.name == name)
                .map(|x| x.id.clone())
            {
                p["id"] = json!(existing);
                if let Some(o) = p.as_object_mut() {
                    o.remove("name");
                }
                if let Some(mine) = b.projects.iter().find(|x| x.id == existing).filter(|_| redacted) {
                    let kept = keep_hidden_fields(&mut p, mine);
                    if !kept.is_empty() {
                        done.push(format!(
                            "skipped {} of project {name}: {HIDDEN_PART}",
                            kept.join(", ")
                        ));
                    }
                }
                apply(b, Actor::Person, "projectUpdate", &p, now)?;
                ids.insert(name.clone(), existing);
                done.push(format!("updated project {name}"));
            } else {
                let v = apply(b, Actor::Person, "projectCreate", &p, now)?;
                ids.insert(name.clone(), str_of(&v, "id"));
                done.push(format!("created project {name}"));
            }
            continue;
        }
        if action == "routingSet" {
            // Name the section, so the person knows which part of the file the validator refused.
            apply(b, Actor::Person, "routingSet", &p, now).map_err(|e| format!("Routing: {e}"))?;
            done.push("set the routing policy".into());
            continue;
        }
        if let Some(r) = p
            .get("projectId")
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix('@'))
        {
            let id = ids.get(r).cloned().ok_or("project missing")?;
            let name = str_of(&p, "name");
            let dup = match action.as_str() {
                "creditAdd" => b
                    .credits
                    .iter()
                    .any(|c| c.project_id == id && c.name == name),
                "checkAdd" => b
                    .checks
                    .iter()
                    .any(|c| c.project_id == id && c.name == name),
                _ => false,
            };
            if dup {
                continue;
            }
            p["projectId"] = json!(id);
        }
        apply(b, Actor::Person, &action, &p, now)?;
        done.push(match action.as_str() {
            "checkAdd" => format!("added check {} (not approved)", str_of(&p, "name")),
            "creditAdd" => format!("added credit {}", str_of(&p, "name")),
            _ => "routing set".into(),
        });
    }
    Ok(done)
}

/// Project name to board project id, for [`apply_coord`] and [`apply_documenter`].
/// Two projects of a board can have the same name; the first one counts, as in [`apply_board`], so that all parts of
/// an import go to the project that the plan compares.
pub fn project_ids(b: &Board) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for p in &b.projects {
        out.entry(p.name.clone()).or_insert_with(|| p.id.clone());
    }
    out
}

/// Why something from a redacted file is left out, as the plan and the result say it.
const HIDDEN_PART: &str = "part of it was hidden when this file was made, so yours stays";
/// Why a rule or note of a settings file was not saved (FQK-13).
const SECRET_PART: &str = "it looks like it holds a key, token or password";

fn is_redacted(bundle: &Value) -> bool {
    bundle["profile"].as_str() == Some(Profile::Redacted.as_str())
}

/// Removes from a project update the fields where the file only has a placeholder for something this computer has.
/// @param update the `projectUpdate` payload. @param mine the project as it is here.
/// @returns the names of the fields that stay as they are. A field that is empty here takes the text with the
/// placeholder: nothing is lost, and the plan shows it.
fn keep_hidden_fields(update: &mut Value, mine: &crate::develop::Project) -> Vec<&'static str> {
    let Some(o) = update.as_object_mut() else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    for (key, label, have) in [
        ("description", "description", !mine.description.is_empty()),
        ("instructions", "instructions", !mine.instructions.is_empty()),
        ("docsFolder", "docs folder", !mine.docs_folder.is_empty()),
        ("knowledge", "knowledge", !mine.knowledge.is_empty()),
        ("repos", "repositories", !mine.repos.is_empty()),
        ("workspaces", "folders", !mine.workspaces.is_empty()),
    ] {
        if have && o.get(key).is_some_and(has_placeholder) {
            o.remove(key);
            kept.push(label);
        }
    }
    kept
}

/// Applies the coordinator part of each project (rules, switches, resources, memory notes) as the person.
/// Rules already present with the same text, and resources with the same name, are skipped.
/// @param project_ids project name -> board project id (from the board after [`apply_board`]).
pub fn apply_coord(
    c: &mut Coord,
    bundle: &Value,
    project_ids: &BTreeMap<String, String>,
    now: f64,
) -> Result<Vec<String>, String> {
    let who = coord::Who::Person;
    let mut done = Vec::new();
    for p in bundle["sections"]["projects"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let Some(portable) = p.get("coordinator") else {
            continue;
        };
        if portable.get("schema").and_then(Value::as_str) != Some("nexus-coord-portable/1") {
            continue;
        }
        let Some(pid) = project_ids.get(&str_of(p, "name")) else {
            continue;
        };
        for r in portable
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let text = str_of(r, "text");
            let all = r
                .get("allProjects")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let scope = if all { String::new() } else { pid.clone() };
            if c.rules
                .iter()
                .any(|x| x.text == text && x.project_id == scope && x.status == "active")
            {
                continue;
            }
            let mut payload = json!({ "text": text, "quote": str_of(r, "quote") });
            if !all {
                payload["projectId"] = json!(pid);
            }
            if coord::refuse_secrets(&payload).is_err() {
                done.push(format!("skipped a standing rule: {SECRET_PART}"));
                continue;
            }
            coord::apply(c, &who, "ruleAdd", &payload, now)?;
            done.push(format!("added standing rule \"{}\"", short(&text, 60)));
        }
        if let Some(s) = portable.get("settings") {
            let mut payload = json!({ "projectId": pid });
            for k in ["autoDecide", "copyCoordinator"] {
                if let Some(v) = s.get(k).and_then(Value::as_bool) {
                    payload[k] = json!(v);
                }
            }
            coord::apply(c, &who, "settingsSet", &payload, now)?;
            done.push("set coordinator switches".into());
        }
        for r in portable
            .get("resources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = str_of(r, "name");
            if c.resources
                .iter()
                .any(|x| x.project_id == *pid && x.name == name)
            {
                continue;
            }
            let mut payload = r.clone();
            payload["projectId"] = json!(pid);
            coord::apply(c, &who, "resourceCreate", &payload, now)?;
            done.push(format!("added resource {name}"));
        }
        for m in portable
            .get("memory")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = str_of(m, "name");
            let mine = c.memory.iter().any(|d| d.project_id == *pid && d.name == name);
            if mine && is_redacted(bundle) && has_placeholder(m) {
                done.push(format!("skipped memory note {name}: {HIDDEN_PART}"));
                continue;
            }
            let mut payload = m.clone();
            payload["projectId"] = json!(pid);
            if coord::refuse_secrets(&payload).is_err() {
                done.push(format!("skipped memory note {name}: {SECRET_PART}"));
                continue;
            }
            coord::apply(c, &who, "memoryWrite", &payload, now)?;
            done.push(format!("wrote memory note {name}"));
        }
    }
    Ok(done)
}

/// Reads documenter settings for every board project, keeping only projects whose settings differ from the
/// defaults (so a bundle stays small). Unreadable stores are left out, never fatal.
pub fn load_documenter(develop_dir: &std::path::Path, board: &Board) -> BTreeMap<String, Value> {
    let store = crate::docs_kit::DocsStore::new(develop_dir.to_path_buf());
    let default = crate::docs_kit::portable_settings(&crate::docs_kit::DocsSettings::default());
    let mut out = BTreeMap::new();
    for p in &board.projects {
        if let Ok(s) = store.get(&p.id) {
            let v = crate::docs_kit::portable_settings(&s);
            if v != default {
                out.insert(p.id.clone(), v);
            }
        }
    }
    out
}

/// The documenter settings of one project entry, checked. The plan and the import both read them here.
/// Security: validated on the way in (CWE-20, CWE-22); a bad value stops this project only. A folder name with a
/// placeholder is no folder.
pub fn documenter_settings(
    bundle: &Value,
    portable: &Value,
) -> Result<crate::docs_kit::DocsSettings, String> {
    if is_redacted(bundle) && has_placeholder(portable) {
        return Err(HIDDEN_PART.into());
    }
    crate::docs_kit::settings_from_portable(portable)
}

/// Applies the documenter part of each project as the person (the import itself is the person's approved act).
/// Values are validated by crate::docs_kit::settings_from_portable (folder names stay inside the project).
/// @param project_ids project name -> board project id (from the board after [`apply_board`]).
pub fn apply_documenter(
    develop_dir: &std::path::Path,
    bundle: &Value,
    project_ids: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    let store = crate::docs_kit::DocsStore::new(develop_dir.to_path_buf());
    let mut done = Vec::new();
    for p in bundle["sections"]["projects"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let (Some(d), Some(pid)) = (p.get("documenter"), project_ids.get(&str_of(p, "name")))
        else {
            continue;
        };
        match documenter_settings(bundle, d) {
            Ok(s) => {
                store.set_as_person(pid, s)?;
                done.push(format!(
                    "set documenter settings for {}",
                    short(&str_of(p, "name"), 60)
                ));
            }
            Err(e) => done.push(format!(
                "skipped documenter settings for {}: {e}",
                short(&str_of(p, "name"), 60)
            )),
        }
    }
    Ok(done)
}

/// Deep-merges imported desktop settings over the current ones (objects merge key by key; anything else is
/// replaced). The result must still pass crate::config validation when saved.
pub fn merge_config(current: &Value, incoming: &Value) -> Value {
    match (current, incoming) {
        (Value::Object(a), Value::Object(b)) => {
            let mut out = a.clone();
            for (k, v) in b {
                let merged = match a.get(k) {
                    Some(old) => merge_config(old, v),
                    None => v.clone(),
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (_, v) => v.clone(),
    }
}

/// The placeholders [`redact_text`] writes for a value that names a computer, a person or a key.
const PLACEHOLDERS: [&str; 10] = [
    "<pc-path>",
    "<pc-temp-path>",
    "<drive>",
    "<internal-id>",
    "<email>",
    "<reference-id>",
    "<hosting-id>",
    "<home>",
    "<secret>",
    "<redacted-name>",
];

/// Desktop setting that is free text for a model, not a path, an address or a command. A placeholder in it is
/// ordinary text, so it is imported as it is.
const FREE_TEXT_KEY: &str = "tuning.system_instructions_override";

/// True when a value holds a redaction placeholder anywhere.
fn has_placeholder(v: &Value) -> bool {
    match v {
        Value::String(s) => PLACEHOLDERS.iter().any(|p| s.contains(p)),
        Value::Array(a) => a.iter().any(has_placeholder),
        Value::Object(o) => o.values().any(has_placeholder),
        _ => false,
    }
}

/// Removes from redacted desktop settings every value the redaction took away, and names each one.
/// A list with a hidden part goes as a whole: half a command line or half a list of servers is not what the sender
/// had, and would run or allow something else (CWE-20).
/// @param path dotted path of `v` (empty at the top). @param out collects the paths that were removed.
fn drop_hidden(v: &mut Map<String, Value>, path: &str, out: &mut Vec<String>) {
    let keys: Vec<String> = v.keys().cloned().collect();
    for k in keys {
        let at = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
        // `build` always empties these two in the redacted profile, because they name places on the sender's PC.
        let emptied = (at == "modelRoots" && v[&k].as_array().is_some_and(Vec::is_empty))
            || (at == "engineStatePath" && v[&k].is_null());
        let hidden = match &mut v[&k] {
            Value::Object(o) => {
                drop_hidden(o, &at, out);
                false
            }
            x => at != FREE_TEXT_KEY && has_placeholder(x),
        };
        if emptied || hidden {
            v.remove(&k);
            out.push(at);
        }
    }
}

/// Start options of the runtime that fit only the computer where they were set: its processor, its memory and its own
/// measurements. No runtime ever had `--gpu-share-pct` and `--max-concurrent-models`, and one that gets them stops at
/// the start; older settings files hold them.
pub const COMPUTER_OPTIONS: [&str; 6] = [
    "--cpu-threads",
    "--ram-budget-mb",
    "--gpu-share-pct",
    "--max-concurrent-models",
    "--bench-pick-key",
    "--bench-pick-results",
];

/// The runtime's extra arguments inside desktop settings.
fn runtime_args_mut(config: &mut Value) -> Option<&mut Vec<Value>> {
    config.pointer_mut("/services/runtime/args").and_then(Value::as_array_mut)
}

/// Splits the runtime's extra arguments into those that may travel and the [`COMPUTER_OPTIONS`] with their values,
/// each part in its old order.
fn split_args(args: &[Value]) -> (Vec<Value>, Vec<Value>) {
    let (mut travel, mut stay) = (Vec::new(), Vec::new());
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        let text = a.as_str().unwrap_or("");
        let name = text.split('=').next().unwrap_or(text);
        if !COMPUTER_OPTIONS.contains(&name) {
            travel.push(a.clone());
            continue;
        }
        stay.push(a.clone());
        if name == text {
            // The value is the next item, unless that is another option.
            stay.extend(it.next_if(|v| v.as_str().is_some_and(|s| !s.starts_with("--"))).cloned());
        }
    }
    (travel, stay)
}

/// The names of the [`COMPUTER_OPTIONS`] in `args`, without their values (one of them is a folder of its computer).
fn option_names(args: &[Value]) -> String {
    let names: Vec<&str> = COMPUTER_OPTIONS
        .into_iter()
        .filter(|o| args.iter().filter_map(Value::as_str).any(|a| a.split('=').next() == Some(*o)))
        .collect();
    names.join(", ")
}

/// The start options in a file that an import ignores, for the plan; None when the file has none.
/// @param bundle a checked bundle. @returns names from [`COMPUTER_OPTIONS`], never text of the file (CWE-451).
pub fn ignored_options(bundle: &Value) -> Option<String> {
    let args = bundle.pointer("/sections/desktopConfig/services/runtime/args")?.as_array()?;
    let names = option_names(&split_args(args).1);
    (!names.is_empty()).then_some(names)
}

/// The desktop settings an import would save, before validation: the incoming ones merged over the current ones.
/// For a redacted file the values that the redaction took away are left out, so the receiver keeps its own.
/// [`COMPUTER_OPTIONS`] of the file are ignored, and the receiver's own ones stay.
/// @param current this computer's settings. @param bundle a checked bundle.
/// @returns the merged settings (`current` when the file has none) and the paths that were left out.
pub fn next_config(current: &Value, bundle: &Value) -> (Value, Vec<String>) {
    let mut hidden = Vec::new();
    let Some(incoming) = bundle["sections"].get("desktopConfig") else {
        return (current.clone(), hidden);
    };
    let mut incoming = incoming.clone();
    // SECURITY: never taken from a file, also not from one that was edited by hand (UIX-11, CWE-1188).
    if let Some(o) = incoming.as_object_mut() {
        o.remove("extras");
    }
    if is_redacted(bundle) {
        if let Some(o) = incoming.as_object_mut() {
            drop_hidden(o, "", &mut hidden);
        }
    }
    if let Some(args) = runtime_args_mut(&mut incoming) {
        let mine = current.pointer("/services/runtime/args").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        let travel = split_args(args).0;
        let (my_travel, my_own) = split_args(mine);
        // The same options in the same order keep this computer's list as it is, so the plan shows no change.
        *args = if travel == my_travel { mine.to_vec() } else { travel.into_iter().chain(my_own).collect() };
    }
    (merge_config(current, &incoming), hidden)
}

/// Merges imported connections into the stored list by id. The switch keeps its current value (an import never
/// turns network access on, CWE-1188). Entries that fail crate::connections::check_connection are skipped.
/// @returns the new stored value and one line per change.
pub fn merge_connections(current: &Value, bundle: &Value) -> (Value, Vec<String>) {
    use crate::connections::{check_connection, State, MAX_CONNECTIONS};
    let mut st = State::from_value(current);
    let mut done = Vec::new();
    for v in bundle["sections"]["connections"]["items"]
        .as_array()
        .into_iter()
        .flatten()
    {
        match check_connection(v) {
            Ok(c) => {
                if let Some(old) = st.items.iter_mut().find(|x| x.id == c.id) {
                    if is_redacted(bundle) && has_placeholder(v) {
                        done.push(format!("skipped connection {}: {HIDDEN_PART}", old.name));
                        continue;
                    }
                    *old = c.clone();
                    done.push(format!("replaced connection {} ({})", c.name, c.host()));
                } else if st.items.len() < MAX_CONNECTIONS {
                    done.push(format!("added connection {} ({})", c.name, c.host()));
                    st.items.push(c);
                } else {
                    // Said aloud: an entry that is left out must not look imported.
                    done.push(format!("skipped connection {}: your list is full", c.name));
                }
            }
            Err(e) => done.push(format!("skipped a connection: {e}")),
        }
    }
    (st.to_value(), done)
}

/// Merges imported local connectors by id; none is started. Entries that fail
/// crate::mcp_stdio::check_local are skipped.
pub fn merge_local_connectors(current: &Value, bundle: &Value) -> (Value, Vec<String>) {
    use crate::mcp_stdio::{check_local, State, MAX_LOCAL};
    let mut st = State::from_value(current);
    let mut done = Vec::new();
    for v in bundle["sections"]["localConnectors"]["items"]
        .as_array()
        .into_iter()
        .flatten()
    {
        match check_local(v) {
            Ok(l) => {
                if let Some(old) = st.items.iter_mut().find(|x| x.id == l.id) {
                    // A redacted file never holds folders, and a command with a placeholder does not start. Half of
                    // the sender's connector must not replace a whole one here (CWE-20).
                    if is_redacted(bundle) && (has_placeholder(v) || !old.folders.is_empty()) {
                        done.push(format!("skipped local connector {}: {HIDDEN_PART}", old.name));
                        continue;
                    }
                    *old = l.clone();
                    done.push(format!("replaced local connector {}", l.name));
                } else if st.items.len() < MAX_LOCAL {
                    done.push(format!("added local connector {} (not started)", l.name));
                    st.items.push(l);
                } else {
                    done.push(format!("skipped local connector {}: your list is full", l.name));
                }
            }
            Err(e) => done.push(format!("skipped a local connector: {e}")),
        }
    }
    (st.to_value(), done)
}

/// Memory files of a checked bundle that pass the layout rules: (relative path, text).
pub fn memory_files(bundle: &Value) -> Vec<(String, String)> {
    bundle["sections"]["memory"]["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let p = f.get("path")?.as_str()?;
            let t = f.get("text")?.as_str()?;
            (is_memory_path(p) && t.len() <= MAX_MEMORY_FILE_BYTES)
                .then(|| (p.to_string(), t.to_string()))
        })
        .take(MAX_MEMORY_FILES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::develop::{apply, Actor};

    fn board_with_project() -> Board {
        let mut b = Board::default();
        let p = apply(
            &mut b,
            Actor::Person,
            "projectCreate",
            &json!({ "name": "Demo", "instructions": "Follow CLAUDE.md. Contact me at someone@example.com",
                     "workspaces": ["/home/alice/code/demo"] }),
            1.0,
        )
        .unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        apply(
            &mut b,
            Actor::Person,
            "checkAdd",
            &json!({ "projectId": id, "name": "tests", "argv": ["cargo", "test"], "workdir": "" }),
            2.0,
        )
        .unwrap();
        b
    }

    fn sources() -> Sources {
        let mut coord = Coord::default();
        let pid = board_with_project().projects[0].id.clone();
        let _ = pid;
        let conns = json!({ "v": 1, "enabled": true, "items": [
            { "id": "openrouter", "name": "OpenRouter", "kind": "openai", "baseUrl": "https://openrouter.ai/api/v1", "secret": "OPENROUTER_KEY" },
            { "id": "home", "name": "Home box", "kind": "openai", "baseUrl": "https://gpu.lan", "secret": "HOME_KEY" }
        ]});
        coord.version = coord.version.max(1);
        Sources {
            desktop_config: Some(
                json!({ "version": 1, "modelRoots": ["D:\\models"], "engineStatePath": "/home/alice/e.db",
                                          "chat": { "defaultModel": "qwen" } }),
            ),
            board: Some(board_with_project()),
            coord: None,
            connections: Some(conns),
            local_connectors: None,
            documenter: BTreeMap::new(),
            memory_files: vec![
                (
                    "memory/MEMORY.md".into(),
                    "- [a](a.md): see C:\\Users\\alice\\x and key sk-abcdefghijklmnopqrstuvwx"
                        .into(),
                ),
                ("../escape.md".into(), "no".into()),
            ],
            secrets: BTreeMap::from([("OPENROUTER_KEY".into(), "sk-or-123".into())]),
        }
    }

    fn opts(profile: Profile) -> ExportOptions {
        let mut o = ExportOptions::redacted_default("2026-12-07T00:00:00Z", "test");
        o.profile = profile;
        o
    }

    #[test]
    fn redaction_rules_match_the_python_tool() {
        let mut c = BTreeMap::new();
        let none = BTreeSet::new();
        let t = redact_text(
            "path C:\\Users\\bob\\file.txt, drive D: here, id cmsg_ABCDEFGHIJKLMN, mail a.b@x.org, \
             ref 123e4567-e89b-12d3-a456-426614174000, dpl_abcdefgh12, home /home/bob/x, token ghp_abcdefghijklmnopqrstuvwxyz12",
            &mut c,
            &none,
        );
        assert!(t.contains("<pc-path>") && !t.contains("bob\\file"));
        assert!(t.contains("drive <drive> here"));
        assert!(
            t.contains("<internal-id>") && t.contains("<email>") && t.contains("<reference-id>")
        );
        assert!(t.contains("<hosting-id>") && t.contains("<home>/x") && t.contains("<secret>"));
        for id in ["R02", "R04", "R05", "R06", "R07", "R08", "R09", "R10"] {
            assert_eq!(c.get(id), Some(&1), "{id} in {t}");
        }
        // R04 must not fire inside words or URLs.
        let mut c2 = BTreeMap::new();
        assert_eq!(
            redact_text("ABC: x http://a/C:", &mut c2, &none),
            "ABC: x http://a/C:"
        );
        // Extra terms (R01).
        let extra = BTreeSet::from(["zebra".to_string()]);
        let mut c3 = BTreeMap::new();
        assert_eq!(
            redact_text("Hi Zebra!", &mut c3, &extra),
            "Hi <redacted-name>!"
        );
    }

    #[test]
    fn redacted_export_removes_local_detail_and_never_secret_values() {
        let b = build(&sources(), &opts(Profile::Redacted)).unwrap();
        let text = b.to_string();
        assert!(!text.contains("alice"), "{text}");
        assert!(!text.contains("someone@example.com"));
        assert!(!text.contains("gpu.lan"), "private hosts are left out");
        assert!(text.contains("openrouter.ai"));
        assert!(!text.contains("sk-or-123"));
        assert!(!text.contains("sk-abcdefghijklmnop"));
        assert!(!text.contains("escape.md"));
        assert_eq!(b["sections"]["desktopConfig"]["modelRoots"], json!([]));
        assert_eq!(b["sections"]["projects"][0]["workspaces"], json!([]));
        assert!(b["sections"]["connections"].get("enabled").is_none());
        assert!(b["secrets"].is_null());
    }

    #[test]
    fn full_export_keeps_detail_and_warns() {
        let b = build(&sources(), &opts(Profile::Full)).unwrap();
        assert_eq!(
            b["sections"]["projects"][0]["workspaces"][0],
            "/home/alice/code/demo"
        );
        assert!(b.to_string().contains("gpu.lan"));
        assert!(b["notes"].to_string().contains("secret-looking"));
        assert!(!b.to_string().contains("sk-or-123"));
    }

    #[test]
    fn secrets_need_a_passphrase_and_round_trip() {
        let mut o = opts(Profile::Full);
        o.sections.insert("secrets".into());
        assert!(build(&sources(), &o).is_err());
        o.passphrase = Some("short".into());
        assert!(build(&sources(), &o).is_err());
        o.passphrase = Some("a long passphrase here".into());
        let b = build(&sources(), &o).unwrap();
        assert!(!b.to_string().contains("sk-or-123"));
        let checked = check(&b).unwrap();
        assert!(open_secrets(&checked, "wrong passphrase!!").is_err());
        let s = open_secrets(&checked, "a long passphrase here").unwrap();
        assert_eq!(s["OPENROUTER_KEY"], "sk-or-123");
        // SECURITY: the question shows the plain list, so a list that differs from the encrypted part is refused.
        for names in [json!([]), json!(["HARMLESS"]), json!(["OPENROUTER_KEY", "HARMLESS"])] {
            let mut lying = b.clone();
            lying["secrets"]["names"] = names;
            let e = open_secrets(&check(&lying).unwrap(), "a long passphrase here").unwrap_err();
            assert!(e.contains("does not match the keys inside it"), "{e}");
        }
        // A key that the key store would refuse is found here, before anything is written, without its value.
        let mut src = sources();
        src.secrets.insert("LONG".into(), "v".repeat(20_000));
        let long = check(&build(&src, &o).unwrap()).unwrap();
        let e = open_secrets(&long, "a long passphrase here").unwrap_err();
        assert!(e.starts_with("Key LONG: ") && e.len() < 100, "{e}");
    }

    /// One project per name: spaces around a name do not make a second one, a file cannot name a project twice, and
    /// an export of two projects with one name gives them different names.
    #[test]
    fn a_project_is_named_once() {
        let file = |names: &[&str]| {
            let list: Vec<Value> = names.iter().map(|n| json!({ "name": n, "description": "new" })).collect();
            check(&json!({ "format": FORMAT, "profile": "full", "sections": { "projects": list } }))
        };
        assert!(file(&["Demo", " Demo\t"]).unwrap_err().contains("names the project \"Demo\" twice"));
        let mut board = board_with_project();
        apply_board(&mut board, &file(&[" Demo "]).unwrap(), 5.0).unwrap();
        assert_eq!((board.projects.len(), board.projects[0].description.as_str()), (1, "new"));
        // Every part of an import goes to the first project of a name.
        apply(&mut board, Actor::Person, "projectCreate", &json!({ "name": "Demo" }), 6.0).unwrap();
        assert_eq!(project_ids(&board)["Demo"], board.projects[0].id);
        let src = Sources { board: Some(board), ..Sources::default() };
        let b = build(&src, &opts(Profile::Full)).unwrap();
        let names: Vec<&str> = b["sections"]["projects"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["Demo", "Demo (2)"]);
        assert!(b["notes"].to_string().contains("one is in the file as"), "{}", b["notes"]);
        assert!(check(&b).is_ok());
    }

    /// What was hidden when a redacted file was made must not replace what this computer has.
    #[test]
    fn hidden_values_never_replace_yours() {
        let mut from = sources();
        // Absolute on the system the test runs on: a connector with another folder is not put into the file at all.
        let theirs = crate::fsutil::test_os::abs("/home/alice/notes");
        from.local_connectors = Some(json!({ "v": 1, "items": [
            { "id": "stdio-mem", "name": "Memory", "argv": ["/home/alice/bin/mem"], "folders": [theirs] }
        ] }));
        let b = check(&build(&from, &opts(Profile::Redacted)).unwrap()).unwrap();
        let mut mine = board_with_project();
        mine.projects[0].instructions = "My rules.".into();
        let done = apply_board(&mut mine, &b, 5.0).unwrap();
        assert_eq!(mine.projects[0].instructions, "My rules.");
        assert!(done.iter().any(|l| l.starts_with("skipped instructions of project Demo: ")), "{done:?}");
        // The plan says the same as the import.
        let here = Sources { board: Some(mine), ..Sources::default() };
        let plan = crate::settings_plan::plan(&b, &here, crate::settings_plan::Texts::Whole).join("\n");
        assert!(plan.contains("skipped instructions of project Demo: "), "{plan}");
        // A new project takes the text with its placeholder: there is nothing to lose.
        let mut fresh = Board::default();
        apply_board(&mut fresh, &b, 5.0).unwrap();
        assert!(fresh.projects[0].instructions.contains("<email>"));
        // A connector whose command or folders were hidden keeps yours, whole.
        // The folder is absolute on the system the test runs on; a connector with another folder is not loaded at all.
        let notes = crate::fsutil::test_os::abs("/srv/notes");
        let own = json!({ "v": 1, "items": [
            { "id": "stdio-mem", "name": "Memory", "argv": ["mem"], "folders": [notes] }
        ] });
        let (v, done) = merge_local_connectors(&own, &b);
        assert_eq!(v["items"][0]["argv"], json!(["mem"]), "{done:?}");
        assert_eq!(v["items"][0]["folders"], json!([notes]));
        assert!(done[0].starts_with("skipped local connector Memory: "), "{done:?}");
    }

    #[test]
    fn plain_code_and_envelope_all_import() {
        let b = build(&sources(), &opts(Profile::Redacted)).unwrap();
        let compact = to_compact(&b).unwrap();
        let packed = sp::pack(&compact).unwrap();
        let same = |v: Value| assert_eq!(to_compact(&v).unwrap(), compact);
        // Plain file.
        same(read_any(to_file_text(&b).as_bytes(), None, None).unwrap());
        // Offline code.
        let code = sp::to_code(&packed);
        same(read_any(code.as_bytes(), None, None).unwrap());
        // Share envelope.
        let t = sp::ShareToken::random(64).unwrap();
        let env = sp::seal_envelope(&packed, sp::Kdf::Token, Some(t.bytes()), None).unwrap();
        same(read_any(&env, None, Some(&t)).unwrap());
        assert!(read_any(&env, None, None).is_err());
    }

    #[test]
    fn check_drops_unknown_keys_and_refuses_other_formats() {
        let v = json!({ "format": FORMAT, "profile": "full", "sections": { "routing": {}, "evil": 1 }, "x": 2 });
        let c = check(&v).unwrap();
        assert!(c["sections"].get("evil").is_none());
        assert!(c.get("x").is_none());
        assert!(check(&json!({ "format": "other" })).is_err());
        assert!(check(&json!({ "format": FORMAT, "profile": "everything" })).is_err());
    }

    #[test]
    fn import_into_a_new_board_creates_projects_with_unapproved_checks() {
        let b = check(&build(&sources(), &opts(Profile::Full)).unwrap()).unwrap();
        let mut board = Board::default();
        let done = apply_board(&mut board, &b, 10.0).unwrap();
        assert!(done.iter().any(|d| d.starts_with("created project Demo")));
        assert_eq!(board.checks.len(), 1);
        assert!(board.checks[0].approved_digest.is_none());
        // Importing again updates instead of duplicating.
        apply_board(&mut board, &b, 11.0).unwrap();
        assert_eq!(board.projects.len(), 1);
        assert_eq!(board.checks.len(), 1);
    }

    #[test]
    fn documenter_settings_travel_and_are_checked_on_import() {
        let rand = crate::settings_pack::ShareToken::random(64)
            .unwrap()
            .lookup_id();
        let dir = std::env::temp_dir().join(format!("settings-docs-{}", &rand[..12]));
        let src_board = board_with_project();
        let pid = src_board.projects[0].id.clone();
        let store = crate::docs_kit::DocsStore::new(dir.join("from"));
        let mut d = crate::docs_kit::DocsSettings::default();
        d.enabled = !d.enabled;
        d.docs_dir = "documentation".into();
        store.set_as_person(&pid, d.clone()).unwrap();
        let mut s = sources();
        s.documenter = load_documenter(&dir.join("from"), &src_board);
        assert_eq!(s.documenter.len(), 1);
        s.board = Some(src_board);
        let b = check(&build(&s, &opts(Profile::Redacted)).unwrap()).unwrap();
        assert_eq!(
            b["sections"]["projects"][0]["documenter"]["docsDir"],
            "documentation"
        );
        // Import into a fresh board and documenter store.
        let mut board = Board::default();
        apply_board(&mut board, &b, 10.0).unwrap();
        let ids: BTreeMap<String, String> = board
            .projects
            .iter()
            .map(|p| (p.name.clone(), p.id.clone()))
            .collect();
        let done = apply_documenter(&dir.join("to"), &b, &ids).unwrap();
        assert_eq!(done.len(), 1);
        let got = crate::docs_kit::DocsStore::new(dir.join("to"))
            .get(&board.projects[0].id)
            .unwrap();
        assert_eq!(got, d);
        // SECURITY: a folder outside the project is refused on import, and nothing is stored.
        let mut bad = b.clone();
        bad["sections"]["projects"][0]["documenter"]["docsDir"] = json!("../../etc");
        let done = apply_documenter(&dir.join("bad"), &bad, &ids).unwrap();
        assert!(done[0].starts_with("skipped"));
        assert!(!dir.join("bad").join("docs.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connections_merge_keeps_switch_off() {
        let b = check(&build(&sources(), &opts(Profile::Full)).unwrap()).unwrap();
        let (v, done) = merge_connections(&json!({ "v": 1, "enabled": false, "items": [] }), &b);
        assert_eq!(v["enabled"], false);
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(done.len(), 2);
    }

    #[test]
    fn config_merge_is_deep() {
        let cur = json!({ "a": { "x": 1, "y": 2 }, "b": [1] });
        let inc = json!({ "a": { "y": 3 }, "b": [2, 3] });
        assert_eq!(
            merge_config(&cur, &inc),
            json!({ "a": { "x": 1, "y": 3 }, "b": [2, 3] })
        );
    }

    /// Fault found 2026-12-26: an export carried start options of its computer, among them two that no runtime has, and
    /// the runtime of the computer that imported them did not start.
    #[test]
    fn start_options_of_one_computer_stay_on_it() {
        let config = |args: Value| json!({ "services": { "runtime": { "args": args } } });
        let mut src = sources();
        src.desktop_config = Some(config(json!([
            "--cpu-threads", "8", "--max-sessions", "4", "--gpu-share-pct=50", "--max-concurrent-models",
            "--enable-p2p-control", "--bench-pick-results", "/home/alice/results"
        ])));
        for profile in [Profile::Full, Profile::Redacted] {
            let b = build(&src, &opts(profile)).unwrap();
            assert_eq!(
                b["sections"]["desktopConfig"]["services"]["runtime"]["args"],
                json!(["--max-sessions", "4", "--enable-p2p-control"])
            );
            let notes = b["notes"].to_string();
            assert!(notes.contains("--cpu-threads, --gpu-share-pct, --max-concurrent-models, --bench-pick-results"), "{notes}");
            assert!(!b.to_string().contains("alice/results"));
            assert_eq!(ignored_options(&b), None);
        }
        // A file made by an older version still holds them: they are ignored and named, and the receiver's own stay.
        let old = json!({ "profile": "full", "sections": {
            "desktopConfig": config(json!(["--cpu-threads", "64", "--max-sessions", "2", "--gpu-share-pct", "50"]))
        } });
        assert_eq!(ignored_options(&old).as_deref(), Some("--cpu-threads, --gpu-share-pct"));
        let next = |mine: Value| next_config(&config(mine), &old).0["services"]["runtime"]["args"].clone();
        assert_eq!(next(json!(["--cpu-threads", "4"])), json!(["--max-sessions", "2", "--cpu-threads", "4"]));
        assert_eq!(next(json!([])), json!(["--max-sessions", "2"]));
        // The same options with this computer's own ones in between: nothing moves.
        let same = json!(["--cpu-threads", "4", "--max-sessions", "2"]);
        assert_eq!(next(same.clone()), same);
        // An entry that is no text is kept, so the settings check refuses it by name.
        assert_eq!(split_args(&[json!("--cpu-threads"), json!(3)]).0, [json!(3)]);
    }

    #[test]
    fn memory_paths_follow_the_layout() {
        assert!(is_memory_path("memory/MEMORY.md"));
        assert!(is_memory_path("memory/long-runs.md"));
        assert!(is_memory_path("PROJECT-INSTRUCTIONS.md"));
        assert!(!is_memory_path("memory/../x.md"));
        assert!(!is_memory_path("memory/Upper.md"));
        assert!(!is_memory_path("/etc/passwd"));
        assert!(!is_memory_path("memory/sub/x.md"));
    }
}
