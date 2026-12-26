// =============================================================================
// File: crates/nexus-share/src/kinds.rs
// Purpose: the item kinds of the community sharing hub and the checks each kind's content must pass before it is
//          published or installed (plan row CSH-3; LoRA via CSH-5, models via CSH-22). One registry, so adding a
//          kind means adding one validator; manifests, storage, search and previews stay shared.
// Inputs / trust boundaries: a package content folder (the publisher's staging copy, or a downloaded package
//          unpacked into a fresh folder: UNTRUSTED). Outputs: a [`KindReport`] (labels the card must show) or a
//          fixed refusal code.
// Security controls:
//   - CWE-502 / CWE-94: code-bearing weight formats (pickle `.bin/.pt/.pth/.ckpt/.pkl`, zip-with-pickle) and
//     native executables (ELF, PE, Mach-O) are refused in every kind; scripts are allowed only in `skill` and
//     `mcp` and then always labelled `contains_scripts` (never run on install, CSH-R6).
//   - CWE-20 / CWE-400: per-kind file allow-lists, sizes and JSON depth caps; quorum rules mirror the runtime's
//     own `validate_custom_quorum` so a package that passes here is one the runtime accepts.
//   - CWE-200 / CWE-798: settings packages must be the redacted profile with `secrets: null`.
//   - CWE-345 / CWE-347: a file in `evidence/` of a `lora` or `model` package must be a signed proof record (proof.rs,
//     CSH-28); nothing else may lie in that folder.
//   - Fail closed: the dataset kind is refused with `kind_not_enabled` unless NEXUS_SHARE_DATASETS=on (CSH-26) rather
//     than accepted unchecked. embodied-pack and nxdb-pack go through the existing pack verifiers (packs.rs, CSH-24).
// Dependencies: serde/serde_json, crate::lora, crate::tensors, crate::proof.
// =============================================================================

//! Item kinds and their content checks.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a package is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Quorum,
    Lora,
    Skill,
    Router,
    Settings,
    Mcp,
    Prompt,
    Runtime,
    EmbodiedPack,
    NxdbPack,
    Model,
    Workflow,
    Dataset,
    /// A signed list of items (CSH-53).
    Collection,
}

impl Kind {
    /// The kind id as written in manifests.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Quorum => "quorum",
            Kind::Lora => "lora",
            Kind::Skill => "skill",
            Kind::Router => "router",
            Kind::Settings => "settings",
            Kind::Mcp => "mcp",
            Kind::Prompt => "prompt",
            Kind::Runtime => "runtime",
            Kind::EmbodiedPack => "embodied-pack",
            Kind::NxdbPack => "nxdb-pack",
            Kind::Model => "model",
            Kind::Workflow => "workflow",
            Kind::Dataset => "dataset",
            Kind::Collection => "collection",
        }
    }

    /// Parses a kind id.
    pub fn parse(s: &str) -> Option<Kind> {
        serde_json::from_value(Value::String(s.to_string())).ok()
    }

    /// The default top-level category for this kind.
    pub fn default_category(self) -> &'static str {
        match self {
            Kind::Quorum => "quorums",
            Kind::Lora => "adapters",
            Kind::Skill => "skills",
            Kind::Router => "routing",
            Kind::Settings => "setups",
            Kind::Mcp => "tools",
            Kind::Prompt => "prompts",
            Kind::Runtime => "runtime",
            Kind::EmbodiedPack => "embodied",
            Kind::NxdbPack => "databases",
            Kind::Model => "models",
            Kind::Workflow => "workflows",
            Kind::Dataset => "datasets",
            Kind::Collection => "setups",
        }
    }
}

/// What the content check found that the card must show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KindReport {
    pub contains_scripts: bool,
    /// The `compat` block derived from the content (LoRA, model), when the kind has one.
    pub compat: Option<Value>,
    /// The search tag that says how the weights of a `model` are stored (CSH-34).
    pub quant_tag: Option<String>,
    /// The search tags that say what the skills of a pack do (CSH-36).
    pub can_tags: Vec<String>,
    /// The signed proof records of the folder (CSH-28). Whether they are about this package is checked against the
    /// file list of the manifest (`proof::check_links`), which knows the content id of every file.
    pub proofs: Vec<crate::proof::Record>,
}

/// Checks the manifest `compat` block for a kind.
///
/// # Errors
/// `bad_compat`, `compat_not_allowed`.
pub fn check_compat(kind: Kind, compat: Option<&Value>) -> Result<(), String> {
    match (kind, compat) {
        (Kind::Lora, Some(v)) => {
            let c: crate::lora::LoraCompat =
                serde_json::from_value(v.clone()).map_err(|_| "bad_compat")?;
            c.check()
        }
        (Kind::Lora, None) => Err("bad_compat".into()),
        (Kind::Model, Some(v)) => {
            let c: crate::fit::ModelCompat =
                serde_json::from_value(v.clone()).map_err(|_| "bad_compat")?;
            c.check()
        }
        (Kind::EmbodiedPack | Kind::NxdbPack, Some(v)) => {
            let c: crate::packs::PackCompat =
                serde_json::from_value(v.clone()).map_err(|_| "bad_compat")?;
            c.check()
        }
        (Kind::EmbodiedPack | Kind::NxdbPack, None) => Err("bad_compat".into()),
        (Kind::Dataset, Some(v)) => {
            let c: crate::dataset::DatasetCompat =
                serde_json::from_value(v.clone()).map_err(|_| "bad_compat")?;
            c.check()
        }
        (Kind::Dataset, None) => Err("bad_compat".into()),
        (_, None) => Ok(()),
        (_, Some(_)) => Err("compat_not_allowed".into()),
    }
}

/// Lists every regular file under `dir` (relative `/` paths, sorted). Links are refused.
///
/// # Errors
/// `symlink_refused`, `read_failed`, `too_many_files`, `too_deep`.
pub fn list_files(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    walk(dir, "", 0, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if depth > crate::unixfs::MAX_DEPTH {
        return Err("too_deep".into());
    }
    for e in std::fs::read_dir(dir).map_err(|_| "read_failed")? {
        let e = e.map_err(|_| "read_failed")?;
        let name = e.file_name().to_string_lossy().to_string();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let m = std::fs::symlink_metadata(e.path()).map_err(|_| "read_failed")?;
        // SECURITY: never follow links (CWE-59).
        if m.file_type().is_symlink() {
            return Err("symlink_refused".into());
        }
        if m.is_dir() {
            walk(&e.path(), &rel, depth + 1, out)?;
        } else if m.is_file() {
            out.push((rel, e.path()));
            if out.len() > crate::manifest::MAX_FILES {
                return Err("too_many_files".into());
            }
        } else {
            return Err("not_file_or_dir".into());
        }
    }
    Ok(())
}

fn ext(p: &str) -> String {
    p.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Extensions treated as scripts or commands.
const SCRIPT_EXT: &[&str] = &[
    "py", "sh", "bash", "ps1", "bat", "cmd", "js", "mjs", "cjs", "ts", "rb", "pl", "lua",
];
/// True for a file that counts as a script or command (the label `contains_scripts`).
#[must_use]
pub fn is_script(rel: &str) -> bool {
    SCRIPT_EXT.contains(&ext(rel).as_str())
}

/// Code-bearing weight or pickle formats: refused everywhere (CSH-D5).
const PICKLE_EXT: &[&str] = &[
    "bin", "pt", "pth", "ckpt", "pkl", "pickle", "joblib", "npy", "npz",
];

/// Refuses native executables and pickle data by their first bytes, whatever the extension.
fn sniff(path: &Path) -> Result<(), String> {
    use std::io::Read;
    let mut head = [0u8; 4];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut head))
        .map_err(|_| "read_failed")?;
    let h = &head[..n];
    // SECURITY: ELF, PE ("MZ"), Mach-O (both byte orders, fat), and pickle protocol 2..5 headers (CWE-502, CWE-506).
    let exe = h.starts_with(b"\x7fELF")
        || h.starts_with(b"MZ")
        || h.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || h.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || h.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || h.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || h.starts_with(&[0xca, 0xfe, 0xba, 0xbe]);
    if exe {
        return Err("executable_refused".into());
    }
    if n >= 2 && h[0] == 0x80 && (2..=5).contains(&h[1]) {
        return Err("pickle_refused".into());
    }
    Ok(())
}

fn read_json(path: &Path, max: u64) -> Result<Value, String> {
    let m = std::fs::metadata(path).map_err(|_| "read_failed")?;
    if m.len() > max {
        return Err("file_too_big".into());
    }
    let v: Value = serde_json::from_slice(&std::fs::read(path).map_err(|_| "read_failed")?)
        .map_err(|_| "bad_json")?;
    if depth(&v) > 32 {
        return Err("json_too_deep".into());
    }
    Ok(v)
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn utf8_text(path: &Path, max: u64) -> Result<String, String> {
    let m = std::fs::metadata(path).map_err(|_| "read_failed")?;
    if m.len() > max {
        return Err("file_too_big".into());
    }
    String::from_utf8(std::fs::read(path).map_err(|_| "read_failed")?)
        .map_err(|_| "not_utf8".into())
}

/// True for the docs every kind may carry.
pub(crate) fn is_doc(rel: &str) -> bool {
    matches!(ext(rel).as_str(), "md" | "txt") || rel == "LICENSE" || rel == "NOTICE"
}

/// Checks a content folder for `kind`.
///
/// # Errors
/// `kind_not_enabled`, `empty_package`, `file_not_allowed:<path>`, `executable_refused`, `pickle_refused`, the codes of
/// [`crate::proof::read_folder`], and kind-specific codes (`bad_quorum`, `settings_not_redacted`, `bad_skill`, ...).
pub fn check_content(kind: Kind, dir: &Path) -> Result<KindReport, String> {
    check_content_with(kind, dir, crate::dataset::enabled())
}

/// [`check_content`] with the dataset switch given explicitly (`NEXUS_SHARE_DATASETS`, decision CSH-D7).
///
/// # Errors
/// As [`check_content`].
pub fn check_content_with(kind: Kind, dir: &Path, datasets: bool) -> Result<KindReport, String> {
    // SECURITY: datasets stay refused unless the person turned the kind on (fail closed, CSH-D7).
    if matches!(kind, Kind::Dataset) && !datasets {
        return Err("kind_not_enabled".into());
    }
    let files = list_files(dir)?;
    if files.is_empty() {
        return Err("empty_package".into());
    }
    let mut rep = KindReport::default();
    for (rel, p) in &files {
        let e = ext(rel);
        if PICKLE_EXT.contains(&e.as_str()) {
            return Err("pickle_refused".into());
        }
        sniff(p)?;
        if SCRIPT_EXT.contains(&e.as_str()) {
            if !matches!(kind, Kind::Skill | Kind::Mcp) {
                return Err(format!("file_not_allowed:{}", crate::unixfs::sanitize(rel)));
            }
            rep.contains_scripts = true;
        }
    }
    if crate::proof::allowed(kind) {
        // SECURITY: `evidence/` holds signed records and nothing else, so nobody can pass off a text of their own as a
        // measurement (CWE-345).
        rep.proofs = crate::proof::read_folder(&files)?;
    }
    let not_allowed = |rel: &str| Err(format!("file_not_allowed:{}", crate::unixfs::sanitize(rel)));
    match kind {
        Kind::Quorum => {
            let q: Vec<_> = files
                .iter()
                .filter(|(r, _)| r.ends_with(".nxquorum.json"))
                .collect();
            if q.len() != 1 {
                return Err("bad_quorum".into());
            }
            for (rel, _) in &files {
                if !rel.ends_with(".nxquorum.json") && !is_doc(rel) {
                    return not_allowed(rel);
                }
            }
            check_quorum(read_json(&q[0].1, 256 * 1024)?)?;
        }
        Kind::Collection => {
            let mut n = 0;
            for (rel, p) in &files {
                if rel == crate::collection::FILE {
                    // SECURITY: size before reading (CWE-400); only checked addresses and plain notes (CWE-20).
                    if std::fs::metadata(p).map_err(|_| "read_failed")?.len()
                        > crate::collection::MAX_BYTES
                    {
                        return Err("bad_collection".into());
                    }
                    crate::collection::read(&std::fs::read(p).map_err(|_| "read_failed")?)?;
                    n += 1;
                } else if !is_doc(rel) {
                    return not_allowed(rel);
                }
            }
            if n != 1 {
                return Err("bad_collection".into());
            }
        }
        Kind::Settings => {
            let mut n = 0;
            for (rel, p) in &files {
                if ext(rel) == "json" {
                    let v = read_json(p, 16 << 20)?;
                    // SECURITY: only the redacted export profile, with no secrets section (CWE-200, CWE-798).
                    if v["format"] != "nexus-settings/1"
                        || v["profile"] != "redacted"
                        || !v["secrets"].is_null()
                    {
                        return Err("settings_not_redacted".into());
                    }
                    n += 1;
                } else if !is_doc(rel) {
                    return not_allowed(rel);
                }
            }
            if n != 1 {
                return Err("bad_settings".into());
            }
        }
        Kind::Prompt => {
            for (rel, p) in &files {
                match ext(rel).as_str() {
                    "md" | "txt" => {
                        utf8_text(p, 256 * 1024)?;
                    }
                    "json" => {
                        read_json(p, 256 * 1024)?;
                    }
                    _ if is_doc(rel) => {}
                    _ => return not_allowed(rel),
                }
            }
        }
        Kind::Router | Kind::Runtime | Kind::Workflow | Kind::Mcp => {
            let mut n = 0;
            for (rel, p) in &files {
                if ext(rel) == "json" {
                    if !read_json(p, 1 << 20)?.is_object() {
                        return Err("bad_json".into());
                    }
                    n += 1;
                } else if kind == Kind::Mcp && SCRIPT_EXT.contains(&ext(rel).as_str()) {
                    utf8_text(p, 1 << 20)?;
                } else if !is_doc(rel) {
                    return not_allowed(rel);
                }
            }
            if n == 0 {
                return Err("no_config_file".into());
            }
            if kind == Kind::Mcp {
                // An MCP toolkit always names commands a person would run; label it even without script files.
                rep.contains_scripts = true;
            }
        }
        Kind::Skill => check_skill(&files)?,
        Kind::Lora => {
            let adapters: Vec<_> = files
                .iter()
                .filter(|(r, _)| {
                    let e = ext(r);
                    e == "nxu" || e == "gguf" || r.ends_with("adapter_model.safetensors")
                })
                .collect();
            if adapters.len() != 1 {
                return Err("bad_lora_package".into());
            }
            for (rel, _) in &files {
                let ok = is_doc(rel)
                    || rel.ends_with("adapter_config.json")
                    || rel == &adapters[0].0
                    || crate::proof::in_folder(rel);
                if !ok {
                    return not_allowed(rel);
                }
            }
            let c = crate::lora::inspect_adapter(&adapters[0].1)?;
            rep.compat = Some(serde_json::to_value(c).map_err(|_| "encode_failed")?);
        }
        Kind::Model => {
            for (rel, _) in &files {
                let e = ext(rel);
                let ok = matches!(
                    e.as_str(),
                    "gguf"
                        | "safetensors"
                        | "nxm"
                        | "nexus"
                        | "nxdbp"
                        | "json"
                        | "model"
                        | "tiktoken"
                ) || is_doc(rel);
                if !ok {
                    return not_allowed(rel);
                }
            }
            let p = crate::fit::profile_model(dir, false)?;
            rep.compat = Some(serde_json::to_value(p.to_compat()).map_err(|_| "encode_failed")?);
            rep.quant_tag = p.quant.as_deref().map(crate::tensors::quant_tag);
        }
        Kind::EmbodiedPack | Kind::NxdbPack => {
            // CSH-24: exactly one signed pack file plus docs; checked by the existing verifier for the kind.
            let packs: Vec<_> = files
                .iter()
                .filter(|(r, _)| crate::packs::PACK_EXT.contains(&ext(r).as_str()))
                .collect();
            if packs.len() != 1 {
                return Err("bad_pack_package".into());
            }
            for (rel, _) in &files {
                if rel != &packs[0].0 && !is_doc(rel) {
                    return not_allowed(rel);
                }
            }
            rep.compat = Some(if kind == Kind::EmbodiedPack {
                crate::packs::check_embodied(&packs[0].1)?
            } else {
                crate::packs::check_nxdb(&packs[0].1)?
            });
            rep.can_tags = crate::packs::can_tags(&packs[0].1)?;
        }
        Kind::Dataset => {
            // CSH-26: data files + datasheet only, every line screened for personal data.
            rep.compat = Some(crate::dataset::check_dataset(&files, is_doc)?);
        }
    }
    Ok(rep)
}

/// A quorum file with the fields, types and defaults of the runtime's `CustomQuorumDefinition`
/// (crates/nexus-runtime/src/fourth_mode.rs). A field that neither knows is ignored by both.
#[derive(Deserialize)]
struct QuorumFile {
    id: String,
    name: String,
    #[serde(default)]
    author: String,
    #[serde(default, rename = "version")]
    _version: String,
    #[serde(default)]
    is_builtin: bool,
    #[serde(default, rename = "is_community")]
    _is_community: bool,
    #[serde(default)]
    description: String,
    voting_rule: String,
    #[serde(default = "one")]
    pass_threshold: f64,
    #[serde(default = "one_whole")]
    min_concurrency_m: u64,
    #[serde(default = "one")]
    default_slice_size_b: f64,
    #[serde(default, rename = "safeguard_profile_hint")]
    _safeguard_profile_hint: Option<String>,
    #[serde(default, rename = "tags")]
    _tags: Vec<String>,
    members: Vec<QuorumSeat>,
}

/// One seat of a quorum file (the runtime's `QuorumMemberSpec`).
#[derive(Deserialize)]
struct QuorumSeat {
    id: String,
    role_name: String,
    #[serde(default, rename = "archetype")]
    _archetype: String,
    #[serde(default = "one")]
    slice_size_b_hint: f64,
    #[serde(default = "one")]
    weight: f64,
    #[serde(default, rename = "has_veto")]
    _has_veto: bool,
    #[serde(default)]
    temperature_bias: f32,
    #[serde(default)]
    instructions: String,
}

/// A value inside every range below, for a field that the file leaves out (the runtime's own defaults are as well).
fn one() -> f64 {
    1.0
}

fn one_whole() -> u64 {
    1
}

/// The runtime's custom-quorum rules (`validate_custom_quorum` in crates/nexus-runtime/src/fourth_mode.rs): a quorum
/// that passes here can be saved there. Lengths are in bytes, as they are there; a test in the runtime
/// (`share_use.rs`) runs the same files through both.
///
/// # Errors
/// `bad_quorum`.
fn check_quorum(v: Value) -> Result<(), String> {
    let q: QuorumFile = serde_json::from_value(v).map_err(|_| "bad_quorum")?;
    // `a-z 0-9 _ -`, at most 64, starting with a letter or a digit.
    let slug = |s: &str| {
        (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
            && !s.starts_with(['_', '-'])
    };
    let text = |s: &str, max: usize| !s.trim().is_empty() && s.len() <= max;
    let within = |x: f64, lo: f64, hi: f64| x.is_finite() && (lo..=hi).contains(&x);
    // Above zero, up to `hi`.
    let share = |x: f64, hi: f64| x.is_finite() && x > 0.0 && x <= hi;
    let rules = [
        "majority",
        "supermajority",
        "unanimous",
        "weighted_consensus",
        "arbiter_veto",
        "parallel_sweep",
    ];
    let mut seen = std::collections::HashSet::new();
    let seats_ok = (1..=16).contains(&q.members.len())
        && q.members.iter().all(|m| {
            text(&m.id, 64)
                && seen.insert(m.id.to_ascii_lowercase())
                && text(&m.role_name, 100)
                && share(m.weight, 10.0)
                && within(m.slice_size_b_hint, 0.1, 16.0)
                && within(f64::from(m.temperature_bias), 0.0, 2.0)
                && m.instructions.len() <= 1200
        });
    let ok = slug(&q.id)
        && text(&q.name, 140)
        && q.description.len() <= 2000
        && q.author.len() <= 120
        // SECURITY: a shared quorum can never claim to be a built-in (the runtime protects built-ins by this flag).
        && !q.is_builtin
        && rules.contains(&q.voting_rule.as_str())
        && share(q.pass_threshold, 1.0)
        && within(q.default_slice_size_b, 0.1, 16.0)
        && (1..=16).contains(&q.min_concurrency_m)
        && seats_ok;
    if ok {
        Ok(())
    } else {
        Err("bad_quorum".into())
    }
}

/// The front matter block of a Markdown file: the text between a first line `---` and the next line that starts
/// with `---`. `None` when the file does not start with such a block.
///
/// A UTF-8 byte order mark before the first line and Windows line endings (CRLF) are accepted. Git on Windows
/// (`core.autocrlf=true`) checks every text file out with CRLF and some Windows editors add the mark, so without
/// this no skill from a Windows checkout could be shared (PC finding 2026-12-22). The runtime's skill importer
/// (`nexus-catdb`, `parse_skill`) accepts the same two forms, so what passes here can also be imported there.
///
/// # Security
/// Read only (CWE-354): the text is looked at, never rewritten, so the bytes that are hashed and signed are the
/// bytes on disk, line endings included. A lone carriage return is not a line ending here or in the importer.
pub(crate) fn front_matter(text: &str) -> Option<&str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = text
        .strip_prefix("---\r\n")
        .or_else(|| text.strip_prefix("---\n"))?;
    rest.split_once("\n---").map(|(front, _)| front)
}

/// The name that the front matter of a `SKILL.md` text states, when it can also be the name of the skill's folder:
/// lowercase letters, digits and single hyphens, at most 64 characters (the rule of the Agent Skills format). `None`
/// for any other name; the package name is used then.
///
/// # Security
/// The text comes from a stranger. Only an allow-listed name leaves this function, so it can neither climb out of a
/// folder nor carry control characters (CWE-22, CWE-117).
pub fn skill_name(text: &str) -> Option<String> {
    let stated = front_matter(text)?
        .lines()
        .find_map(|l| l.strip_prefix("name:"))?
        .trim()
        .trim_matches(['"', '\'']);
    crate::manifest::slug_ok(stated, 64).then(|| stated.to_string())
}

/// An Agent Skills folder: one `SKILL.md` with `name` and `description` front matter.
fn check_skill(files: &[(String, PathBuf)]) -> Result<(), String> {
    let skill: Vec<_> = files
        .iter()
        .filter(|(r, _)| r == "SKILL.md" || r.ends_with("/SKILL.md"))
        .collect();
    if skill.len() != 1 {
        return Err("bad_skill".into());
    }
    let text = utf8_text(&skill[0].1, 256 * 1024)?;
    let front = front_matter(&text).ok_or("bad_skill")?;
    let has = |k: &str| {
        front.lines().any(|l| {
            // `lines` removes CRLF; the last line of the block still ends in a carriage return when the closing
            // `---` follows a CRLF. It is not part of the value, so an empty value stays refused.
            l.trim_end_matches('\r')
                .strip_prefix(k)
                .is_some_and(|r| r.starts_with(':') && r.len() > 2)
        })
    };
    if !has("name") || !has("description") {
        return Err("bad_skill".into());
    }
    for (rel, p) in files {
        if ext(rel) == "md" || ext(rel) == "txt" || SCRIPT_EXT.contains(&ext(rel).as_str()) {
            utf8_text(p, 1 << 20)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lora::tests::tmp;

    fn quorum() -> Value {
        serde_json::json!({"id": "q1", "name": "Review council", "voting_rule": "majority",
            "members": [{"id": "a", "role_name": "Critic"}, {"id": "b", "role_name": "Builder", "weight": 2.0}]})
    }

    #[test]
    fn quorum_package() {
        let d = tmp("kq");
        std::fs::write(d.join("council.nxquorum.json"), quorum().to_string()).unwrap();
        std::fs::write(d.join("README.md"), "# Council\n").unwrap();
        assert_eq!(
            check_content(Kind::Quorum, &d).unwrap(),
            KindReport::default()
        );
        // Built-in claim, bad rule, duplicate members, too many members: refused.
        for patch in [
            serde_json::json!({"is_builtin": true}),
            serde_json::json!({"voting_rule": "dictator"}),
            serde_json::json!({"members": [{"id": "a", "role_name": "x"}, {"id": "A", "role_name": "y"}]}),
            serde_json::json!({"pass_threshold": 0.0}),
            // The runtime could not save these (2026-12-22): they passed here before.
            serde_json::json!({"id": "Q 1"}),
            serde_json::json!({"id": "-q"}),
            serde_json::json!({"name": "\u{e4}".repeat(71)}),
            serde_json::json!({"tags": "one"}),
            serde_json::json!({"description": null}),
            serde_json::json!({"members": [{"id": "a", "role_name": "x", "temperature_bias": 2.5}]}),
            serde_json::json!({"members": [{"id": "a", "role_name": "x", "instructions": "i".repeat(1201)}]}),
            serde_json::json!({"members": [{"id": "a", "role_name": "x", "has_veto": "yes"}]}),
        ] {
            let mut q = quorum();
            for (k, v) in patch.as_object().unwrap() {
                q[k] = v.clone();
            }
            std::fs::write(d.join("council.nxquorum.json"), q.to_string()).unwrap();
            assert_eq!(check_content(Kind::Quorum, &d).unwrap_err(), "bad_quorum");
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn refuses_code_and_pickles() {
        let d = tmp("kcode");
        std::fs::write(d.join("x.nxquorum.json"), quorum().to_string()).unwrap();
        std::fs::write(d.join("run.sh"), "echo hi\n").unwrap();
        assert!(check_content(Kind::Quorum, &d)
            .unwrap_err()
            .starts_with("file_not_allowed"));
        std::fs::remove_file(d.join("run.sh")).unwrap();
        std::fs::write(d.join("notes.txt"), b"\x7fELF\x02\x01").unwrap();
        assert_eq!(
            check_content(Kind::Quorum, &d).unwrap_err(),
            "executable_refused"
        );
        std::fs::write(d.join("notes.txt"), b"\x80\x04\x95").unwrap();
        assert_eq!(
            check_content(Kind::Quorum, &d).unwrap_err(),
            "pickle_refused"
        );
        std::fs::remove_file(d.join("notes.txt")).unwrap();
        std::fs::write(d.join("w.pt"), b"x").unwrap();
        assert_eq!(
            check_content(Kind::Quorum, &d).unwrap_err(),
            "pickle_refused"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn settings_must_be_redacted() {
        let d = tmp("kset");
        let mut s = serde_json::json!({"format": "nexus-settings/1", "profile": "redacted", "secrets": null, "sections": {}});
        std::fs::write(d.join("setup.json"), s.to_string()).unwrap();
        check_content(Kind::Settings, &d).unwrap();
        s["profile"] = "full".into();
        std::fs::write(d.join("setup.json"), s.to_string()).unwrap();
        assert_eq!(
            check_content(Kind::Settings, &d).unwrap_err(),
            "settings_not_redacted"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn skill_labels_scripts() {
        let d = tmp("kskill");
        std::fs::write(
            d.join("SKILL.md"),
            "---\nname: pdf\ndescription: Fill PDF forms\n---\n# PDF\n",
        )
        .unwrap();
        std::fs::create_dir(d.join("scripts")).unwrap();
        std::fs::write(d.join("scripts/fill.py"), "print(1)\n").unwrap();
        assert!(check_content(Kind::Skill, &d).unwrap().contains_scripts);
        std::fs::write(d.join("SKILL.md"), "# no front matter\n").unwrap();
        assert_eq!(check_content(Kind::Skill, &d).unwrap_err(), "bad_skill");
        std::fs::remove_dir_all(&d).ok();
    }

    /// PC finding 2026-12-22: git on Windows (`core.autocrlf=true`) checks skills out with CRLF, and every one of
    /// them was refused as `bad_skill`.
    #[test]
    fn skill_with_windows_line_endings_or_a_byte_order_mark_is_accepted() {
        let lf = "---\nname: pdf\ndescription: Fill PDF forms\n---\n# PDF\n";
        let crlf = lf.replace('\n', "\r\n");
        let forms = [
            crlf.clone(),
            format!("\u{feff}{lf}"),
            format!("\u{feff}{crlf}"),
            // The closing line right after a CRLF value line, with nothing after it.
            "---\r\nname: pdf\r\ndescription: Fill PDF forms\r\n---".to_string(),
            // A folded description, as many published skills write it.
            "---\r\nname: pdf\r\ndescription: >\r\n  Fill PDF forms.\r\n---\r\nBody\r\n"
                .to_string(),
            // CRLF after the opening line only (a file edited on two systems).
            "---\r\nname: pdf\ndescription: Fill PDF forms\n---\n".to_string(),
        ];
        for (i, text) in forms.iter().enumerate() {
            let d = tmp("kskill-crlf");
            std::fs::write(d.join("SKILL.md"), text).unwrap();
            assert_eq!(
                check_content(Kind::Skill, &d).map(|r| r.contains_scripts),
                Ok(false),
                "form {i}"
            );
            // SECURITY: the check only reads; the file that is hashed and signed next is unchanged (CWE-354).
            assert_eq!(
                std::fs::read(d.join("SKILL.md")).unwrap(),
                text.as_bytes(),
                "form {i}"
            );
            std::fs::remove_dir_all(&d).ok();
        }
    }

    #[test]
    fn skill_front_matter_rules_hold_with_windows_line_endings() {
        let bad = [
            // An empty value: the carriage return before the closing line is not a value.
            "---\r\nname: pdf\r\ndescription:\r\n---\r\n",
            "---\r\nname: pdf\r\ndescription: \r\n---\r\n",
            "---\r\nname:\r\ndescription: Fill PDF forms\r\n---\r\n",
            // A field is missing, or the block is never closed.
            "---\r\nname: pdf\r\n---\r\n",
            "---\r\nname: pdf\r\ndescription: Fill PDF forms\r\n",
            // A lone carriage return is not a line ending (the importer does not read it as one either).
            "---\rname: pdf\rdescription: Fill PDF forms\r---\r",
            // Something before the block: an empty line, text, a second byte order mark.
            "\r\n---\r\nname: pdf\r\ndescription: Fill PDF forms\r\n---\r\n",
            "x\u{feff}---\nname: pdf\ndescription: Fill PDF forms\n---\n",
            "\u{feff}\u{feff}---\nname: pdf\ndescription: Fill PDF forms\n---\n",
            // Only a byte order mark.
            "\u{feff}",
        ];
        for (i, text) in bad.iter().enumerate() {
            let d = tmp("kskill-crlf-bad");
            std::fs::write(d.join("SKILL.md"), text).unwrap();
            assert_eq!(
                check_content(Kind::Skill, &d).unwrap_err(),
                "bad_skill",
                "form {i}"
            );
            std::fs::remove_dir_all(&d).ok();
        }
        assert_eq!(front_matter("---\r\na: b\r\n---\r\n"), Some("a: b\r"));
        assert_eq!(front_matter("\u{feff}---\na: b\n---\n"), Some("a: b"));
        assert_eq!(front_matter("--- \na: b\n---\n"), None);
    }

    #[test]
    fn a_skill_names_its_own_folder_only_with_a_plain_name() {
        let of = |line: &str| skill_name(&format!("---\n{line}\ndescription: d\n---\n# x\n"));
        assert_eq!(of("name: sql-review").as_deref(), Some("sql-review"));
        assert_eq!(of("name: \"sql-review\"").as_deref(), Some("sql-review"));
        assert_eq!(of("name:sql2").as_deref(), Some("sql2"));
        // Windows line endings, also right before the closing line.
        assert_eq!(
            skill_name("---\r\ndescription: d\r\nname: sql-review\r\n---\r\n").as_deref(),
            Some("sql-review")
        );
        // SECURITY: anything that could mean another place, or that is not a folder name everywhere (CWE-22).
        for bad in [
            "name: ../../etc",
            "name: a/b",
            "name: a\\b",
            "name: .hidden",
            "name: SQL Review",
            "name: a--b",
            "name: -a",
            "name: ",
            "name: a\u{202e}b",
            "title: sql-review",
        ] {
            assert_eq!(of(bad), None, "{bad}");
        }
        assert_eq!(of(&format!("name: {}", "a".repeat(65))), None);
        assert_eq!(skill_name("# no front matter\nname: a\n"), None);
    }

    /// The JSON kinds never depended on Unix line endings: CRLF is plain white space in JSON. A byte order mark
    /// stays refused (`bad_json`), as by the programs that read these files later (serde_json, `JSON.parse`).
    #[test]
    fn json_kinds_accept_windows_line_endings_but_no_byte_order_mark() {
        let d = tmp("kq-crlf");
        let pretty = serde_json::to_string_pretty(&quorum())
            .unwrap()
            .replace('\n', "\r\n");
        assert!(pretty.contains("\r\n"));
        std::fs::write(d.join("council.nxquorum.json"), &pretty).unwrap();
        std::fs::write(d.join("README.md"), "# Council\r\n").unwrap();
        assert!(check_content(Kind::Quorum, &d).is_ok());
        std::fs::write(d.join("council.nxquorum.json"), format!("\u{feff}{pretty}")).unwrap();
        assert_eq!(check_content(Kind::Quorum, &d).unwrap_err(), "bad_json");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn unbuilt_kinds_fail_closed() {
        let d = tmp("knot");
        std::fs::write(d.join("x.json"), "{}").unwrap();
        assert_eq!(
            check_content(Kind::Dataset, &d).unwrap_err(),
            "kind_not_enabled"
        );
        // CSH-26: with the switch on, a dataset needs a datasheet.
        assert_eq!(
            check_content_with(Kind::Dataset, &d, true).unwrap_err(),
            "no_datasheet"
        );
        // CSH-24: pack kinds are on now and need a real signed pack.
        for k in [Kind::EmbodiedPack, Kind::NxdbPack] {
            assert!(check_content(k, &d).unwrap_err().starts_with("pack_"));
        }
        assert_eq!(Kind::parse("embodied-pack"), Some(Kind::EmbodiedPack));
        assert_eq!(Kind::parse("nope"), None);
        std::fs::remove_dir_all(&d).ok();
    }
}
