//! options -- parse and validate `deploy/volunteer/options.json` (format: docs/files/volunteer-options.md).
//!
//! Security: the file is read as untrusted text. It is size-capped, its schema name must match, every id and flag
//! must have a fixed shape, every pattern must be anchored (`^...$`) and compile, and every reference (a pattern
//! name, a `requires` option) must exist. Anything else fails closed with [`CatalogError`] (NIST SI-10, CWE-20).

use crate::hardware::Need;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fmt;

/// The only schema this crate understands. A newer list must fail instead of being half-understood.
pub const SCHEMA: &str = "p2p-volunteer-options/1";
/// The largest options list accepted (today's is about 30 KB). SECURITY: bounds memory use (CWE-400).
pub const MAX_BYTES: usize = 1 << 20;
/// The roles of `setup.sh --role`.
pub const ROLES: [&str; 3] = ["both", "node", "gateway"];

/// The kind of control and of value an option takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Bool,
    Choice,
    Text,
    List,
    Number,
    File,
    Secret,
}

/// One allowed value of a `choice` option.
#[derive(Debug, Clone, Deserialize)]
pub struct Choice {
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub hint: Option<String>,
    /// The least hardware this value needs (2026-12-06, [`crate::hardware`]); the app greys the value out and says
    /// why on a computer that lacks it. Never on the option's default value.
    #[serde(default)]
    pub hardware: Option<Need>,
}

/// A button that fills a text option with a fixed value (ADR-032 phase 1), e.g. "Use TandemForge template" for the
/// STUN servers. The value must pass the option's own pattern, so a preset can never set what setup.sh would refuse.
#[derive(Debug, Clone, Deserialize)]
pub struct Preset {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub hint: Option<String>,
}

/// A warning the app shows while an option has the value `is` (ADR-032 phase 2), e.g. what opting out of the master
/// gateway costs. Plain text, rendered as React text.
#[derive(Debug, Clone, Deserialize)]
pub struct Warn {
    pub is: Value,
    pub text: String,
}

/// The inclusive bounds of a `number` option.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Range {
    pub min: i64,
    pub max: i64,
}

/// A condition on another option: it must be (`is`) or must not be (`not`) a value.
#[derive(Debug, Clone, Deserialize)]
pub struct Require {
    pub option: String,
    #[serde(default)]
    pub is: Option<Value>,
    #[serde(default)]
    pub not: Option<Value>,
}

/// A section of the app's settings page.
#[derive(Debug, Clone, Deserialize)]
pub struct Group {
    pub id: String,
    pub label: String,
}

/// A `setup.sh` flag the app never offers, with the reason.
#[derive(Debug, Clone, Deserialize)]
pub struct InternalFlag {
    pub flag: String,
    pub why: String,
}

/// One entry of the list: one choice a person can make.
#[derive(Debug, Clone, Deserialize)]
pub struct OptionDef {
    pub id: String,
    pub flag: String,
    #[serde(rename = "type")]
    pub kind: Kind,
    pub group: String,
    pub default: Value,
    pub label: String,
    pub hint: String,
    #[serde(default)]
    pub choices: Vec<Choice>,
    #[serde(default)]
    pub range: Option<Range>,
    #[serde(default)]
    pub pattern: Option<String>,
    pub roles: Vec<String>,
    #[serde(default)]
    pub experimental: bool,
    /// What this choice opens to others; when set the app asks twice before using it.
    #[serde(default)]
    pub opens: Option<String>,
    #[serde(default)]
    pub requires: Vec<Require>,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub alt_flags: Vec<String>,
    /// Compose overlay files this choice adds (read back from `.env`'s COMPOSE_FILE by [`crate::current`]).
    #[serde(default)]
    pub overlays: Vec<String>,
    /// Fixed values the app offers as buttons beside a text field (at most 4).
    #[serde(default)]
    pub presets: Vec<Preset>,
    /// Warnings shown while the option has a given value.
    #[serde(default)]
    pub warns: Vec<Warn>,
    /// The value the app preselects for a new setup (the all-in-one layout, 2026-11-23); setup.sh's own `default`
    /// stays minimal for scripts. Only a bool or one of the choices (checked in [`Catalog::from_json`]).
    #[serde(default)]
    pub recommended: Option<Value>,
    /// The least hardware this option needs when it is switched on (2026-12-06, [`crate::hardware`]).
    #[serde(default)]
    pub hardware: Option<Need>,
}

impl OptionDef {
    /// True when `role` offers this option.
    pub fn offered_in(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

#[derive(Debug, Deserialize)]
struct RawCatalog {
    schema: String,
    groups: Vec<Group>,
    patterns: BTreeMap<String, String>,
    options: Vec<OptionDef>,
    #[serde(default)]
    internal_flags: Vec<InternalFlag>,
    #[serde(default)]
    hardware: Option<Need>,
}

/// The checked options list with its compiled patterns.
#[derive(Debug)]
pub struct Catalog {
    pub groups: Vec<Group>,
    pub options: Vec<OptionDef>,
    pub internal_flags: Vec<InternalFlag>,
    /// The least hardware any container setup needs (Docker or Podman itself), from the list's top-level `hardware`.
    pub hardware: Option<Need>,
    patterns: BTreeMap<String, Regex>,
}

/// Why an options list was refused. It names the entry, never a value from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    TooLarge,
    Parse,
    Schema,
    Invalid(String),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogError::TooLarge => {
                write!(f, "the options list is larger than {MAX_BYTES} bytes")
            }
            CatalogError::Parse => write!(
                f,
                "the options list is not valid JSON of the expected shape"
            ),
            CatalogError::Schema => write!(f, "the options list has another schema than {SCHEMA}"),
            CatalogError::Invalid(what) => write!(f, "the options list is invalid: {what}"),
        }
    }
}

impl std::error::Error for CatalogError {}

fn shape(s: &str, re: &str) -> bool {
    // SECURITY: fixed, anchored patterns written here, not taken from the file.
    Regex::new(re).map(|r| r.is_match(s)).unwrap_or(false)
}

impl Catalog {
    /// Parses and checks an options list.
    ///
    /// * `text` -- the content of `options.json`, at most [`MAX_BYTES`].
    ///
    /// Returns the catalog, or the first problem found. Security: fails closed on any unknown schema, malformed
    /// id or flag, unanchored or broken pattern, missing reference, or a default that breaks its own rules.
    pub fn from_json(text: &str) -> Result<Catalog, CatalogError> {
        if text.len() > MAX_BYTES {
            return Err(CatalogError::TooLarge);
        }
        let raw: RawCatalog = serde_json::from_str(text).map_err(|_| CatalogError::Parse)?;
        if raw.schema != SCHEMA {
            return Err(CatalogError::Schema);
        }
        let bad = |what: String| Err(CatalogError::Invalid(what));
        let mut patterns = BTreeMap::new();
        for (name, re) in &raw.patterns {
            // SECURITY: only anchored patterns, so a value must match as a whole (CWE-20); regex is linear-time.
            if !shape(name, r"^[a-z0-9_]{1,32}$")
                || !re.starts_with('^')
                || !re.ends_with('$')
                || re.len() > 512
            {
                return bad(format!("pattern {name}"));
            }
            match Regex::new(re) {
                Ok(r) => patterns.insert(name.clone(), r),
                Err(_) => return bad(format!("pattern {name} does not compile")),
            };
        }
        let groups: HashSet<&str> = raw.groups.iter().map(|g| g.id.as_str()).collect();
        let mut ids = HashSet::new();
        let mut flags = HashSet::new();
        for o in &raw.options {
            if !shape(&o.id, r"^[a-z0-9][a-z0-9-]{0,47}$") || !ids.insert(o.id.as_str()) {
                return bad(format!("option id {}", o.id));
            }
            for fl in std::iter::once(&o.flag).chain(o.alt_flags.iter()) {
                if !shape(fl, r"^--[a-z0-9][a-z0-9-]{0,47}$") || !flags.insert(fl.as_str()) {
                    return bad(format!("flag of option {}", o.id));
                }
            }
            if !groups.contains(o.group.as_str()) {
                return bad(format!("group of option {}", o.id));
            }
            if o.roles.is_empty() || o.roles.iter().any(|r| !ROLES.contains(&r.as_str())) {
                return bad(format!("roles of option {}", o.id));
            }
            if let Some(p) = &o.pattern {
                if !patterns.contains_key(p) {
                    return bad(format!("pattern of option {}", o.id));
                }
            }
            match o.kind {
                Kind::Choice if o.choices.is_empty() => {
                    return bad(format!("choices of option {}", o.id))
                }
                Kind::Number if o.range.is_none_or(|r| r.min > r.max) => {
                    return bad(format!("range of option {}", o.id))
                }
                Kind::Secret if !o.alt_flags.iter().any(|f| f.ends_with("-file")) => {
                    return bad(format!("option {} is a secret without a file flag", o.id))
                }
                _ => {}
            }
            for c in &o.choices {
                if !shape(&c.value, r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$") {
                    return bad(format!("a choice of option {}", o.id));
                }
            }
        }
        for o in &raw.options {
            for r in &o.requires {
                if !ids.contains(r.option.as_str()) || (r.is.is_none() == r.not.is_none()) {
                    return bad(format!("requires of option {}", o.id));
                }
            }
        }
        if !ids.contains("role") {
            return bad("no role option".into());
        }
        let cat = Catalog {
            groups: raw.groups,
            options: raw.options,
            internal_flags: raw.internal_flags,
            hardware: raw.hardware,
            patterns,
        };
        // SECURITY: every minimum-hardware entry is bounded plain data (crate::hardware::Need::validate, CWE-20), and
        // an option's default value never needs hardware, so "nothing chosen" always runs where the baseline does.
        let numbers: Vec<&str> = cat
            .options
            .iter()
            .filter(|o| o.kind == Kind::Number)
            .map(|o| o.id.as_str())
            .collect();
        if let Some(n) = &cat.hardware {
            if let Err(what) = n.validate(&numbers) {
                return bad(format!("hardware: {what}"));
            }
        }
        for o in &cat.options {
            if let Some(n) = &o.hardware {
                if o.kind != Kind::Bool && o.kind != Kind::Choice {
                    return bad(format!("hardware of option {} (bool or choice only)", o.id));
                }
                if let Err(what) = n.validate(&numbers) {
                    return bad(format!("hardware of option {}: {what}", o.id));
                }
            }
            for c in &o.choices {
                if let Some(n) = &c.hardware {
                    if o.default.as_str() == Some(c.value.as_str()) {
                        return bad(format!("hardware of the default choice of option {}", o.id));
                    }
                    if let Err(what) = n.validate(&numbers) {
                        return bad(format!("hardware of a choice of option {}: {what}", o.id));
                    }
                }
            }
        }
        // Every default must pass its own rules, so "nothing chosen" is always a valid setup.
        // SECURITY: a secret never has a default value in the list (CWE-798).
        for o in &cat.options {
            let ok = match o.kind {
                Kind::Secret => o.default == Value::String(String::new()),
                _ => cat.value_ok(o, &o.default, true),
            };
            if !ok {
                return bad(format!("default of option {}", o.id));
            }
            // SECURITY: a preselected value must be one the option allows, and only on a bool or a choice, never on a
            // secret, file or text option (CWE-20, CWE-798). An option that opens something is still confirmed twice,
            // because the value differs from the default (args.rs).
            if let Some(r) = &o.recommended {
                let kind_ok = matches!(o.kind, Kind::Bool | Kind::Choice);
                if !kind_ok || !cat.value_ok(o, r, true) {
                    return bad(format!("recommended value of option {}", o.id));
                }
            }
            // SECURITY: a preset is only offered on a text option with a pattern, and its value must pass that
            // pattern (CWE-20, CWE-88); labels and hints are short plain text, rendered as React text (CWE-79).
            if !o.presets.is_empty()
                && (o.kind != Kind::Text || o.pattern.is_none() || o.presets.len() > 4)
            {
                return bad(format!("presets of option {}", o.id));
            }
            // SECURITY: a warning names a value the option can really take and is short plain text (CWE-20, CWE-79).
            for w in &o.warns {
                let plain = !w.text.is_empty()
                    && w.text.len() <= 300
                    && !w.text.contains(['<', '>', '&', '`']);
                if !plain || !cat.value_ok(o, &w.is, false) {
                    return bad(format!("a warning of option {}", o.id));
                }
            }
            for p in &o.presets {
                let plain = |t: &str, max: usize| {
                    !t.is_empty() && t.len() <= max && !t.contains(['<', '>', '&', '`'])
                };
                if !plain(&p.label, 60)
                    || !p.hint.as_deref().is_none_or(|h| plain(h, 300))
                    || !cat.value_ok(o, &Value::String(p.value.clone()), false)
                {
                    return bad(format!("a preset of option {}", o.id));
                }
            }
        }
        Ok(cat)
    }

    /// The option with this id.
    pub fn get(&self, id: &str) -> Option<&OptionDef> {
        self.options.iter().find(|o| o.id == id)
    }

    /// True when `v` is an allowed value of `o`. `allow_empty` lets text, list and file options be "" (not set).
    pub(crate) fn value_ok(&self, o: &OptionDef, v: &Value, allow_empty: bool) -> bool {
        match o.kind {
            Kind::Bool => v.is_boolean(),
            Kind::Choice => v
                .as_str()
                .is_some_and(|s| o.choices.iter().any(|c| c.value == s)),
            Kind::Number => match (v.as_i64(), o.range) {
                (Some(n), Some(r)) => n >= r.min && n <= r.max,
                _ => false,
            },
            Kind::Text | Kind::List => match v.as_str() {
                Some("") => allow_empty,
                // SECURITY: a value starting with '-' could be read as an option by setup.sh or by a program it
                // passes the value to; some list patterns allow it (name: "--force"), so it is refused here (CWE-88).
                Some(s) if s.starts_with('-') => false,
                Some(s) => match &o.pattern {
                    Some(p) => self.patterns.get(p).is_some_and(|re| re.is_match(s)),
                    // A text without a pattern is never accepted: there is no allow-list to check it with.
                    None => false,
                },
                None => false,
            },
            Kind::File | Kind::Secret => match v.as_str() {
                Some("") => allow_empty,
                Some(s) => path_ok(s),
                None => false,
            },
        }
    }
}

/// True for an absolute local path that cannot be read as an option or break an argument.
///
/// SECURITY: no leading '-' (CWE-88), no control characters or NUL (CWE-158), bounded length, and absolute
/// (`/...` or `C:\...`), so the meaning never depends on setup.sh's working directory (CWE-73).
pub fn path_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || s.starts_with('-') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    let b = s.as_bytes();
    let windows = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    s.starts_with('/') || windows
}
