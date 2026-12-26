//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! Configurable retrieval (sweep) modes at three levels: request, runtime, model.
//!
//! # Purpose
//! The owner asked (2026-11-30) that retrieval modes be configurable "within the desktop application for models,
//! for the nxm model and for the runtime". A [`RetrievalProfile`] is a partial set of sweep options
//! ([`crate::sweep_exec::SweepOptions`]); profiles come from three places and are merged field by field:
//!
//! 1. the request (`POST /v1/nexus/sweep/run` `options`, or CLI flags) — highest precedence;
//! 2. the runtime settings (`retrieval-settings.json`, `GET`/`POST /v1/nexus/retrieval/settings`, desktop
//!    Runtime → Retrieval) — the user's machine-wide choice;
//! 3. the model's own defaults (`retrieval` block in the `.nexus` / embedded `.nxm` manifest, written with
//!    `nexus-runtime retrieval-defaults`) — what the model's author recommends;
//!
//! then the built-in defaults. [`resolve`] returns the merged options plus, for every field, which level set it,
//! so the desktop can show "from model" / "from runtime" next to each value.
//!
//! The runtime level also has `allow_model_defaults` (default true): set it to false to ignore every model's
//! defaults, for example when the user does not trust a downloaded model's recommendations.
//!
//! # Trust boundaries
//! Model defaults come from a downloaded file and are untrusted; runtime settings come from a local file or a
//! management call; request options come from a client. All three are parsed with `deny_unknown_fields` and
//! validated by the same range checks as a direct request, so no level can request more work than a request
//! could (CWE-20, CWE-400).
//!
//! # Security controls
//! - CWE-20 / NIST SI-10: strict parsing, allow-list enums, ranges checked after merging.
//! - CWE-59: the settings file must be a regular file (no links); CWE-367: atomic save (create_new + rename).
//! - CWE-400: settings file capped at 64 KiB; model block capped at 16 KiB by the format crate.
//! - Fail closed: a broken settings file is reported, never silently treated as "defaults".
//!
//! # Dependencies
//! `serde`, `serde_json` (workspace). No new crates.

use crate::sweep_exec::{Schedule, SliceOrder, SweepMode, SweepOptions};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Environment variable naming the runtime settings file.
pub const ENV_SETTINGS_FILE: &str = "NEXUS_RETRIEVAL_SETTINGS_FILE";
/// Largest settings file accepted.
pub const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;

/// A partial set of sweep options. Missing fields fall through to the next level.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalProfile {
    /// Sweep mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SweepMode>,
    /// Slice order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<SliceOrder>,
    /// Window schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// Slices per cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slices_per_cycle: Option<usize>,
    /// Cycle count for `cycles` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycles: Option<usize>,
    /// Upper bound on cycles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cycles: Option<usize>,
    /// New tokens per cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_new_tokens: Option<usize>,
    /// Confirm pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
    /// Carry notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_notes: Option<bool>,
    /// Keep the model's memory of earlier slices between cycles (SWP-R5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_state: Option<bool>,
    /// Prompt-token cap per cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_prompt_tokens: Option<usize>,
}

/// Runtime-level settings: a profile plus the switch for model defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRetrievalSettings {
    /// The user's machine-wide profile.
    #[serde(default)]
    pub profile: RetrievalProfile,
    /// Use the `retrieval` block a model file carries (default true).
    #[serde(default = "yes")]
    pub allow_model_defaults: bool,
}

fn yes() -> bool {
    true
}

impl Default for RuntimeRetrievalSettings {
    fn default() -> Self {
        Self {
            profile: RetrievalProfile::default(),
            allow_model_defaults: true,
        }
    }
}

/// Which level set a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The request.
    Request,
    /// Runtime settings.
    Runtime,
    /// The model file.
    Model,
    /// Built-in default.
    Default,
}

/// Merged options and where each field came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedRetrieval {
    /// Options to run with (validated).
    pub options: SweepOptions,
    /// Field name → level that set it.
    pub sources: std::collections::BTreeMap<String, Source>,
    /// True when the model carried a defaults block that was used.
    pub model_defaults_used: bool,
    /// Why a model's defaults were not used, when it had some.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_defaults_note: Option<String>,
}

impl RetrievalProfile {
    /// Checks every set field against the same ranges as [`SweepOptions::validate`].
    ///
    /// # Errors
    /// A message naming the first field out of range.
    pub fn validate(&self) -> Result<(), String> {
        let mut o = SweepOptions::new(self.mode.unwrap_or(SweepMode::UntilAnswered));
        self.apply_to(&mut o);
        if o.mode == SweepMode::Cycles && o.cycles.is_none() {
            // A profile may pick `cycles` mode and leave the count to the request.
            o.cycles = Some(1);
        }
        o.validate().map_err(|e| e.to_string())
    }

    fn apply_to(&self, o: &mut SweepOptions) {
        if let Some(v) = self.mode {
            o.mode = v;
        }
        if let Some(v) = self.order {
            o.order = v;
        }
        if let Some(v) = self.schedule {
            o.schedule = v;
        }
        if let Some(v) = self.slices_per_cycle {
            o.slices_per_cycle = v;
        }
        if let Some(v) = self.cycles {
            o.cycles = Some(v);
        }
        if let Some(v) = self.max_cycles {
            o.max_cycles = v;
        }
        if let Some(v) = self.max_new_tokens {
            o.max_new_tokens = v;
        }
        if let Some(v) = self.confirm {
            o.confirm = v;
        }
        if let Some(v) = self.carry_notes {
            o.carry_notes = v;
        }
        if let Some(v) = self.carry_state {
            o.carry_state = v;
        }
        if let Some(v) = self.max_prompt_tokens {
            o.max_prompt_tokens = Some(v);
        }
    }

    /// Names of the fields this profile sets.
    fn set_fields(&self) -> Vec<&'static str> {
        let mut f = Vec::new();
        macro_rules! has {
            ($($n:ident),*) => { $( if self.$n.is_some() { f.push(stringify!($n)); } )* };
        }
        has!(
            mode,
            order,
            schedule,
            slices_per_cycle,
            cycles,
            max_cycles,
            max_new_tokens,
            confirm,
            carry_notes,
            carry_state,
            max_prompt_tokens
        );
        f
    }

    /// Parses a model file's `retrieval` block strictly.
    ///
    /// # Errors
    /// Unknown keys, wrong types or out-of-range values.
    pub fn from_model_block(v: &serde_json::Value) -> Result<Self, String> {
        let p: Self = serde_json::from_value(v.clone())
            .map_err(|e| format!("model retrieval defaults are not valid: {e}"))?;
        p.validate()
            .map_err(|e| format!("model retrieval defaults are not valid: {e}"))?;
        Ok(p)
    }
}

const ALL_FIELDS: [&str; 11] = [
    "mode",
    "order",
    "schedule",
    "slices_per_cycle",
    "cycles",
    "max_cycles",
    "max_new_tokens",
    "confirm",
    "carry_notes",
    "carry_state",
    "max_prompt_tokens",
];

/// Merges request > runtime > model > built-in and validates the result.
///
/// `model_block` is the raw `retrieval` value from the model manifest. An invalid model block is skipped with a
/// note (the model's recommendation is advisory; a broken one must not block the user's own settings).
///
/// # Errors
/// When the merged options are invalid (for example a request that asks for `cycles` mode with no count).
///
/// # Security
/// CWE-20: the merged result is validated once more, so a combination of individually valid levels cannot
/// exceed the allowed ranges.
pub fn resolve(
    request: &RetrievalProfile,
    runtime: &RuntimeRetrievalSettings,
    model_block: Option<&serde_json::Value>,
) -> Result<ResolvedRetrieval, String> {
    let (model, note) = match (model_block, runtime.allow_model_defaults) {
        (None, _) => (RetrievalProfile::default(), None),
        (Some(_), false) => (
            RetrievalProfile::default(),
            Some("the runtime is set to ignore model retrieval defaults".to_string()),
        ),
        (Some(b), true) => match RetrievalProfile::from_model_block(b) {
            Ok(p) => (p, None),
            Err(e) => (RetrievalProfile::default(), Some(e)),
        },
    };
    let mode = request
        .mode
        .or(runtime.profile.mode)
        .or(model.mode)
        .unwrap_or(SweepMode::UntilAnswered);
    let mut o = SweepOptions::new(mode);
    let mut sources: std::collections::BTreeMap<String, Source> = ALL_FIELDS
        .iter()
        .map(|f| (f.to_string(), Source::Default))
        .collect();
    for (p, src) in [
        (&model, Source::Model),
        (&runtime.profile, Source::Runtime),
        (request, Source::Request),
    ] {
        p.apply_to(&mut o);
        for f in p.set_fields() {
            sources.insert(f.to_string(), src);
        }
    }
    o.validate().map_err(|e| e.to_string())?;
    let model_defaults_used = model != RetrievalProfile::default();
    Ok(ResolvedRetrieval {
        options: o,
        sources,
        model_defaults_used,
        model_defaults_note: note,
    })
}

/// Settings file path: `$NEXUS_RETRIEVAL_SETTINGS_FILE`, else `<config>/nexus/retrieval-settings.json`
/// (`%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere).
pub fn default_settings_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_SETTINGS_FILE) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("nexus").join("retrieval-settings.json"))
}

/// Reads the settings file. Missing = defaults; anything else that is not a small, regular, valid file is an
/// error (fail closed).
///
/// # Security
/// CWE-59 (links refused), CWE-400 (64 KiB cap), CWE-20 (strict parse + validate).
pub fn load_settings(path: &Path) -> Result<RuntimeRetrievalSettings, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RuntimeRetrievalSettings::default())
        }
        Err(_) => return Err("the retrieval settings file could not be read".into()),
    };
    if !meta.file_type().is_file() {
        return Err(
            "the retrieval settings file must be a regular file (not a link or folder)".into(),
        );
    }
    if meta.len() > MAX_SETTINGS_FILE_BYTES {
        return Err("the retrieval settings file is larger than 64 KiB".into());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| "the retrieval settings file could not be read".to_string())?;
    let s: RuntimeRetrievalSettings = serde_json::from_str(&text)
        .map_err(|e| format!("the retrieval settings file is not valid: {e}"))?;
    s.profile.validate()?;
    Ok(s)
}

/// Writes the settings file atomically (`create_new` staging file, then rename; CWE-367, CWE-59).
pub fn save_settings(path: &Path, s: &RuntimeRetrievalSettings) -> Result<(), String> {
    use std::io::Write;
    s.profile.validate()?;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        // SECURITY: never write through a link planted at the settings path (CWE-59).
        if !m.file_type().is_file() {
            return Err("the retrieval settings path is not a regular file".into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "the retrieval settings path has no folder".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|_| "the retrieval settings folder could not be created".to_string())?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let body = serde_json::to_string_pretty(s).map_err(|_| "internal: encode".to_string())?;
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("the retrieval settings file could not be saved".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn precedence_request_over_runtime_over_model() {
        let model = json!({"mode": "full", "slices_per_cycle": 8, "confirm": true});
        let runtime = RuntimeRetrievalSettings {
            profile: RetrievalProfile {
                slices_per_cycle: Some(6),
                ..Default::default()
            },
            allow_model_defaults: true,
        };
        let req = RetrievalProfile {
            mode: Some(SweepMode::UntilAnswered),
            ..Default::default()
        };
        let r = resolve(&req, &runtime, Some(&model)).unwrap();
        assert_eq!(r.options.mode, SweepMode::UntilAnswered);
        assert_eq!(r.options.slices_per_cycle, 6);
        assert!(r.options.confirm);
        assert_eq!(r.sources["mode"], Source::Request);
        assert_eq!(r.sources["slices_per_cycle"], Source::Runtime);
        assert_eq!(r.sources["confirm"], Source::Model);
        assert_eq!(r.sources["order"], Source::Default);
        assert!(r.model_defaults_used);
    }

    #[test]
    fn model_defaults_can_be_switched_off_and_bad_blocks_are_skipped() {
        let model = json!({"mode": "full"});
        let off = RuntimeRetrievalSettings {
            allow_model_defaults: false,
            ..Default::default()
        };
        let r = resolve(&RetrievalProfile::default(), &off, Some(&model)).unwrap();
        assert_eq!(r.options.mode, SweepMode::UntilAnswered);
        assert!(r.model_defaults_note.is_some());
        for bad in [
            json!({"mode": "everything"}),
            json!({"slices_per_cycle": 9999}),
            json!({"evil": 1}),
        ] {
            let r = resolve(
                &RetrievalProfile::default(),
                &RuntimeRetrievalSettings::default(),
                Some(&bad),
            )
            .unwrap();
            assert!(!r.model_defaults_used);
            assert!(r.model_defaults_note.is_some());
        }
    }

    #[test]
    fn merged_result_is_validated() {
        let req = RetrievalProfile {
            mode: Some(SweepMode::Cycles),
            ..Default::default()
        };
        assert!(resolve(&req, &RuntimeRetrievalSettings::default(), None).is_err());
        let req = RetrievalProfile {
            mode: Some(SweepMode::Cycles),
            cycles: Some(3),
            ..Default::default()
        };
        assert_eq!(
            resolve(&req, &RuntimeRetrievalSettings::default(), None)
                .unwrap()
                .options
                .cycles,
            Some(3)
        );
    }

    #[test]
    fn settings_file_round_trip_and_refusals() {
        let dir = std::env::temp_dir().join(format!("nexus-retr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("retrieval-settings.json");
        assert_eq!(
            load_settings(&p).unwrap(),
            RuntimeRetrievalSettings::default()
        );
        let s = RuntimeRetrievalSettings {
            profile: RetrievalProfile {
                order: Some(SliceOrder::Stratified),
                ..Default::default()
            },
            allow_model_defaults: false,
        };
        save_settings(&p, &s).unwrap();
        assert_eq!(load_settings(&p).unwrap(), s);
        std::fs::write(&p, "{\"profile\":{\"slices_per_cycle\":0}}").unwrap();
        assert!(load_settings(&p).is_err());
        std::fs::write(&p, "{\"unknown\":1}").unwrap();
        assert!(load_settings(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
