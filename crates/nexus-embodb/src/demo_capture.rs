//! File: crates/nexus-embodb/src/demo_capture.rs
//!
//! Purpose: EMB-26 demonstration capture -> skill (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! With explicit consent, captures a user or executor UI demonstration as `(from_state, action, typed_text, to_state)`
//! steps, automatically strips any literal secret detected by [`Vault::leak_scan`] (substituting a `{vault:<field>}`
//! handle when uniquely matched or rejecting raw multi-secret input), parameterises typed inputs, records transitions
//! onto [`Atlas`], and compiles a reusable verified [`Skill`] into [`SkillLibrary`].
//!
//! Inputs: explicit `consented` flag, application id, sequence of observed transitions, optional [`Vault`] for secret scan.
//! Outputs: stored sanitized [`DemoTrace`] and compiled [`Skill`] with replay preconditions.
//!
//! Security controls:
//! - Consent-gated (NIST AC-3, privacy): recording is refused with `needs_consent` unless `consented == true`.
//! - Zero secret persistence (CWE-312, CWE-359): EVERY typed input is checked through [`Vault::leak_scan`]; literal
//!   secret strings never hit SQLite or the compiled skill — either uniquely mapped to `{vault:<field>}` or refused
//!   with `raw_secret_detected`.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`, `secure_delete=ON`).
//!
//! Dependencies: rusqlite, serde, serde_json, crate::{store, atlas, skills, vault}.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::atlas::{Action, Atlas};
use crate::skills::{Compiled, Skill, SkillLibrary, Typing, WayStep};
use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};
use crate::vault::Vault;

/// `meta.kind` of a demonstration capture database.
pub const KIND: &str = "nexus-embodb-democapture-v1";
const MAX_STEPS: usize = 200;
const MAX_DEMOS: i64 = 5_000;

const SCHEMA: &str = "
CREATE TABLE demos(
  id TEXT PRIMARY KEY,
  app TEXT NOT NULL,
  consented INTEGER NOT NULL,
  steps_json TEXT NOT NULL,
  compiled_skill TEXT,
  created_ms INTEGER NOT NULL
);
";

/// One demonstrated step recorded with optional typed/handle input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoStepInput {
    pub from_state: String,
    pub action: Action,
    pub to_state: String,
    /// Optional literal input, `{param:name}`, or `{vault:field.name}`.
    #[serde(default)]
    pub typed_input: Option<String>,
}

/// Sanitized step stored in [`DemoCapture`] (any literal secret removed / replaced with a vault handle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedStep {
    pub from_state: String,
    pub action: Action,
    pub to_state: String,
    /// Safe abstract binding: `"{vault:field}"` or `"{param:text_k}"`.
    pub binding: Option<String>,
}

/// Recorded demonstration session ready to compile into a checked skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DemoSession {
    pub id: String,
    pub app: String,
    pub start_state: String,
    pub goal_state: String,
    pub steps: Vec<SanitizedStep>,
    pub compiled_skill: Option<String>,
}

fn check_id(s: &str, code: &'static str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError(code))
    }
}

fn check_hex32(s: &str) -> Result<(), EmbError> {
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(EmbError("bad_state"))
    }
}

/// Persistent store of consented UI demonstrations and compiler into [`SkillLibrary`].
pub struct DemoCapture {
    con: Connection,
}

/// Names of the vault fields whose value stands in `text`.
///
/// SECURITY: fails closed. A field that cannot be opened might stand in the text, and a recording is kept, so nothing is
/// recorded until the field is stored again or removed (CWE-312, CWE-636).
fn secrets_in(v: &Vault, text: &str) -> Result<Vec<String>, EmbError> {
    let found = v.leak_scan(text)?;
    if !found.unchecked.is_empty() {
        return Err(EmbError("fields_not_checked"));
    }
    Ok(found.leaked)
}

impl DemoCapture {
    /// Opens or creates a demo-capture database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory demo capture store.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Captures a demonstration trajectory after verifying consent and scrubbing any literal vault secrets.
    ///
    /// Returns the stored session together with an argument map (`param -> safe handle or scrubbed value`) that
    /// never exposes literal vault values.
    pub fn record_demo(
        &self,
        id: &str,
        app: &str,
        consented: bool,
        steps: &[DemoStepInput],
        vault: Option<&Vault>,
    ) -> Result<(DemoSession, HashMap<String, String>), EmbError> {
        if !consented {
            return Err(EmbError("needs_consent"));
        }
        check_id(id, "bad_demo")?;
        check_id(app, "bad_app")?;
        if steps.is_empty() || steps.len() > MAX_STEPS {
            return Err(EmbError("bad_demo"));
        }
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM demos", [], |r| r.get(0))
            .map_err(sq)?;
        if n >= MAX_DEMOS {
            return Err(EmbError("too_many_demos"));
        }

        let mut sanitized = Vec::with_capacity(steps.len());
        let mut replay_args = HashMap::new();
        let mut param_idx = 0usize;

        for (i, st) in steps.iter().enumerate() {
            check_hex32(&st.from_state)?;
            check_hex32(&st.to_state)?;
            if st.from_state == st.to_state {
                return Err(EmbError("bad_demo"));
            }
            if i > 0 && st.from_state != steps[i - 1].to_state {
                return Err(EmbError("disconnected_steps"));
            }
            let binding = match st.typed_input.as_deref() {
                None | Some("") => None,
                Some(raw) => {
                    if !printable(raw, 4096) {
                        return Err(EmbError("bad_input"));
                    }
                    let param_name = format!("text_{param_idx}");
                    param_idx += 1;
                    // Check if the caller passed raw vault text: convert single match to a vault handle or refuse!
                    if let Some(v) = vault {
                        let hits = secrets_in(v, raw)?;
                        if hits.len() == 1 {
                            let handle = format!("{{vault:{}}}", hits[0]);
                            replay_args.insert(param_name.clone(), handle.clone());
                            Some(handle)
                        } else if hits.len() > 1 {
                            return Err(EmbError("raw_secret_detected"));
                        } else if raw.starts_with("{vault:") && raw.ends_with('}') {
                            replay_args.insert(param_name.clone(), raw.to_string());
                            Some(raw.to_string())
                        } else {
                            replay_args.insert(param_name.clone(), raw.to_string());
                            Some(format!("{{param:{param_name}}}"))
                        }
                    } else if raw.starts_with("{vault:") && raw.ends_with('}') {
                        replay_args.insert(param_name.clone(), raw.to_string());
                        Some(raw.to_string())
                    } else {
                        replay_args.insert(param_name.clone(), raw.to_string());
                        Some(format!("{{param:{param_name}}}"))
                    }
                }
            };
            sanitized.push(SanitizedStep {
                from_state: st.from_state.clone(),
                action: st.action.clone(),
                to_state: st.to_state.clone(),
                binding,
            });
        }

        let json = serde_json::to_string(&sanitized).map_err(|_| EmbError("store"))?;
        if let Some(v) = vault {
            if !secrets_in(v, &json)?.is_empty() {
                return Err(EmbError("raw_secret_detected"));
            }
        }
        let start_state = sanitized[0].from_state.clone();
        let goal_state = sanitized[sanitized.len() - 1].to_state.clone();

        self.con
            .execute(
                "INSERT OR REPLACE INTO demos(id, app, consented, steps_json, compiled_skill, created_ms)
                 VALUES(?1,?2,1,?3,NULL,?4)",
                params![id, app, json, now_ms()],
            )
            .map_err(sq)?;

        Ok((
            DemoSession {
                id: id.into(),
                app: app.into(),
                start_state,
                goal_state,
                steps: sanitized,
                compiled_skill: None,
            },
            replay_args,
        ))
    }

    /// Compiles a recorded demonstration into [`Atlas`] transitions and [`SkillLibrary`] checked skill (one success is
    /// enough, because the person showed it). Text that was typed on those screens at another time and that the demo does
    /// not hold is asked about ([`Typing::Ask`]); [`DemoCapture::compile_to_skill_with`] takes the answer.
    ///
    /// Errors: `bad_demo`, `unknown_demo`, `store`, atlas errors and those of [`SkillLibrary::compile`].
    pub fn compile_to_skill(
        &self,
        demo_id: &str,
        skill_name: &str,
        atlas: &Atlas,
        skills: &SkillLibrary,
    ) -> Result<Skill, EmbError> {
        self.compile_to_skill_with(demo_id, skill_name, atlas, skills, Typing::Ask)
            .map(|c| c.skill)
    }

    /// [`DemoCapture::compile_to_skill`] with the person's choice for typed text that the demo does not hold
    /// ([`Typing`]); the answer names what the skill leaves out.
    ///
    /// The skill holds exactly the shown steps, also when the map knows a shorter way.
    ///
    /// Errors: as `compile_to_skill`. All but `store` come before anything is recorded, so a compile that is tried again does not
    /// count the demonstration twice.
    pub fn compile_to_skill_with(
        &self,
        demo_id: &str,
        skill_name: &str,
        atlas: &Atlas,
        skills: &SkillLibrary,
        typing: Typing,
    ) -> Result<Compiled, EmbError> {
        check_id(demo_id, "bad_demo")?;
        let raw: Option<String> = self
            .con
            .query_row("SELECT steps_json FROM demos WHERE id=?1", [demo_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sq)?;
        let steps: Vec<SanitizedStep> = serde_json::from_str(&raw.ok_or(EmbError("unknown_demo"))?)
            .map_err(|_| EmbError("store"))?;
        if steps.is_empty() {
            return Err(EmbError("bad_demo"));
        }
        skills.check_new(skill_name)?;
        // SECURITY: the skill is exactly what the person showed. A shorter way that the map happens to know could go
        // without a text that was typed here (OWASP LLM06).
        let way: Vec<WayStep> = steps
            .into_iter()
            .map(|s| (s.from_state, s.action, s.to_state))
            .collect();
        // An unknown screen would stop the recording below halfway.
        for state in way.iter().flat_map(|(from, _, to)| [from, to]) {
            atlas.app_of(state)?.ok_or(EmbError("unknown_state"))?;
        }
        let laid = SkillLibrary::lay_out(atlas, &way, 1, typing, true)?;
        for (from, action, to) in &way {
            atlas.record(from, action, to, true)?;
        }
        let made = skills.store_way(atlas, skill_name, &way, laid, None)?;
        self.con
            .execute(
                "UPDATE demos SET compiled_skill=?2 WHERE id=?1",
                params![demo_id, skill_name],
            )
            .map_err(sq)?;
        Ok(made)
    }

    /// Reads back a recorded demonstration session.
    pub fn get(&self, id: &str) -> Result<Option<DemoSession>, EmbError> {
        check_id(id, "bad_demo")?;
        let row: Option<(String, String, Option<String>)> = self
            .con
            .query_row(
                "SELECT app, steps_json, compiled_skill FROM demos WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((app, raw, compiled_skill)) = row else {
            return Ok(None);
        };
        let steps: Vec<SanitizedStep> =
            serde_json::from_str(&raw).map_err(|_| EmbError("store"))?;
        if steps.is_empty() {
            return Err(EmbError("store"));
        }
        let start_state = steps[0].from_state.clone();
        let goal_state = steps[steps.len() - 1].to_state.clone();
        Ok(Some(DemoSession {
            id: id.into(),
            app,
            start_state,
            goal_state,
            steps,
            compiled_skill,
        }))
    }
}
