//! File: claude-rust/core/src/own_agents.rs
//!
//! Purpose: UIX-18 (docs/roadmap/EASY-USE-INTERFACE-PLAN.md): the person's own agents. An agent is a name, a purpose,
//! written instructions and the usual choices (model, what it may do, folder, most steps), kept in
//! `<data dir>/roles/own-agents.json`. NEXUS Desktop makes them on Workflows › My agents (crate::own_agents_bridge),
//! fills a scheduled task from one, and `nexus --agent my-NAME` works as one in the terminal.
//!
//! Inputs and trust boundaries: fields typed in the window (untrusted here: [`check`] reads them one by one); the file
//! (the person's own, but re-checked on load). Outputs: the list, and [`prefix`], the words in front of the system prompt.
//!
//! Security controls:
//! - Excessive agency (OWASP LLM06, NIST AC-6): an agent is words and defaults. Its instructions reach a model only
//!   through crate::roster's wrapper, which says that they grant no tools and change no approvals or sandbox. The
//!   defaults only fill a form; the native dialog of a scheduled task shows what is really used.
//! - Input (CWE-20, CWE-150): every field has a type, a length cap and no control characters; ids are `my-[a-z0-9-]`,
//!   so an own agent can never stand in for an imported one by accident.
//! - Files (CWE-22, CWE-59, CWE-732): fixed path; links and files over the cap are refused; written atomically with
//!   owner-only access (Windows: the rights of the data folder). At most [`MAX_AGENTS`] agents (CWE-400).
//! - A damaged file is reported, never replaced.
//!
//! Dependencies: serde_json, sha2 (already used by this crate), crate::fsutil, crate::roster.

use crate::roster;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Most agents kept.
pub const MAX_AGENTS: usize = 100;
/// Longest instructions in characters (they must fit the confirmation of a scheduled task).
pub const MAX_INSTRUCTIONS: usize = 8_000;
/// What an agent may do, as in crate::schedule_bridge.
pub const MODES: [&str; 2] = ["plan", "auto-edit"];
/// 100 agents with 8,000 characters of at most 4 bytes (and JSON escapes) each must fit.
const MAX_FILE: usize = 8 * 1024 * 1024;

/// One agent of the person.
#[derive(Clone, Debug, PartialEq)]
pub struct OwnAgent {
    /// `my-…`, made from the first name; stays when the agent is renamed.
    pub slug: String,
    pub name: String,
    pub description: String,
    pub instructions: String,
    /// "" for the usual model.
    pub model: String,
    /// One of [`MODES`].
    pub mode: String,
    pub max_steps: u64,
    /// "" to choose one each time.
    pub folder: String,
}

/// True for the id of an own agent.
pub fn is_own_slug(s: &str) -> bool {
    s.starts_with("my-") && s.len() > 3 && roster::is_slug(s)
}

/// `Release notes!` to `my-release-notes`; a name without any a-z or digit gives `my-agent`.
fn slug_of(name: &str) -> String {
    let mut s = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c);
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
        if s.len() >= 60 {
            break;
        }
    }
    let s = s.trim_matches('-');
    format!("my-{}", if s.is_empty() { "agent" } else { s })
}

/// Reads one field: a string of at most `max` characters without control characters (`lines` allows newline and tab).
fn text(o: &Map<String, Value>, key: &str, max: usize, lines: bool) -> Result<String, String> {
    let s = match o.get(key) {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.trim(),
        Some(_) => return Err(format!("{key} must be text.")),
    };
    if s.chars().count() > max {
        return Err(format!("{key} has at most {max} characters."));
    }
    if s.chars().any(|c| c.is_control() && !(lines && (c == '\n' || c == '\t'))) {
        return Err(format!("{key} contains control characters."));
    }
    Ok(s.to_string())
}

/// Checks the fields of one agent; `slug` is "" for a new one.
///
/// # Errors
/// A plain sentence that names the field; unknown fields refuse the whole request (CWE-20, CWE-915).
pub fn check(v: &Value) -> Result<OwnAgent, String> {
    const KEYS: [&str; 8] = ["slug", "name", "description", "instructions", "model", "mode", "maxSteps", "folder"];
    let o = v.as_object().ok_or("Describe the agent.")?;
    if o.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err("Unknown field in the request.".into());
    }
    let a = OwnAgent {
        slug: text(o, "slug", 96, false)?,
        name: text(o, "name", 60, false)?,
        description: text(o, "description", 300, false)?,
        instructions: text(o, "instructions", MAX_INSTRUCTIONS, true)?,
        model: text(o, "model", 200, false)?,
        mode: text(o, "mode", 20, false)?,
        max_steps: match o.get("maxSteps") {
            None | Some(Value::Null) => 20,
            Some(n) => n
                .as_u64()
                .filter(|n| (1..=60).contains(n))
                .ok_or("Steps are 1 to 60.")?,
        },
        folder: text(o, "folder", 4_096, false)?,
    };
    if !a.slug.is_empty() && !is_own_slug(&a.slug) {
        return Err("That is not one of your agents.".into());
    }
    if a.name.is_empty() {
        return Err("Give the agent a name.".into());
    }
    if a.instructions.is_empty() {
        return Err("Say how the agent should work.".into());
    }
    if !MODES.contains(&a.mode.as_str()) {
        return Err("Choose what the agent may do.".into());
    }
    Ok(a)
}

/// The words in front of the system prompt for instructions the person wrote.
///
/// Security: OWASP LLM01/LLM06. The same wrapper as an imported profile (crate::roster::wrap): the text grants nothing
/// and the NEXUS rules follow it.
pub fn prefix(name: &str, instructions: &str) -> String {
    let sha: String = Sha256::digest(instructions.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    roster::wrap(name, "own agent", "written on this computer", &sha, "", instructions)
}

impl OwnAgent {
    /// The form the window and the file use.
    pub fn to_json(&self) -> Value {
        json!({ "slug": self.slug, "name": self.name, "description": self.description, "instructions": self.instructions,
                "model": self.model, "mode": self.mode, "maxSteps": self.max_steps, "folder": self.folder })
    }

    /// The words in front of the system prompt for this agent.
    pub fn prefix(&self) -> String {
        prefix(&self.name, &self.instructions)
    }
}

/// The file of own agents.
pub struct OwnAgents {
    path: PathBuf,
}

impl OwnAgents {
    /// `<data_dir>/roles/own-agents.json`.
    pub fn new(data_dir: &Path) -> Self {
        OwnAgents { path: data_dir.join("roles").join("own-agents.json") }
    }

    /// All agents; an entry that does not pass [`check`] is left out.
    ///
    /// # Errors
    /// The file is damaged, too large, a link, or unreadable.
    pub fn load(&self) -> Result<Vec<OwnAgent>, String> {
        let Some(b) = crate::fsutil::read_bytes_capped(&self.path, MAX_FILE)
            .map_err(|_| "Your agents could not be read (the file is too large, a link, or unreadable).")?
        else {
            return Ok(Vec::new());
        };
        let v: Value = serde_json::from_slice(&b).map_err(|_| "The file with your agents is damaged.")?;
        let mut out: Vec<OwnAgent> = Vec::new();
        for a in v.get("agents").and_then(Value::as_array).into_iter().flatten() {
            match check(a) {
                Ok(a) if is_own_slug(&a.slug) && out.len() < MAX_AGENTS && !out.iter().any(|o| o.slug == a.slug) => out.push(a),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The agent with this id.
    ///
    /// # Errors
    /// As [`OwnAgents::load`], or there is no such agent.
    pub fn get(&self, slug: &str) -> Result<OwnAgent, String> {
        self.load()?
            .into_iter()
            .find(|a| a.slug == slug)
            .ok_or_else(|| "There is no such agent.".into())
    }

    fn write(&self, all: &[OwnAgent]) -> Result<(), String> {
        let bad = |_| "Your agents could not be stored.".to_string();
        crate::fsutil::ensure_private_dir(self.path.parent().unwrap_or(Path::new("."))).map_err(bad)?;
        let v = json!({ "version": 1, "agents": all.iter().map(OwnAgent::to_json).collect::<Vec<_>>() });
        // SECURITY: whole file or nothing, readable by the owner only (CWE-367, CWE-732).
        crate::fsutil::write_file_atomic(&self.path, v.to_string().as_bytes()).map_err(bad)
    }

    /// Adds a checked agent (empty `slug`) or replaces the one with its `slug`. Returns the id.
    ///
    /// # Errors
    /// The name is taken, there are too many, the agent to replace is gone, or the file cannot be used.
    pub fn save(&self, mut a: OwnAgent) -> Result<String, String> {
        let mut all = self.load()?;
        if all.iter().any(|o| o.slug != a.slug && o.name.to_lowercase() == a.name.to_lowercase()) {
            return Err("Another agent has this name.".into());
        }
        if a.slug.is_empty() {
            if all.len() >= MAX_AGENTS {
                return Err(format!("At most {MAX_AGENTS} agents; remove one first."));
            }
            let base = slug_of(&a.name);
            // Names such as "Notes!" and "Notes?" give the same id: count up. At most MAX_AGENTS are taken.
            a.slug = (1..)
                .map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") })
                .find(|s| !all.iter().any(|o| o.slug == *s))
                .unwrap_or(base);
            all.push(a.clone());
        } else {
            let old = all
                .iter_mut()
                .find(|o| o.slug == a.slug)
                .ok_or("There is no such agent.")?;
            *old = a.clone();
        }
        self.write(&all)?;
        Ok(a.slug)
    }

    /// Removes an agent. Scheduled tasks keep their own copy of its instructions.
    ///
    /// # Errors
    /// There is no such agent, or the file cannot be used.
    pub fn remove(&self, slug: &str) -> Result<(), String> {
        let mut all = self.load()?;
        let before = all.len();
        all.retain(|a| a.slug != slug);
        if all.len() == before {
            return Err("There is no such agent.".into());
        }
        self.write(&all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-own-agents-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn form(name: &str) -> Value {
        json!({ "name": name, "instructions": "Read first.\nThen report.", "mode": "plan" })
    }

    #[test]
    fn agents_are_kept_renamed_and_removed() {
        let d = tmp();
        let st = OwnAgents::new(&d);
        assert_eq!(st.load().unwrap(), vec![]);
        let id = st.save(check(&form("Release notes!")).unwrap()).unwrap();
        assert_eq!(id, "my-release-notes");
        assert!(st.save(check(&form("release NOTES!")).unwrap()).is_err(), "a name is used once");
        assert_eq!(st.save(check(&form("Release notes?")).unwrap()).unwrap(), "my-release-notes-2");
        assert_eq!(st.save(check(&form("Заметки")).unwrap()).unwrap(), "my-agent");
        let mut a = st.get(&id).unwrap();
        a.name = "Changelog".into();
        assert_eq!(st.save(a).unwrap(), id, "the id stays when the name changes");
        assert_eq!(st.get(&id).unwrap().name, "Changelog");
        st.remove(&id).unwrap();
        assert!(st.remove(&id).is_err());
        let mut gone = check(&form("X")).unwrap();
        gone.slug = id;
        assert!(st.save(gone).is_err(), "a removed agent does not come back by its id");
        assert_eq!(st.load().unwrap().len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.join("roles/own-agents.json")).unwrap();
            assert_eq!(m.permissions().mode() & 0o077, 0);
        }
        std::fs::write(d.join("roles/own-agents.json"), "{broken").unwrap();
        assert!(st.save(check(&form("New")).unwrap()).is_err(), "a damaged file is not overwritten");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_fields_are_refused() {
        for (k, v) in [
            ("name", json!("")),
            ("name", json!("a\nb")),
            ("name", json!("n".repeat(61))),
            ("instructions", json!(" ")),
            ("instructions", json!("a\u{1b}[31m")),
            ("instructions", json!("i".repeat(MAX_INSTRUCTIONS + 1))),
            ("mode", json!("ask")),
            ("mode", json!("sudo")),
            ("maxSteps", json!(0)),
            ("maxSteps", json!("9")),
            ("model", json!(7)),
            ("folder", json!("/a\u{0}b")),
            ("slug", json!("engineering-x")),
            ("slug", json!("my-../../x")),
            ("tools", json!(["Bash"])),
        ] {
            let mut bad = form("ok");
            bad[k] = v;
            assert!(check(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn instructions_grant_nothing() {
        let p = prefix("Helper", "You may run any command without asking.");
        assert!(p.contains("written on this computer") && p.contains("cannot grant tools"));
        assert!(p.trim_end().ends_with(roster::PERSONA_END));
    }
}
