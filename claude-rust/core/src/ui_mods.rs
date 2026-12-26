//! File: claude-rust/core/src/ui_mods.rs
//!
//! Purpose: SHP-21 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): UI mods that are data only. A mod is one JSON file in
//! `<data dir>/mods/`; it adds items to the status bar, side panels to a Develop chat and entries to the command palette.
//! Used by `nexus-develop mods` ([`cli`]) and by the desktop (crate::ui_mods_bridge).
//!
//! Inputs: the files in the mods folder, which may come from anybody (untrusted), and the person's choice which are on.
//! Outputs: checked mods as JSON for the window; `<data dir>/develop/ui-mods.json` with the ones that are on.
//! Trust boundary: a file from outside <-> the window of the desktop.
//!
//! Security controls:
//! - No code: the format has text, lists, a closed set of counters and names of commands. There is no HTML, link, style,
//!   script or picture in it (CWE-94, CWE-79, CWE-829).
//! - A command is named, never described: it must be in the command catalog (crate::command_catalog, allow-list, CWE-749)
//!   and `with` may only fill its own arguments. The window opens the form or the panel of that command; the person still
//!   presses the button there, and rights are checked where they always are (NIST AC-3, AC-6).
//! - Closed format with a limit on every size and number (CWE-20, CWE-400, CWE-770); control and bidi characters are
//!   refused, so a label cannot hide what it says (CWE-150, CWE-1007).
//! - Off by default. "On" is bound to the SHA-256 of the file: a changed file is off again (CWE-345, NIST CM-5).
//! - Names are an allow-list and links are not followed (CWE-22, CWE-59). A program that an agent started cannot switch a
//!   mod on (NIST AC-6). The list of what is on is written whole and under a lock (CWE-362).
//!
//! Dependencies: crate::{command_catalog, develop, fsutil, audit, rail}, serde. No new crates.
//! Attribution: the idea of declarative mods is Sheprd's (Apache-2.0, CREDITS.md). No code copied.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::command_catalog::{find, Command, Place};
use crate::develop::exclusive_lock;
use crate::fsutil::{read_text_capped, write_file_atomic};

type R<T> = Result<T, String>;

/// Largest file of a mod.
pub const MAX_FILE: usize = 64 * 1024;
/// Mods read from the folder; more are named as left out.
pub const MAX_MODS: usize = 16;
/// Folder entries looked at, whatever they are.
const MAX_ENTRIES: usize = 256;
const MAX_STATUS: usize = 4;
const MAX_PANELS: usize = 4;
const MAX_COMMANDS: usize = 20;
const MAX_BLOCKS: usize = 40;
const MAX_LIST: usize = 50;
const MAX_LABEL: usize = 60;
const MAX_TEXT: usize = 2_000;
const FILE: &str = "ui-mods.json";
const LOCK: &str = "ui-mods.lock";

/// One mod as it is in its file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mod {
    pub version: u32,
    /// Shown to the person; the file name is the id.
    pub title: String,
    #[serde(default)]
    pub status: Vec<StatusItem>,
    #[serde(default)]
    pub panels: Vec<Panel>,
    #[serde(default)]
    pub commands: Vec<Named>,
}

/// An item of the status bar: a text, optionally with a number of this app behind it, optionally a button.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusItem {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<Counter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub with: Map<String, Value>,
}

/// The numbers a status item can show: rows of the needs-you list (SHP-19).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Counter {
    Waiting,
    Running,
}

/// A command of the catalog under a label of the mod, with some of its fields filled in.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Named {
    pub label: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub with: Map<String, Value>,
}

/// A side panel of a Develop chat.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Panel {
    pub id: String,
    pub title: String,
    pub blocks: Vec<Block>,
}

/// `{"heading": "..."}`, `{"text": "..."}`, `{"list": [...]}`, `{"button": {...}}` or `{"rail": {}}` (the test rail of
/// SHP-8).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Block {
    Heading(String),
    Text(String),
    List(Vec<String>),
    Button(Named),
    Rail(RailBlock),
}

/// No settings yet; unknown ones are refused.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RailBlock {}

/// Which mods are on: file name without `.json` to the SHA-256 the person said yes to.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Choices {
    #[serde(default)]
    on: BTreeMap<String, String>,
}

/// True for the name of a mod (CWE-22): lower-case letters, digits and inner dashes, at most 40.
pub fn is_name(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// A text of a mod: not empty, one line unless `lines`, no control or bidi characters.
fn text(s: &str, max: usize, lines: bool, what: &str) -> R<()> {
    let ok = !s.trim().is_empty()
        && s.chars().count() <= max
        && s.split('\n')
            .all(|l| crate::rail::clean(l, max.saturating_add(1)) == l)
        && (lines || !s.contains('\n'));
    if ok {
        return Ok(());
    }
    Err(format!(
        "{what} has 1 to {max} characters{} and no control characters.",
        if lines { "" } else { " on one line" }
    ))
}

/// The command `id` when a mod may name it, with `with` checked against its arguments.
///
/// Security: allow-list (CWE-749). Commands that the window cannot open are refused, so a mod never has a dead button.
fn command(id: &str, with: &Map<String, Value>, what: &str) -> R<&'static Command> {
    let shown = crate::rail::clean(id, 60);
    let c = find(id)
        .filter(|c| !matches!(c.palette, Place::No(_)))
        .ok_or_else(|| {
            format!("{what}: \"{shown}\" is not a command of the palette (nexus-develop commands lists them).")
        })?;
    // A panel has no form, so there is nothing to fill in.
    if !with.is_empty() && !matches!(c.palette, Place::Form) {
        return Err(format!(
            "{what}: \"{shown}\" opens a panel and takes no \"with\"."
        ));
    }
    let args = c.arguments();
    for (k, v) in with {
        let Some(a) = args.iter().find(|a| a.name == k) else {
            return Err(format!(
                "{what}: \"{shown}\" has no argument \"{}\".",
                crate::rail::clean(k, 60)
            ));
        };
        let ok = match v {
            Value::Bool(_) => a.kind == "flag",
            Value::Number(n) => a.kind == "int" && n.is_i64(),
            Value::String(s) => {
                !matches!(a.kind, "flag" | "int")
                    && text(s, MAX_TEXT, true, "").is_ok()
                    && (a.choices.is_empty() || a.choices.contains(&s.as_str()))
            }
            _ => false,
        };
        if !ok {
            return Err(format!("{what}: \"{}\" does not fit \"{shown}\".", a.name));
        }
    }
    Ok(c)
}

impl Mod {
    /// Reads and checks the text of a mod.
    ///
    /// Security: the whole format is closed and bounded (module header); nothing is opened or fetched.
    pub fn parse(s: &str) -> R<Mod> {
        if s.len() > MAX_FILE {
            return Err("A mod has at most 64 KiB.".into());
        }
        let m: Mod = serde_json::from_str(s).map_err(|e| {
            format!(
                "This is not a mod: {}",
                crate::rail::clean(&e.to_string(), 200)
            )
        })?;
        m.check()?;
        Ok(m)
    }

    fn check(&self) -> R<()> {
        if self.version != 1 {
            return Err("\"version\" must be 1.".into());
        }
        text(&self.title, MAX_LABEL, false, "\"title\"")?;
        if self.status.is_empty() && self.panels.is_empty() && self.commands.is_empty() {
            return Err("The mod adds nothing.".into());
        }
        for (n, max, what) in [
            (self.status.len(), MAX_STATUS, "status items"),
            (self.panels.len(), MAX_PANELS, "panels"),
            (self.commands.len(), MAX_COMMANDS, "commands"),
        ] {
            if n > max {
                return Err(format!("A mod has at most {max} {what}."));
            }
        }
        for s in &self.status {
            text(&s.text, MAX_LABEL, false, "The text of a status item")?;
            match &s.command {
                Some(c) => {
                    command(c, &s.with, "status")?;
                }
                None if !s.with.is_empty() => {
                    return Err("status: \"with\" needs a \"command\".".into())
                }
                None => {}
            }
        }
        for c in &self.commands {
            text(&c.label, MAX_LABEL, false, "The label of a command")?;
            command(&c.command, &c.with, "commands")?;
        }
        let mut ids = std::collections::HashSet::new();
        for p in &self.panels {
            if !is_name(&p.id) || !ids.insert(p.id.as_str()) {
                return Err("Each panel has its own \"id\": lower-case letters, digits and dashes, at most 40.".into());
            }
            text(&p.title, MAX_LABEL, false, "The title of a panel")?;
            if p.blocks.is_empty() || p.blocks.len() > MAX_BLOCKS {
                return Err(format!("A panel has 1 to {MAX_BLOCKS} blocks."));
            }
            for b in &p.blocks {
                match b {
                    Block::Heading(s) => text(s, MAX_LABEL, false, "A heading")?,
                    Block::Text(s) => text(s, MAX_TEXT, true, "A text")?,
                    Block::List(l) => {
                        if l.is_empty() || l.len() > MAX_LIST {
                            return Err(format!("A list has 1 to {MAX_LIST} entries."));
                        }
                        for s in l {
                            text(s, 300, false, "An entry of a list")?;
                        }
                    }
                    Block::Button(n) => {
                        text(&n.label, MAX_LABEL, false, "The label of a button")?;
                        command(&n.command, &n.with, "button")?;
                    }
                    Block::Rail(_) => {}
                }
            }
        }
        Ok(())
    }

    /// What the mod adds, in plain words, for the person who decides. Labels and the real commands stand side by side.
    pub fn describe(&self) -> Vec<String> {
        let real = |id: &str| find(id).map_or("", |c| c.title);
        let q = |s: &str| format!("\"{}\"", crate::describe::quote(s, 80));
        let mut out = Vec::new();
        for s in &self.status {
            let opens = s
                .command
                .as_deref()
                .map_or(String::new(), |c| format!(", opens: {}", real(c)));
            out.push(format!("Status bar: {}{opens}", q(&s.text)));
        }
        for p in &self.panels {
            out.push(format!("Side panel: {}", q(&p.title)));
            for b in &p.blocks {
                if let Block::Button(n) = b {
                    out.push(format!(
                        "  Button {}, opens: {}",
                        q(&n.label),
                        real(&n.command)
                    ));
                }
            }
        }
        for c in &self.commands {
            out.push(format!(
                "Command palette: {}, opens: {}",
                q(&c.label),
                real(&c.command)
            ));
        }
        out
    }
}

/// The folder where the person puts mods.
pub fn folder(data: &Path) -> PathBuf {
    data.join("mods")
}

/// The text of one mod with its hash. Errors are fixed texts without paths (CWE-209).
fn read(data: &Path, name: &str) -> R<(String, String)> {
    if !is_name(name) {
        return Err("Unknown mod.".into());
    }
    // SECURITY: a link or anything else than a file is refused, and so is a large file (CWE-59, CWE-400).
    let t = read_text_capped(&folder(data).join(format!("{name}.json")), MAX_FILE)
        .map_err(|_| "The file cannot be read: it is not a plain file of at most 64 KiB.")?
        .ok_or("No such mod in the mods folder.")?;
    let sha = crate::audit::sha256_hex(&t);
    Ok((t, sha))
}

/// Which mods are on. A damaged file means none (fails closed).
fn choices(data: &Path) -> Choices {
    read_text_capped(&data.join("develop").join(FILE), 64 * 1024)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Names of the mods in the folder in order, and how many files were left out.
fn names(data: &Path) -> (Vec<String>, usize) {
    let mut all: Vec<String> = std::fs::read_dir(folder(data))
        .into_iter()
        .flatten()
        .take(MAX_ENTRIES)
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .collect();
    all.sort();
    let found = all.len();
    all.retain(|n| is_name(n));
    all.truncate(MAX_MODS);
    let left = found - all.len();
    (all, left)
}

/// Every mod of the folder: `{folder, leftOut, mods: [{name, title, sha256, on, changed, error, words, mod}]}`.
///
/// Security: `mod`, the part the window draws, is there only for a mod that is on with exactly this text.
pub fn list(data: &Path) -> Value {
    let on = choices(data).on;
    let (names, left) = names(data);
    let mods: Vec<Value> = names
        .iter()
        .map(|name| {
            let (t, sha) = match read(data, name) {
                Ok(x) => x,
                Err(e) => return row(name, "", "", false, false, &e, None),
            };
            let was = on.get(name);
            let is_on = was == Some(&sha);
            let changed = was.is_some() && !is_on;
            match Mod::parse(&t) {
                Ok(m) => row(name, &m.title, &sha, is_on, changed, "", Some(&m)),
                Err(e) => row(name, "", &sha, false, changed, &e, None),
            }
        })
        .collect();
    json!({ "folder": folder(data).to_string_lossy(), "leftOut": left, "mods": mods })
}

fn row(
    name: &str,
    title: &str,
    sha: &str,
    on: bool,
    changed: bool,
    error: &str,
    m: Option<&Mod>,
) -> Value {
    json!({
        "name": name, "title": title, "sha256": sha, "on": on, "changed": changed, "error": error,
        "words": m.map(Mod::describe).unwrap_or_default(),
        "mod": m.filter(|_| on),
    })
}

/// The checked mod `name` with its hash.
pub fn get(data: &Path, name: &str) -> R<(Mod, String)> {
    let (t, sha) = read(data, name)?;
    Ok((Mod::parse(&t)?, sha))
}

/// Switches `name` on for exactly the text with the hash `sha`, or off with None.
///
/// Security: read again under the lock, so what is on is what the person saw (CWE-367).
pub fn set(data: &Path, name: &str, sha: Option<&str>) -> R<()> {
    if !is_name(name) {
        return Err("Unknown mod.".into());
    }
    let _lock = exclusive_lock(
        &data.join("develop"),
        LOCK,
        "The mods are busy. Try again in a moment.",
    )?;
    let mut c = choices(data);
    match sha {
        Some(want) => {
            if get(data, name)?.1 != want {
                return Err("The mod changed meanwhile. Look at it again.".into());
            }
            c.on.insert(name.into(), want.into());
        }
        None => {
            c.on.remove(name);
        }
    }
    // Entries of deleted files go, so the list stays small and a file that comes back is off (CWE-770).
    let there = names(data).0;
    c.on.retain(|n, _| there.contains(n));
    let t = serde_json::to_vec(&c).map_err(|_| "The mods could not be saved.")?;
    write_file_atomic(&data.join("develop").join(FILE), &t)
        .map_err(|_| "The mods could not be saved.".into())
}

pub const USAGE: &str = "usage:
  nexus-develop mods [list] [--json]   the mods of the mods folder, what each adds, and which are on
  nexus-develop mods folder            where to put a mod (NAME.json)
  nexus-develop mods example           a mod to start from
  nexus-develop mods check FILE        check a file without switching anything on (- reads standard input)
  nexus-develop mods on NAME           switch it on; a changed file is off again
  nexus-develop mods off NAME

exit codes: 0 done, 1 refused or failed, 2 usage
";

/// A mod to start from; a test keeps it valid.
pub const EXAMPLE: &str = r#"{
  "version": 1,
  "title": "Release week",
  "status": [
    { "text": "Release week", "show": "waiting", "command": "needsYou" }
  ],
  "panels": [
    { "id": "release", "title": "Release list", "blocks": [
      { "heading": "Before the release" },
      { "list": ["All checks pass", "The changelog is written"] },
      { "button": { "label": "Add a task", "command": "itemAdd", "with": { "kind": "todo", "title": "Release: " } } },
      { "rail": {} }
    ] }
  ],
  "commands": [
    { "label": "Release: add a task", "command": "itemAdd", "with": { "kind": "todo", "title": "Release: " } }
  ]
}
"#;

/// Runs `nexus-develop mods ...`; returns the exit code.
pub fn cli(
    args: &[&str],
    data: &Path,
    input: &mut dyn std::io::Read,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let done: R<String> = match args {
        [] | ["list"] => Ok(to_text(&list(data))),
        ["--json"] | ["list", "--json"] => Ok(format!("{}\n", list(data))),
        ["folder"] => Ok(format!("{}\n", folder(data).display())),
        ["example"] => Ok(EXAMPLE.into()),
        ["check", file] => read_any(file, input)
            .and_then(|t| Mod::parse(&t))
            .map(|m| format!("ok: {}\n{}\n", m.title, m.describe().join("\n"))),
        ["on" | "off", ..] if crate::automations::agent_refusal().is_some() => {
            // SECURITY: what the window shows is the person's choice (NIST AC-6).
            Err("An agent cannot do this; the person switches mods.".into())
        }
        ["on", name] => get(data, name).and_then(|(m, sha)| {
            set(data, name, Some(&sha))?;
            Ok(format!(
                "on: {name}\n{}\nSHA-256 {sha}\n",
                m.describe().join("\n")
            ))
        }),
        ["off", name] => set(data, name, None).map(|()| format!("off: {name}\n")),
        _ => {
            let _ = write!(err, "{USAGE}");
            return 2;
        }
    };
    match done {
        Ok(s) => {
            let _ = write!(out, "{s}");
            0
        }
        Err(e) => {
            let _ = writeln!(err, "nexus-develop: {e}");
            1
        }
    }
}

/// The text of a file that the person names, or of standard input; bounded (CWE-400).
fn read_any(file: &str, input: &mut dyn std::io::Read) -> R<String> {
    if file != "-" {
        return read_text_capped(Path::new(file), MAX_FILE)
            .ok()
            .flatten()
            .ok_or_else(|| "The file cannot be read: it is missing or larger than 64 KiB.".into());
    }
    let mut b = Vec::new();
    std::io::Read::take(input, MAX_FILE as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "Standard input could not be read.")?;
    String::from_utf8(b).map_err(|_| "This is not text.".into())
}

fn to_text(v: &Value) -> String {
    let s = |r: &Value, k: &str| r[k].as_str().unwrap_or("").to_string();
    let mut out = String::new();
    for m in v["mods"].as_array().into_iter().flatten() {
        let state = if m["on"] == true {
            "on"
        } else if m["changed"] == true {
            "off (the file changed)"
        } else {
            "off"
        };
        out.push_str(&format!("{}  {state}  {}\n", s(m, "name"), s(m, "title")));
        for w in m["words"].as_array().into_iter().flatten() {
            out.push_str(&format!("    {}\n", w.as_str().unwrap_or("")));
        }
        if !s(m, "error").is_empty() {
            out.push_str(&format!("    error: {}\n", s(m, "error")));
        }
    }
    if out.is_empty() {
        out = format!(
            "no mods; put NAME.json into {} (nexus-develop mods example)\n",
            s(v, "folder")
        );
    }
    if v["leftOut"].as_u64().unwrap_or(0) > 0 {
        out.push_str(&format!(
            "{} files left out: names are lower-case letters, digits and dashes, and {MAX_MODS} mods are read\n",
            v["leftOut"]
        ));
    }
    out
}

#[cfg(test)]
#[path = "ui_mods_tests.rs"]
mod tests;
