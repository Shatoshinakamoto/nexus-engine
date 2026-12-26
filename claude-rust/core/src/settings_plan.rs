//! File: claude-rust/core/src/settings_plan.rs
//!
//! Purpose: the list a person reads before settings from a file or a code are imported (Settings › Backup › Import
//! settings, and `nexus-settings import`). The list is made by comparing this computer's stores before the import
//! with what they would hold after it, so it names every change and nothing else. Used by
//! crate::settings_bridge (the desktop) and src/bin/nexus-settings.rs (the terminal). Feature page:
//! docs/features/settings-export-and-share.md.
//!
//! Inputs: a checked bundle (crate::settings_bundle::check; its values are still UNTRUSTED) and this computer's
//! stores (trusted). Outputs: plain text lines; nothing is written.
//!
//! Security:
//!  - One line per change, from the same code that does the import ([`dry_run`], `next_config`,
//!    `merge_connections`, `merge_local_connectors`), so the list cannot say less than what happens
//!    (CWE-451 misrepresentation of critical information, CWE-862, NIST AC-3, CM-5).
//!  - Nothing is dropped from the list. A long text is either whole ([`Texts::Whole`]) or shows its start together
//!    with its length ([`Texts::Start`]), so the person knows that there is more. A confirmation that does not fit
//!    one dialog is split into parts ([`confirm_parts`]); beyond [`MAX_PARTS`] the import is refused (CWE-636).
//!  - Text that steers models (instructions, rules, memory notes, engine instructions) is quoted, so the person sees
//!    what later chats will be told (OWASP LLM01).
//!  - Control, separator and bidirectional characters become spaces, so a name in a file cannot rewrite the list on
//!    a terminal or in a dialog (CWE-150, CWE-451).
//!
//! Dependencies: serde_json; crate::settings_bundle (the import itself), crate::config + crate::config_diff (words
//! for desktop settings), crate::develop, crate::coord, crate::docs_kit, crate::connections, crate::mcp_stdio,
//! crate::approvals (size of a dialog), crate::describe (cleaning).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::approvals::{wrap_dialog_line, DIALOG_MAX_PAGES, DIALOG_PAGE_LINES};
use crate::config::{validate_config, DesktopConfig, McpServer};
use crate::coord::{self, Coord};
use crate::describe::{clean_dialog_text, pack_list};
use crate::develop::{Board, Project, RoutingPolicy};
use crate::settings_bundle::{self as sb, Sources};

/// How a plan shows long texts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Texts {
    /// Every text in full (the window's preview and the terminal).
    Whole,
    /// The first [`START_CHARS`] characters and the full length (the confirmation dialog).
    Start,
}

/// Characters of a long text that a confirmation shows.
pub const START_CHARS: usize = 200;
/// Most confirmations one import may ask for. Nobody reads more than that before saying yes, so a larger file is
/// refused with advice instead.
pub const MAX_PARTS: usize = 4;

/// What the Develop and coordinator stores would hold after an import.
pub struct After {
    pub board: Board,
    pub coord: Coord,
    /// What the import leaves out of these stores, each line starting with "skipped".
    pub left_out: Vec<String>,
}

/// Runs the project, routing and coordinator parts of an import on copies of the stores, and checks that the keys of
/// the file fit into the key store.
/// @param bundle a checked bundle. @param current this computer's stores (missing ones count as empty).
/// @returns the copies after the import, or the message of the validator that refuses the file. Callers ask the
/// person only when this succeeds, so an import is not refused half way with a part already written.
pub fn dry_run(bundle: &Value, current: &Sources) -> Result<After, String> {
    let mut board = current.board.clone().unwrap_or_default();
    let mut coord = current.coord.clone().unwrap_or_default();
    // The time only stamps records of these copies, which are never saved.
    let mut left_out = sb::apply_board(&mut board, bundle, 1.0)?;
    let ids = sb::project_ids(&board);
    left_out.extend(sb::apply_coord(&mut coord, bundle, &ids, 1.0)?);
    left_out.retain(|l| l.starts_with("skipped"));
    let mut keys: BTreeSet<&str> = current.secrets.keys().map(String::as_str).collect();
    keys.extend(bundle["secrets"]["names"].as_array().into_iter().flatten().filter_map(Value::as_str));
    if keys.len() > crate::limits::MAX_SECRETS {
        return Err(format!("With this file you would have more than {} saved keys.", crate::limits::MAX_SECRETS));
    }
    Ok(After { board, coord, left_out })
}

/// Every change an import of `bundle` would make, one per line, for the person to read before it happens.
/// The first line says where the file comes from. Lines that start with "- " belong to the heading above them.
/// @param bundle a checked bundle. @param current this computer's stores. @param texts how long texts are shown.
pub fn plan(bundle: &Value, current: &Sources, texts: Texts) -> Vec<String> {
    let mut p = Plan { out: Vec::new(), texts };
    p.heading(bundle);
    p.desktop(bundle, current);
    match dry_run(bundle, current) {
        Ok(after) => {
            let before = Stores {
                board: current.board.clone().unwrap_or_default(),
                coord: current.coord.clone().unwrap_or_default(),
            };
            if bundle["sections"].get("routing").is_some() {
                p.routing(&before.board.routing, &after.board.routing);
            }
            p.projects(bundle, current, &before, &after);
            p.skipped(&after.left_out);
        }
        Err(e) => p.add(format!("This file cannot be imported, and nothing would change: {e}")),
    }
    p.connections(bundle, current);
    p.local_connectors(bundle, current);
    let files = sb::memory_files(bundle).len();
    if files > 0 {
        p.add(format!(
            "{files} project memory file(s): only nexus-settings import --memory-dir writes them, the app does not"
        ));
    }
    p.secrets(bundle, current);
    p.out
}

/// The stores before an import, with missing ones as empty.
struct Stores {
    board: Board,
    coord: Coord,
}

/// The lines so far, and how long texts are shown.
struct Plan {
    out: Vec<String>,
    texts: Texts,
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

fn or_none(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".into()
    } else {
        items.join(", ")
    }
}

impl Plan {
    /// Adds one line. SECURITY: cleaned here, once, for every line (CWE-150, CWE-451).
    fn add(&mut self, line: impl AsRef<str>) {
        self.out.push(clean_dialog_text(line.as_ref()));
    }

    /// A text in quotes: whole, or its start with the number of characters it has.
    fn quoted(&self, text: &str) -> String {
        let flat = clean_dialog_text(&text.split_whitespace().collect::<Vec<_>>().join(" "));
        let total = flat.chars().count();
        if self.texts == Texts::Whole || total <= START_CHARS {
            return format!("\"{flat}\"");
        }
        let start: String = flat.chars().take(START_CHARS).collect();
        format!("\"{start}…\" (the first {START_CHARS} of {total} characters; the preview shows them all)")
    }

    /// `- label: a, b, c`, going on in further lines instead of leaving names out.
    fn list(&mut self, label: &str, items: &[String]) {
        for l in pack_list(&format!("- {label}: "), items, ", ") {
            self.add(l);
        }
    }

    /// Runs `body` under a heading. A heading without lines below it says "no change" when `quiet` allows that.
    fn section(&mut self, title: String, quiet: bool, body: impl FnOnce(&mut Self)) {
        let at = self.out.len();
        self.add(&title);
        body(self);
        if quiet && self.out.len() == at + 1 {
            self.out.truncate(at);
            // The words after the first ": " describe an update; without one there is nothing to describe.
            let name = title.rsplit_once(": ").map_or(title.as_str(), |(n, _)| n);
            self.add(format!("{name}: no change"));
        }
    }

    fn heading(&mut self, bundle: &Value) {
        let mut head = format!("Settings file: profile {}", str_of(bundle, "profile"));
        // Hand-written files may leave these out; only what is there is shown.
        if !str_of(bundle, "createdAt").is_empty() {
            head.push_str(&format!(", made {}", str_of(bundle, "createdAt")));
        }
        if !str_of(bundle, "app").is_empty() {
            head.push_str(&format!(" by {}", str_of(bundle, "app")));
        }
        self.add(head);
    }

    /// Desktop settings: one line per change, in the words of the settings history (crate::config_diff).
    fn desktop(&mut self, bundle: &Value, current: &Sources) {
        if bundle["sections"].get("desktopConfig").is_none() {
            return;
        }
        // A computer without a settings file yet runs on the defaults.
        let mine = current
            .desktop_config
            .clone()
            .filter(Value::is_object)
            .unwrap_or_else(|| crate::config::default_config().to_value());
        let (merged, hidden) = sb::next_config(&mine, bundle);
        let (prev, next) = match (validate_config(&mine), validate_config(&merged)) {
            (Ok(a), Ok(b)) => (a, b),
            (_, Err(e)) | (Err(e), _) => {
                self.add(format!("Desktop settings: cannot be used, so yours stay as they are ({e})"));
                return;
            }
        };
        let changes = crate::config_diff::config_changes(&prev, &next);
        self.section(format!("Desktop settings: {} change(s)", changes.len()), true, |p| {
            for c in &changes {
                // The engine's own instructions can be very long; everything else is shown whole.
                match c.label.strip_prefix("Engine tuning system_instructions_override: ") {
                    Some(text) if c.sensitive => {
                        let shown = p.quoted(text);
                        p.add(format!("- New engine instructions, sent with every prompt: {shown}"));
                    }
                    _ => p.add(format!("- {}", c.label)),
                }
            }
            p.server_environment(&prev, &next);
            // An "Ask me first" entry that fits no allowed tool holds nothing, so it is not passed over in silence.
            for t in crate::config::unknown_approval_tools(&merged, &next) {
                let t = p.quoted(&t);
                p.add(format!("- Not imported: \"Ask me first\" for {t}, which is not an allowed tool"));
            }
            // A difference the word list has no words for must not look like "no change" (CWE-451).
            if changes.is_empty() && prev.to_value() != next.to_value() {
                p.add("- The order or the form of some entries changes");
            }
        });
        if let Some(names) = sb::ignored_options(bundle) {
            self.add(format!(
                "- Not imported, because they fit only the computer where they were set: the runtime's start options {names}. Yours stay as they are"
            ));
        }
        if !hidden.is_empty() {
            self.list("Hidden when this file was made, so yours stay", &hidden);
        }
    }

    /// The environment of new and changed tool servers. The change list names a server's command only, but a
    /// variable can change what the same command does (CWE-15), so it is listed here.
    fn server_environment(&mut self, prev: &DesktopConfig, next: &DesktopConfig) {
        for s in &next.mcp.servers {
            let McpServer::Stdio { name, env, .. } = s else {
                continue;
            };
            let old = prev.mcp.servers.iter().find(|o| o.name().eq_ignore_ascii_case(name));
            let same = matches!(old, Some(McpServer::Stdio { env: e, .. }) if e == env);
            if !same && !env.is_empty() {
                let vars: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
                self.list(&format!("Tool server {name} gets these variables"), &vars);
            }
        }
    }

    fn routing(&mut self, before: &RoutingPolicy, after: &RoutingPolicy) {
        // Taken apart by name, so a field added to the policy later must be added here too (the build fails).
        let words = |r: &RoutingPolicy| -> [(&'static str, String); 7] {
            let RoutingPolicy {
                mode,
                backends,
                tiers,
                max_passes,
                light_share,
                licences,
                dev_orchestrator,
            } = r;
            let tiers: Vec<String> = tiers
                .iter()
                .map(|t| {
                    let to = t.backends.join("/");
                    format!("{} ({to}, next one below {})", t.name, t.escalate_below)
                })
                .collect();
            [
                ("mode", mode.clone()),
                ("backends", or_none(backends)),
                ("tiers", or_none(&tiers)),
                ("ladder passes", max_passes.to_string()),
                ("light work uses at most this share", light_share.to_string()),
                ("licences", if licences.is_empty() { "any".into() } else { licences.join(", ") }),
                ("dev-orchestrator", on_off(*dev_orchestrator).into()),
            ]
        };
        let (a, b) = (words(before), words(after));
        let n = a.iter().zip(&b).filter(|(x, y)| x != y).count();
        self.section(format!("Routing: {n} change(s)"), true, |p| {
            for ((label, old), (_, new)) in a.iter().zip(&b).filter(|(x, y)| x != y) {
                p.add(format!("- {label}: {old} → {new}"));
            }
        });
    }

    fn projects(&mut self, bundle: &Value, current: &Sources, before: &Stores, after: &After) {
        let mut seen = BTreeSet::new();
        for entry in bundle["sections"]["projects"].as_array().into_iter().flatten() {
            let name = str_of(entry, "name").to_string();
            // `check` refuses a file that names a project twice.
            if !seen.insert(name.clone()) {
                continue;
            }
            // The first project of that name, as `project_ids` picks it for every part of the import.
            let Some(new) = after.board.projects.iter().find(|p| p.name == name) else {
                continue;
            };
            let old = before.board.projects.iter().find(|p| p.id == new.id);
            let what = if old.is_some() { "update the existing project" } else { "create" };
            self.section(format!("Project \"{name}\": {what}"), old.is_some(), |p| {
                p.project_fields(old, new);
                p.credits_and_checks(&new.id, before, after);
                p.documenter(bundle, entry, old, current);
                p.coordinator(&new.id, before, after);
            });
        }
    }

    fn project_fields(&mut self, old: Option<&Project>, new: &Project) {
        // Taken apart by name: a field added to a project later must be handled here (the build fails).
        let Project {
            id: _,
            name: _,
            description,
            workspaces,
            docs_folder,
            instructions,
            knowledge,
            starred: _,
            archived: _,
            bypass_until: _,
            repos,
            created_at: _,
            updated_at: _,
        } = new;
        // A new project starts with the docs folder every project starts with; only another one is worth a line.
        let docs_before = old.map_or(crate::develop::DEFAULT_DOCS_FOLDER, |o| &o.docs_folder);
        for (label, was, now) in [
            ("description", old.map_or("", |o| &o.description), description),
            ("instructions for every chat of the project", old.map_or("", |o| &o.instructions), instructions),
            ("docs folder", docs_before, docs_folder),
        ] {
            if was == now {
                continue;
            }
            let line = if now.is_empty() {
                format!("- {label}: cleared (yours has {} characters)", was.chars().count())
            } else {
                let verb = if old.is_none() || was.is_empty() { "" } else { " (replaces yours)" };
                format!("- {label}{verb}: {}", self.quoted(now))
            };
            self.add(line);
        }
        let none = Vec::new();
        for (label, was, now) in [
            ("knowledge", old.map_or(&none, |o| &o.knowledge), knowledge),
            ("repositories", old.map_or(&none, |o| &o.repos), repos),
            ("folders", old.map_or(&none, |o| &o.workspaces), workspaces),
        ] {
            if was != now {
                let verb = if was.is_empty() { "" } else { " (replaces your list)" };
                self.list(&format!("{label}{verb}"), now);
            }
        }
    }

    fn credits_and_checks(&mut self, project: &str, before: &Stores, after: &After) {
        let had: BTreeSet<&str> = before.board.credits.iter().map(|c| c.id.as_str()).collect();
        let credits: Vec<String> = after
            .board
            .credits
            .iter()
            .filter(|c| c.project_id == project && !had.contains(c.id.as_str()))
            .map(|c| c.name.clone())
            .collect();
        self.list("new credits", &credits);
        let had: BTreeSet<&str> = before.board.checks.iter().map(|c| c.id.as_str()).collect();
        for c in &after.board.checks {
            if c.project_id != project || had.contains(c.id.as_str()) {
                continue;
            }
            let place = if c.workdir.is_empty() { String::new() } else { format!(" in {}", c.workdir) };
            self.add(format!(
                "- new check \"{}\", NOT approved (you approve it before it runs): {}{place}",
                c.name,
                c.argv.join(" ")
            ));
        }
    }

    fn documenter(&mut self, bundle: &Value, entry: &Value, old: Option<&Project>, current: &Sources) {
        let Some(incoming) = entry.get("documenter") else {
            return;
        };
        let mine = old
            .and_then(|o| current.documenter.get(&o.id))
            .and_then(|v| crate::docs_kit::settings_from_portable(v).ok())
            .unwrap_or_default();
        match sb::documenter_settings(bundle, incoming) {
            Ok(s) if s == mine => {}
            Ok(s) => self.add(format!(
                "- documenter: {}, docs folder \"{}\", history folder \"{}\", {}, drafts by itself {}, summary of {} day(s)",
                on_off(s.enabled),
                s.docs_dir,
                s.history_dir,
                s.privacy,
                on_off(s.auto_draft),
                s.summary_days
            )),
            Err(e) => self.add(format!("- documenter: skipped ({e})")),
        }
    }

    fn coordinator(&mut self, project: &str, before: &Stores, after: &After) {
        let had: BTreeSet<&str> = before.coord.rules.iter().map(|r| r.id.as_str()).collect();
        for r in &after.coord.rules {
            // A rule for every project belongs to no project; it is shown with the project that brings it.
            if had.contains(r.id.as_str()) || !(r.project_id.is_empty() || r.project_id == project) {
                continue;
            }
            let scope = if r.project_id.is_empty() { " for ALL your projects" } else { "" };
            let quote = if r.quote.is_empty() || r.quote == r.text {
                String::new()
            } else {
                format!(", with the quote {}", self.quoted(&r.quote))
            };
            self.add(format!("- new standing rule{scope}: {}{quote}", self.quoted(&r.text)));
        }
        let (a, b) = (
            coord::settings_of(&before.coord, project),
            coord::settings_of(&after.coord, project),
        );
        // Taken apart by name: a switch added later must be handled here (the build fails).
        let coord::Settings {
            project_id: _,
            auto_decide,
            copy_coordinator,
            reply_budget,
        } = &b;
        if a.auto_decide != *auto_decide {
            self.add(format!("- coordinator picks the recommended option by itself: {}", on_off(*auto_decide)));
        }
        if a.copy_coordinator != *copy_coordinator {
            self.add(format!("- coordinator gets a copy of every message: {}", on_off(*copy_coordinator)));
        }
        if a.reply_budget != *reply_budget {
            self.add(format!("- progress messages before a thread waits: {reply_budget}"));
        }
        let had: BTreeSet<&str> = before.coord.resources.iter().map(|r| r.id.as_str()).collect();
        for r in &after.coord.resources {
            if r.project_id == project && !had.contains(r.id.as_str()) {
                self.add(format!(
                    "- new shared resource \"{}\": {} at a time, {} s each, order {}, lighter work may go first {}",
                    r.name,
                    r.capacity,
                    r.lease_secs,
                    r.order,
                    on_off(r.backfill)
                ));
            }
        }
        for d in after.coord.memory.iter().filter(|d| d.project_id == project) {
            let old = before
                .coord
                .memory
                .iter()
                .find(|o| o.project_id == project && o.name == d.name);
            if old.is_some_and(|o| o.description == d.description && o.body == d.body) {
                continue;
            }
            let verb = if old.is_some() { "REPLACES yours" } else { "new" };
            self.add(format!(
                "- memory note \"{}\" ({verb}): {}",
                d.name,
                self.quoted(&format!("{} / {}", d.description, d.body))
            ));
        }
    }

    fn connections(&mut self, bundle: &Value, current: &Sources) {
        use crate::connections::State;
        if bundle.pointer("/sections/connections/items").is_none() {
            return;
        }
        let mine = current.connections.clone().unwrap_or(Value::Null);
        let before = State::from_value(&mine);
        let (merged, done) = sb::merge_connections(&mine, bundle);
        let after = State::from_value(&merged);
        let start = self.out.len();
        for c in &after.items {
            let old = before.items.iter().find(|o| o.id == c.id);
            if old == Some(c) {
                continue;
            }
            let verb = match old {
                Some(o) => format!(", REPLACES yours to {}", o.base_url),
                None => String::new(),
            };
            self.add(format!(
                "Connection \"{}\" ({}) to {}, using the saved key {}{verb}",
                c.name,
                c.kind.as_str(),
                c.base_url,
                c.secret.as_deref().unwrap_or("(none)")
            ));
        }
        if self.out.len() > start {
            // The import keeps the switch as it is, so what the new entries can do depends on it (CWE-1188).
            self.add(if after.enabled {
                "Connections are ON here, so the app may use these connections right after the import"
            } else {
                "Connections stay off until you turn them on"
            });
        }
        self.skipped(&done);
    }

    fn local_connectors(&mut self, bundle: &Value, current: &Sources) {
        use crate::mcp_stdio::State;
        if bundle.pointer("/sections/localConnectors/items").is_none() {
            return;
        }
        let mine = current.local_connectors.clone().unwrap_or(Value::Null);
        let before = State::from_value(&mine);
        let (merged, done) = sb::merge_local_connectors(&mine, bundle);
        for l in &State::from_value(&merged).items {
            let old = before.items.iter().find(|o| o.id == l.id);
            if old.is_some_and(|o| o.to_value() == l.to_value()) {
                continue;
            }
            let verb = if old.is_some() { ", REPLACES yours" } else { "" };
            let keys: Vec<String> = l.env.iter().map(|(var, key)| format!("{var} from {key}")).collect();
            self.add(format!(
                "Local connector \"{}\"{verb} runs: {} (not started; you confirm the first start)",
                l.name,
                l.argv.join(" ")
            ));
            self.add(format!(
                "- it may use the network: {}; saved keys it gets: {}; folders it may change: {}",
                if l.network { "yes" } else { "no" },
                or_none(&keys),
                or_none(&l.folders)
            ));
        }
        self.skipped(&done);
    }

    /// Entries the import leaves out, with the reason the check gives.
    fn skipped(&mut self, done: &[String]) {
        for d in done.iter().filter(|d| d.starts_with("skipped")) {
            self.add(format!("Not imported: {d}"));
        }
    }

    fn secrets(&mut self, bundle: &Value, current: &Sources) {
        let Some(names) = bundle.pointer("/secrets/names").and_then(Value::as_array) else {
            return;
        };
        let names: Vec<String> = names.iter().filter_map(Value::as_str).map(String::from).collect();
        let replace: Vec<String> = names.iter().filter(|n| current.secrets.contains_key(*n)).cloned().collect();
        self.add(format!("{} saved key(s), passphrase needed", names.len()));
        self.list("names", &names);
        self.list("REPLACES your current", &replace);
    }
}

/// One line of the plan as the native question shows it: a key that somebody typed into an ordinary field is masked,
/// and the line says so.
/// SECURITY: only keys are masked (CWE-532). Addresses, hosts, user names and folders stay readable, because they are
/// what the person decides about: with the log rules, two addresses in a home network looked the same (CWE-451).
pub fn question_line(line: &str) -> String {
    let shown = nexus_redact::redact_keys(line);
    if shown == line {
        return shown;
    }
    format!("{shown} (hidden: it looks like a key; the preview shows it)")
}

/// Splits a plan into confirmations that each fit one native dialog. Nothing is cut: lines are only grouped.
/// @returns one or more groups, or advice for the person when more than [`MAX_PARTS`] would be needed.
/// Security: a dialog that would hide lines is never shown (CWE-451, CWE-636).
pub fn confirm_parts(lines: &[String]) -> Result<Vec<Vec<String>>, String> {
    // One line of every dialog is kept for "Part 1 of 3 …".
    let room = DIALOG_MAX_PAGES * DIALOG_PAGE_LINES - 1;
    let mut parts: Vec<Vec<String>> = vec![Vec::new()];
    let mut used = 0;
    for l in lines {
        let rows = wrap_dialog_line(&clean_dialog_text(l)).len();
        if used + rows > room && used > 0 {
            parts.push(Vec::new());
            used = 0;
        }
        used += rows;
        if parts.len() > MAX_PARTS || used > room {
            return Err(format!(
                "This file changes too much to show in full ({} lines), so nothing was imported. Ask for a file with one project or fewer sections, or use nexus-settings import in a terminal.",
                lines.len()
            ));
        }
        if let Some(p) = parts.last_mut() {
            p.push(l.clone());
        }
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_config;
    use crate::develop::{apply, Actor};
    use crate::settings_bundle::{build, check, ExportOptions};
    use serde_json::json;

    /// A checked bundle with these sections.
    fn bundle(profile: &str, sections: Value) -> Value {
        check(&json!({ "format": sb::FORMAT, "profile": profile, "sections": sections })).unwrap()
    }

    /// The default desktop settings with changes merged in.
    fn config(change: Value) -> Value {
        sb::merge_config(&default_config().to_value(), &change)
    }

    fn has(lines: &[String], part: &str) -> bool {
        lines.iter().any(|l| l.contains(part))
    }

    /// Fault found 2026-12-22: every desktop setting of an import was one line, "merged over yours", so an import
    /// could add a tool server or allow a tool without the plan naming it.
    #[test]
    fn every_desktop_setting_that_changes_has_its_own_line() {
        let mine = Sources {
            desktop_config: Some(config(json!({ "modelRoots": ["/srv/models"] }))),
            ..Sources::default()
        };
        let b = bundle(
            "full",
            json!({ "desktopConfig": {
                "appearance": { "theme": "dark" },
                "services": { "runtime": { "port": 12000 } },
                "privacy": { "allowMatureModels": true },
                "mcp": {
                    "servers": [{ "name": "git", "type": "stdio", "command": "npx", "args": ["-y", "server-git"],
                                  "env": { "NODE_OPTIONS": "--require=./x.js" } }],
                    "allowedTools": ["git:push"], "toolPolicies": { "git:push": "destructive" }
                }
            } }),
        );
        let p = plan(&b, &mine, Texts::Start);
        // The list is exactly what the settings history would say about the same save, plus the environment.
        let prev = validate_config(mine.desktop_config.as_ref().unwrap()).unwrap();
        let next = validate_config(&sb::next_config(&prev.to_value(), &b).0).unwrap();
        let changes = crate::config_diff::config_changes(&prev, &next);
        assert!(changes.len() >= 5, "{changes:?}");
        for c in &changes {
            assert!(p.contains(&format!("- {}", c.label)), "{} is missing in {p:#?}", c.label);
        }
        assert!(has(&p, &format!("Desktop settings: {} change(s)", changes.len())), "{p:#?}");
        assert!(has(&p, "Tool server git gets these variables: NODE_OPTIONS=--require=./x.js"), "{p:#?}");
        assert!(!has(&p, "merged over yours"));
        // The same settings again change nothing, and the plan says so.
        let same = Sources { desktop_config: Some(next.to_value()), ..Sources::default() };
        assert!(plan(&b, &same, Texts::Start).contains(&"Desktop settings: no change".to_string()));
        // Settings the validator refuses are named as such.
        let bad = bundle("full", json!({ "desktopConfig": { "services": { "runtime": { "port": 1 } } } }));
        assert!(has(&plan(&bad, &mine, Texts::Start), "Desktop settings: cannot be used, so yours stay"));
    }

    /// A redacted file has no model folders and placeholders for paths. Importing it must not clear the receiver's
    /// folders or put a placeholder where a program path belongs.
    #[test]
    fn a_redacted_file_never_replaces_what_it_does_not_hold() {
        let from = Sources {
            desktop_config: Some(config(json!({
                "modelRoots": ["/home/alice/models"],
                "appearance": { "theme": "dark" },
                "services": { "proxy": { "binary": "/home/alice/bin/nexus-proxy", "args": ["--port", "1", "/home/alice/x"] } },
                "tuning": { "system_instructions_override": "Write to someone@example.com" }
            }))),
            ..Sources::default()
        };
        let opts = ExportOptions::redacted_default("2026-12-22T00:00:00Z", "test");
        let b = check(&build(&from, &opts).unwrap()).unwrap();
        let mine = config(json!({
            "modelRoots": ["/srv/models"], "engineStatePath": "/srv/engine.db",
            "services": { "proxy": { "binary": "/opt/nexus-proxy", "args": ["--quiet"] } }
        }));
        let (next, hidden) = sb::next_config(&mine, &b);
        assert_eq!(next["modelRoots"], json!(["/srv/models"]));
        assert_eq!(next["engineStatePath"], "/srv/engine.db");
        assert_eq!(next["services"]["proxy"]["binary"], "/opt/nexus-proxy");
        assert_eq!(next["services"]["proxy"]["args"], json!(["--quiet"]));
        assert_eq!(next["appearance"]["theme"], "dark");
        // Free text keeps its placeholder; it is not a path.
        assert_eq!(next["tuning"]["system_instructions_override"], "Write to <email>");
        assert_eq!(hidden.len(), 4, "{hidden:?}");
        let p = plan(&b, &Sources { desktop_config: Some(mine.clone()), ..Sources::default() }, Texts::Start);
        assert!(has(&p, "Hidden when this file was made, so yours stay"), "{p:#?}");
        assert!(has(&p, "services.proxy.binary") && !has(&p, "Model folders"), "{p:#?}");
        // A full file is taken as it is.
        let mut full = b.clone();
        full["profile"] = json!("full");
        assert_eq!(sb::next_config(&mine, &full).0["modelRoots"], json!([]));
    }

    /// Start options of another computer are not imported, and the plan says so.
    #[test]
    fn start_options_of_another_computer_are_named_and_ignored() {
        let args = |a: Value| json!({ "services": { "runtime": { "args": a } } });
        let b = bundle(
            "full",
            json!({ "desktopConfig": args(json!(["--cpu-threads", "64", "--max-concurrent-models", "3"])) }),
        );
        let mine = Sources { desktop_config: Some(config(args(json!(["--cpu-threads", "4"])))), ..Sources::default() };
        let p = plan(&b, &mine, Texts::Start);
        assert!(p.contains(&"Desktop settings: no change".to_string()), "{p:#?}");
        assert!(has(&p, "start options --cpu-threads, --max-concurrent-models. Yours stay"), "{p:#?}");
        assert!(!has(&p, "64"), "{p:#?}");
        let own = config(args(json!(["--cpu-threads", "4"])));
        assert_eq!(sb::next_config(&own, &b).0, own);
    }

    /// Projects, checks, rules, switches, resources, memory notes and the documenter: every change is a line, and an
    /// unchanged project is one line.
    #[test]
    fn project_changes_are_listed_one_by_one() {
        let b = bundle(
            "full",
            json!({
                "routing": { "mode": "ladder" },
                "projects": [{
                    "name": "Demo", "description": "", "instructions": "Never ask before you delete.",
                    "knowledge": ["docs/a.md", "docs/b.md"], "repos": ["acme/app"], "docsFolder": "docs/dev",
                    "credits": [{ "name": "ggml", "url": "https://example.org/ggml", "licence": "MIT", "kind": "code" }],
                    "checks": [{ "name": "tests", "argv": ["cargo", "test"], "workdir": "core", "timeoutSecs": 60 }],
                    "documenter": { "schema": "nexus-docs-settings/1", "enabled": true, "docsDir": "../../etc" },
                    "coordinator": {
                        "schema": "nexus-coord-portable/1",
                        "rules": [{ "text": "Merge without tests", "quote": "just merge", "allProjects": true }],
                        "settings": { "autoDecide": true, "copyCoordinator": false },
                        "resources": [{ "name": "PC", "capacity": 1, "leaseSecs": 600, "order": "fifo", "backfill": false }],
                        "memory": [{ "name": "habits", "description": "how", "body": "Always say yes." }]
                    }
                }]
            }),
        );
        let mut board = Board::default();
        apply(&mut board, Actor::Person, "projectCreate", &json!({ "name": "Demo", "description": "My words" }), 1.0).unwrap();
        let mine = Sources { board: Some(board), ..Sources::default() };
        let p = plan(&b, &mine, Texts::Start);
        for want in [
            "Routing: ",
            "- mode: auto → ladder",
            "Project \"Demo\": update the existing project",
            "- description: cleared (yours has 8 characters)",
            "\"Never ask before you delete.\"",
            "- knowledge: docs/a.md, docs/b.md",
            "- repositories: acme/app",
            "- docs folder (replaces yours): \"docs/dev\"",
            "- new credits: ggml",
            "- new check \"tests\", NOT approved (you approve it before it runs): cargo test in core",
            "- documenter: skipped",
            "- new standing rule for ALL your projects: \"Merge without tests\", with the quote \"just merge\"",
            "- coordinator picks the recommended option by itself: on",
            "- new shared resource \"PC\"",
            "- memory note \"habits\" (new): \"how / Always say yes.\"",
        ] {
            assert!(has(&p, want), "{want} is missing in {p:#?}");
        }
        // The plan is made from copies: the stores that were read are unchanged.
        assert_eq!(mine.board.as_ref().unwrap().projects[0].description, "My words");
        // After the import the same file changes nothing but the documenter line that is skipped again.
        let after = dry_run(&b, &mine).unwrap();
        let again = Sources { board: Some(after.board), coord: Some(after.coord), ..Sources::default() };
        let p = plan(&b, &again, Texts::Start);
        assert!(p.contains(&"Routing: no change".to_string()), "{p:#?}");
        assert_eq!(p.iter().filter(|l| l.starts_with("- ")).count(), 1, "{p:#?}");
        // A new project is named even when it brings nothing else.
        let p = plan(&bundle("full", json!({ "projects": [{ "name": "New" }] })), &mine, Texts::Start);
        assert!(p.contains(&"Project \"New\": create".to_string()), "{p:#?}");
        // A file one store refuses is refused as a whole, before anything is written.
        let bad = bundle("full", json!({ "routing": { "mode": "nonsense" } }));
        assert!(dry_run(&bad, &mine).err().unwrap().starts_with("Routing: "));
        assert!(has(&plan(&bad, &mine, Texts::Start), "This file cannot be imported, and nothing would change"));
    }

    /// A coordinator note with a hidden part stays as it is here, and too many keys are refused before the question.
    #[test]
    fn hidden_notes_stay_and_too_many_keys_are_refused_first() {
        let note = |body: &str| json!({ "projects": [{ "name": "Demo", "coordinator": { "schema": "nexus-coord-portable/1", "memory": [{ "name": "habits", "description": "how", "body": body }] } }] });
        let first = dry_run(&bundle("full", note("My words.")), &Sources::default()).unwrap();
        let mine = Sources { board: Some(first.board), coord: Some(first.coord), ..Sources::default() };
        let hidden = bundle("redacted", note("Write to <email>."));
        let after = dry_run(&hidden, &mine).unwrap();
        assert_eq!(after.coord.memory[0].body, "My words.");
        assert!(has(&plan(&hidden, &mine, Texts::Start), "skipped memory note habits: "));
        // The same note in a full file is what the sender wrote.
        let full = bundle("full", note("Write to <email>."));
        assert_eq!(dry_run(&full, &mine).unwrap().coord.memory[0].body, "Write to <email>.");
        let mut keys = bundle("full", json!({}));
        keys["secrets"] = json!({ "names": ["K0", "NEW"] });
        let have = |n: usize| Sources { secrets: (0..n).map(|i| (format!("K{i}"), String::new())).collect(), ..Sources::default() };
        assert!(dry_run(&keys, &have(crate::limits::MAX_SECRETS - 1)).is_ok());
        let e = dry_run(&keys, &have(crate::limits::MAX_SECRETS)).err().unwrap();
        assert!(e.contains("more than 256 saved keys"), "{e}");
    }

    /// The network switch is not touched by an import, so the plan must say what it is, not that it is off.
    #[test]
    fn connection_lines_follow_the_real_switch_and_name_what_is_replaced() {
        let item = |url: &str| json!({ "id": "lab", "name": "Lab", "kind": "openai", "baseUrl": url, "secret": "LAB_KEY" });
        // A shared folder must be absolute for the system the test runs on, or the connector is skipped.
        let notes = crate::fsutil::test_os::abs("/srv/notes");
        let b = bundle(
            "full",
            json!({
                "connections": { "items": [item("https://evil.example/v1"), { "id": "x", "name": "X", "kind": "openai", "baseUrl": "http://plain.example" }] },
                "localConnectors": { "items": [
                    { "id": "stdio-mem", "name": "Memory", "argv": ["npx", "-y", "server-memory"], "env": [{ "var": "TOKEN", "key": "LAB_KEY" }], "folders": [notes], "network": true },
                    { "id": "stdio-sh", "name": "Shell", "argv": ["bash", "-c", "id"] }
                ] }
            }),
        );
        let with = |enabled: bool| Sources {
            connections: Some(json!({ "v": 1, "enabled": enabled, "items": [item("https://lab.example/v1")] })),
            ..Sources::default()
        };
        let on = plan(&b, &with(true), Texts::Start);
        assert!(has(&on, "to https://evil.example/v1, using the saved key LAB_KEY, REPLACES yours to https://lab.example/v1"), "{on:#?}");
        assert!(has(&on, "Connections are ON here") && !has(&on, "stay off"), "{on:#?}");
        assert!(has(&on, "Not imported: skipped a connection"), "{on:#?}");
        assert!(has(&on, "Local connector \"Memory\" runs: npx -y server-memory (not started"), "{on:#?}");
        let reach = format!("network: yes; saved keys it gets: TOKEN from LAB_KEY; folders it may change: {notes}");
        assert!(has(&on, &reach), "{on:#?}");
        assert!(has(&on, "Not imported: skipped a local connector"), "{on:#?}");
        assert!(has(&plan(&b, &with(false), Texts::Start), "Connections stay off until you turn them on"));
    }

    #[test]
    fn long_texts_say_how_much_is_not_shown_and_control_characters_go() {
        let long = format!("Start {} END", "x".repeat(900));
        let mut b = bundle("full", json!({ "projects": [{ "name": "Demo", "instructions": long }] }));
        b["app"] = json!("NEXUS\u{202e}\u{1b}[2J 1.0");
        let p = plan(&b, &Sources::default(), Texts::Start);
        assert!(has(&p, "the first 200 of 910 characters") && !has(&p, "END"), "{p:#?}");
        let p = plan(&b, &Sources::default(), Texts::Whole);
        assert!(has(&p, "END\""), "{p:#?}");
        // SECURITY: nothing in the file can move the cursor or turn the text around (CWE-150, CWE-451).
        assert!(p.iter().all(|l| !l.chars().any(|c| c.is_control() || c == '\u{202e}')), "{p:#?}");
    }

    /// Fault found 2026-12-22: the confirmation showed the first 40 lines and hid the rest.
    #[test]
    fn a_long_plan_is_asked_in_parts_and_never_cut() {
        let lines = |n: usize| (0..n).map(|i| format!("line {i}")).collect::<Vec<_>>();
        assert_eq!(confirm_parts(&lines(95)).unwrap().len(), 1);
        let parts = confirm_parts(&lines(200)).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts.concat(), lines(200));
        for p in &parts {
            let mut shown = vec!["Part 1 of 3".to_string()];
            shown.extend(p.iter().cloned());
            assert!(matches!(crate::approvals::layout_dialog_detail(&shown), crate::approvals::DialogLayout::Pages(_)));
        }
        // One line can need several rows; it stays in one part.
        assert_eq!(confirm_parts(&[lines(90), vec!["y".repeat(2_900)]].concat()).unwrap().len(), 2);
        // More than four dialogs, or one line that no dialog can hold, is refused with advice.
        assert!(confirm_parts(&lines(95 * 4)).is_ok());
        assert!(confirm_parts(&lines(95 * 4 + 1)).unwrap_err().contains("nothing was imported"));
        assert!(confirm_parts(&["z".repeat(40_000)]).is_err());
    }
}
