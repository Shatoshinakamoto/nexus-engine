//! File: claude-rust/core/src/handoff_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the window calls of the project hand-off folder (plan row FQK-6), all actions of `develop.act`:
//!          `handoffPreview`, `handoffExport`, `handoffOpen` and `handoffApply`. The format lives in crate::handoff;
//!          this file asks the person, and keeps an opened folder in memory until it is applied.
//! Inputs:  window payloads (untrusted): ids, choices and a token. Never a path: folders come from the system dialog.
//! Outputs: `{ok, ...}` envelopes with fixed sentences, a new folder, the changed board and memory notes, and entries
//!          in the activity log.
//! Trust boundary: the window and the folder of another program on one side, the stores of this app on the other.
//! Security:
//!  - Only the person: a call with `as: "model"` is refused before anything else (NIST AC-6, CWE-862).
//!  - The window cannot name a folder (CWE-22, CWE-73). Writing a folder and applying one need a "yes" in a system
//!    pop-up with the counts. One question at a time (CWE-1021).
//!  - What was checked is what is applied: the content of the folder stays in memory, and the preview is made again
//!    before the pop-up and once more under the lock of the board (CWE-367).
//!  - Every record that differs needs a choice, and only ids and names of the preview are accepted (CWE-20).
//!  - Answers, failures and refused folders are written to the activity log in fixed words (NIST AU-2).
//!
//! Dependencies: crate::handoff, crate::develop, crate::coord, crate::approvals, crate::rng.

use std::collections::BTreeSet;

use super::*;
use crate::coord::{Coord, CoordStore};
use crate::describe::{quote, ApprovalRequest, FULL};
use crate::develop::{self, Actor, Board, R};
use crate::develop_import::Choices;
use crate::handoff::{self, Opened};

/// How long an opened folder can be applied.
const KEEP_MS: f64 = 10.0 * 60_000.0;
const CHANGED: &str = "The project changed since you opened the folder, so nothing was imported. Open the folder again.";

/// A folder that was opened and not applied yet.
pub(super) struct Pending {
    token: String,
    project: String,
    at: f64,
    opened: Opened,
    /// The preview that the window has.
    seen: Value,
}

impl Pending {
    /// @errors [`CHANGED`] when the import would do something else now than the preview says.
    fn still_the_same(&self, b: &Board, c: &Coord, names: &[String], now: f64) -> R<()> {
        match handoff::dry_run(b, c, &self.opened, &self.project, names, now) {
            Ok(v) if v == self.seen => Ok(()),
            _ => Err(CHANGED.into()),
        }
    }
}

fn refuse(error: impl Into<String>, code: &str) -> Value {
    json!({ "ok": false, "error": error.into(), "code": code })
}

fn cancelled(what: &str) -> Value {
    declined(Decision::Declined, what)
}

/// The `projectId` of a payload.
fn project_of(p: &Value) -> Result<String, Value> {
    let id = field(p, "projectId").and_then(Value::as_str).filter(|s| develop::is_id(s) && s.starts_with("pj_"));
    id.map(str::to_string).ok_or_else(|| refuse("Unknown project.", "E_BAD_REQUEST"))
}

/// Reads what the person picked.
/// @returns the choices for the records, and the names of the memory notes to save.
/// Security: an id or name that the preview does not have is refused (CWE-20), and so is a missing choice.
fn choices(p: &Value, seen: &Value) -> R<(Choices, BTreeSet<String>)> {
    const UNKNOWN: &str = "A choice names something that is not in this folder.";
    let offered = |list: &str, key: &str| -> BTreeSet<String> {
        let list = seen[list].as_array().into_iter().flatten().filter(|v| v.get("problem").is_none());
        list.filter_map(|v| v[key].as_str().map(str::to_string)).collect()
    };
    let picked = |key: &str, from: BTreeSet<String>| -> R<BTreeSet<String>> {
        match field(p, key) {
            None | Some(Value::Null) => Ok(BTreeSet::new()),
            Some(Value::Array(a)) => {
                a.iter().map(|v| from.get(v.as_str().unwrap_or_default()).cloned().ok_or(UNKNOWN.into())).collect()
            }
            _ => Err(UNKNOWN.into()),
        }
    };
    let memory = picked("memory", offered("memory", "name"))?;
    let mut out = Choices { delete: picked("deletions", offered("deletions", "id"))?, ..Choices::default() };
    let differs = offered("conflicts", "id");
    for (id, version) in field(p, "resolve").and_then(Value::as_object).into_iter().flatten() {
        if !differs.contains(id) {
            return Err(UNKNOWN.into());
        }
        match version.as_str() {
            Some("local") => out.local.insert(id.clone()),
            Some("incoming") => out.incoming.insert(id.clone()),
            _ => return Err("A version is \"local\" or \"incoming\".".into()),
        };
    }
    if out.local.len() + out.incoming.len() < differs.len() {
        return Err("Choose a version for every record that differs.".into());
    }
    Ok((out, memory))
}

/// "3 items, 1 checks, 0 notes" for the pop-up.
fn count_line([items, checks, notes]: [usize; 3]) -> String {
    format!("{items} items, {checks} checks, {notes} notes")
}

impl Bridge {
    fn coord_store_for_handoff(&self) -> CoordStore {
        CoordStore::new(self.deps.develop_dir.clone())
    }

    /// Runs one of the four actions.
    pub(super) async fn develop_handoff(&self, action: &str, actor: Actor, p: &Value) -> Result<Value, BridgeError> {
        // SECURITY: project data leaves and enters by the person's hand only, not even inside Bypass (NIST AC-6).
        if actor == Actor::Model {
            return Ok(refuse("Only the person can do that.", "E_BAD_REQUEST"));
        }
        if action == "handoffApply" {
            return self.handoff_apply(p).await;
        }
        let project = match project_of(p) {
            Ok(id) => id,
            Err(no) => return Ok(no),
        };
        match action {
            "handoffPreview" => self.handoff_preview(project).await,
            "handoffExport" => self.handoff_export(project).await,
            _ => self.handoff_open(project).await,
        }
    }

    /// Prepares the hand-off of a project in memory.
    async fn handoff_build(&self, project: String) -> Result<R<handoff::Bundle>, BridgeError> {
        let (board, coord) = (self.develop_store(), self.coord_store_for_handoff());
        blocking(move || {
            let build = || handoff::build(&board.load()?, &coord.load()?, &project, &handoff::local_names());
            Ok(build())
        })
        .await
    }

    /// `handoffPreview {projectId}`: the counts of an export. Writes nothing and asks nothing.
    async fn handoff_preview(&self, project: String) -> Result<Value, BridgeError> {
        Ok(match self.handoff_build(project).await? {
            Ok(bundle) => json!({ "ok": true, "value": bundle.summary() }),
            Err(e) => refuse(e, "E_BAD_REQUEST"),
        })
    }

    /// `handoffExport {projectId}`: folder dialog, pop-up, then one new folder in the picked one.
    /// @returns `{folder, files, redactions, private}`; `private` is false on a disk without access rights.
    async fn handoff_export(&self, project: String) -> Result<Value, BridgeError> {
        const NOTHING: &str = "Nothing was exported.";
        let Ok(_turn) = self.handoff.try_lock() else {
            return Ok(refuse("Answer the question that is still open first.", "E_BUSY"));
        };
        // Built once: the counts in the pop-up are those of the files that are written.
        let bundle = match self.handoff_build(project.clone()).await? {
            Ok(b) => b,
            Err(e) => return Ok(refuse(e, "E_BAD_REQUEST")),
        };
        // SECURITY: the person picks the place in a system dialog; the page never names a path (CWE-22, CWE-73).
        let Some(parent) = self.deps.approvals.dialog().pick_folder("Choose where to put the hand-off folder").await else {
            return Ok(cancelled(NOTHING));
        };
        let (place, slug) = (parent.clone(), bundle.slug.clone());
        let name = blocking(move || Ok(handoff::free_folder_name(&place, &slug))).await?;
        let folder = parent.join(&name).to_string_lossy().into_owned();
        let hidden: Vec<String> = bundle.redactions.iter().map(|(label, n)| format!("{n} {label}")).collect();
        let req = ApprovalRequest {
            action: "develop.handoffExport".into(),
            target: name.clone(),
            title: "Write this project as a folder?".into(),
            detail: vec![
                format!("New folder: {}", quote(&folder, FULL)),
                format!(
                    "Contents: {}, {} plans, {} memory notes, in {} files ({} bytes).",
                    count_line(bundle.records),
                    bundle.plans,
                    bundle.memory,
                    bundle.files.len(),
                    bundle.bytes()
                ),
                format!("Hidden: {}.", if hidden.is_empty() { "nothing".into() } else { hidden.join(", ") }),
                "NEXUS hides the shapes it knows. It cannot find every secret or name, so look at the folder before you share it."
                    .into(),
                "The files are not encrypted. Anyone who gets the folder can read them.".into(),
            ],
            body: json!({ "projectId": project, "folder": folder, "summary": bundle.summary() }),
            allow_label: Some("Write the folder".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, NOTHING));
        }
        let (files, redactions) = (bundle.files.len(), json!(bundle.redactions));
        let written = blocking(move || Ok(handoff::write(&parent, &name, &bundle))).await?;
        match written {
            Ok(private) => Ok(json!({
                "ok": true,
                "value": { "folder": folder, "files": files, "redactions": redactions, "private": private },
            })),
            Err(e) => {
                self.handoff_failed(&req.action, &req.target, &e, answer.digest).await;
                Ok(refuse(e, "E_IO"))
            }
        }
    }

    async fn handoff_failed(&self, action: &str, target: &str, why: &str, digest: String) {
        self.audit(NewAuditEntry {
            action: action.into(),
            target: target.into(),
            decision: "failed".into(),
            detail: why.into(),
            digest,
        })
        .await;
    }

    /// `handoffOpen {projectId}`: folder dialog, all checks, and a dry run. Changes nothing.
    /// @returns the preview of [`handoff::dry_run`] with a `token` for `handoffApply`.
    async fn handoff_open(&self, project: String) -> Result<Value, BridgeError> {
        let Ok(mut pending) = self.handoff.try_lock() else {
            return Ok(refuse("Answer the question that is still open first.", "E_BUSY"));
        };
        let (board, id) = (self.develop_store(), project.clone());
        let known = blocking(move || Ok(board.load().map(|b| b.projects.iter().any(|p| p.id == id)))).await?;
        match known {
            Ok(true) => {}
            Ok(false) => return Ok(refuse("No such project.", "E_BAD_REQUEST")),
            Err(e) => return Ok(refuse(e, "E_BAD_REQUEST")),
        }
        let Some(folder) = self.deps.approvals.dialog().pick_folder("Choose a hand-off folder").await else {
            return Ok(cancelled("Nothing was opened."));
        };
        let token = crate::rng::random_hex(16).map_err(|_| BridgeError::internal())?;
        let (board, coord, id) = (self.develop_store(), self.coord_store_for_handoff(), project.clone());
        let looked = blocking(move || {
            let look = || {
                let opened = handoff::read(&folder)?;
                let (b, c) = (board.load()?, coord.load()?);
                let seen = handoff::dry_run(&b, &c, &opened, &id, &handoff::local_names(), develop::now_ms())?;
                Ok((opened, seen))
            };
            Ok(look())
        })
        .await?;
        let (opened, seen) = match looked {
            Ok(v) => v,
            Err(e) => {
                let e: String = e;
                self.handoff_failed("develop.handoffOpen", &project, &e, NO_DIGEST.into()).await;
                return Ok(refuse(e, "E_BAD_REQUEST"));
            }
        };
        let mut value = seen.clone();
        value["token"] = json!(token);
        // One folder at a time: the one before is forgotten.
        *pending = Some(Arc::new(Pending { token, project, at: (self.deps.now)(), opened, seen }));
        Ok(json!({ "ok": true, "value": value }))
    }

    /// `handoffApply {token, resolve, deletions, memory}`: applies the opened folder after a pop-up with the counts.
    ///
    /// The board is written first and in one piece. Memory notes and suggested rules lie in a second file; when that
    /// one cannot be written, the answer says that the board was changed (code `E_IO`, with the `value`).
    /// @returns `{added, updated, deleted, kept, memory, suggestions, doneToReview, approvalsCleared}`.
    async fn handoff_apply(&self, p: &Value) -> Result<Value, BridgeError> {
        let Ok(mut pending) = self.handoff.try_lock() else {
            return Ok(refuse("Answer the question that is still open first.", "E_BUSY"));
        };
        let age = pending.as_ref().map_or(f64::MAX, |o| (self.deps.now)() - o.at);
        if !(0.0..=KEEP_MS).contains(&age) {
            *pending = None;
        }
        let token = field(p, "token").and_then(Value::as_str).unwrap_or_default();
        let Some(open) = pending.clone().filter(|o| o.token == token) else {
            return Ok(refuse("This folder is no longer open. Open it again.", "E_NOT_FOUND"));
        };
        let (picks, memory) = match choices(p, &open.seen) {
            Ok(v) => v,
            Err(e) => return Ok(refuse(e, "E_BAD_REQUEST")),
        };

        // A trial on copies gives the counts for the pop-up, and shows errors before the person is asked.
        let (board, coord) = (self.develop_store(), self.coord_store_for_handoff());
        let (o, picked, notes) = (Arc::clone(&open), picks.clone(), memory.clone());
        let trial = blocking(move || {
            let run = || {
                let (mut b, mut c) = (board.load()?, coord.load()?);
                let (names, now) = (handoff::local_names(), develop::now_ms());
                o.still_the_same(&b, &c, &names, now)?;
                let counts = handoff::apply_memory(&mut c, &b, &o.opened, &o.project, &notes, &names, now)?;
                Ok((handoff::apply_board(&mut b, &o.opened, &o.project, &picked, &names, now)?, counts))
            };
            Ok(run())
        })
        .await?;
        let (report, (saved, suggested)) = match trial {
            Ok(v) => v,
            Err(e) => {
                let e: String = e;
                if e == CHANGED {
                    *pending = None;
                    return Ok(refuse(e, "E_NOT_FOUND"));
                }
                return Ok(refuse(e, "E_BAD_REQUEST"));
            }
        };
        let req = ApprovalRequest {
            action: "develop.handoffApply".into(),
            target: open.project.clone(),
            title: "Import this folder into the project?".into(),
            detail: vec![
                format!("Folder: {}", quote(&open.opened.name, FULL)),
                format!("New: {}.", count_line(report.added)),
                format!("Replaced by the version of the folder: {}.", count_line(report.updated)),
                format!("Kept as they are here: {} that differ. Deleted here: {}.", report.kept, report.deleted),
                format!("New memory notes: {saved}. Suggested rules, which you can accept later: {suggested}."),
                format!(
                    "{} finished items go back to review. {} checks lose their approval, because the command changed.",
                    report.done_to_review, report.approvals_cleared
                ),
                "Commands from this folder do not run before you approve them, also while Bypass is on.".into(),
            ],
            body: json!({
                "projectId": open.project, "resolve": { "local": picks.local, "incoming": picks.incoming },
                "deletions": picks.delete, "memory": memory,
                "preview": crate::audit::sha256_hex_bytes(open.seen.to_string().as_bytes()),
            }),
            allow_label: Some("Import".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            // The folder stays open, so the person can change a choice and try again.
            return Ok(declined(answer.decision, "Nothing was imported."));
        }

        let (board, coord, o) = (self.develop_store(), self.coord_store_for_handoff(), Arc::clone(&open));
        let done = blocking(move || {
            let names = handoff::local_names();
            // SECURITY: all or nothing under the lock of the board, and only what the person has seen (CWE-367).
            let first = board.update(|b, now| {
                o.still_the_same(b, &coord.load()?, &names, now)?;
                let report = handoff::apply_board(b, &o.opened, &o.project, &picks, &names, now)?;
                Ok((report, b.clone()))
            });
            let ((report, b), rev) = match first {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            let second = if saved + suggested == 0 {
                Ok((0, 0))
            } else {
                let save = |c: &mut Coord, now| handoff::apply_memory(c, &b, &o.opened, &o.project, &memory, &names, now);
                coord.update(save).map(|(counts, _)| counts)
            };
            Ok(Ok((report, rev, second)))
        })
        .await?;
        *pending = None;
        let (report, rev, second) = match done {
            Ok(v) => v,
            Err(e) => {
                self.handoff_failed(&req.action, &req.target, &e, answer.digest).await;
                let code = if e == CHANGED { "E_NOT_FOUND" } else { "E_IO" };
                return Ok(refuse(e, code));
            }
        };
        let (saved, suggested) = *second.as_ref().unwrap_or(&(0, 0));
        let counts = |[items, checks, notes]: [usize; 3]| json!({ "items": items, "checks": checks, "notes": notes });
        let value = json!({
            "added": counts(report.added), "updated": counts(report.updated), "deleted": report.deleted,
            "kept": report.kept, "memory": saved, "suggestions": suggested,
            "doneToReview": report.done_to_review, "approvalsCleared": report.approvals_cleared,
        });
        if let Err(e) = second {
            let e = format!("The items, checks and notes were imported. The memory notes and rules were not: {e}");
            self.handoff_failed(&req.action, &req.target, &e, answer.digest).await;
            return Ok(json!({ "ok": false, "error": e, "code": "E_IO", "value": value, "rev": rev }));
        }
        Ok(json!({ "ok": true, "value": value, "rev": rev }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{setup, Setup};
    use super::*;
    use std::path::Path;

    /// `develop.act` as the window calls it.
    async fn act(s: &Setup, action: &str, payload: Value) -> Value {
        s.ok("develop.act", json!({ "action": action, "payload": payload })).await
    }

    fn code(v: &Value) -> &str {
        v["code"].as_str().unwrap_or("")
    }

    fn id(v: &Value) -> String {
        v["value"]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string()
    }

    /// A project with an item, a check, a note and a memory note.
    async fn with_project(tag: &str) -> (Setup, String) {
        let s = setup(tag, vec![]);
        let project = id(&act(&s, "projectCreate", json!({"name": "Demo"})).await);
        act(&s, "itemAdd", json!({"projectId": project, "kind": "todo", "title": "Item", "detail": "Text"})).await;
        act(&s, "checkAdd", json!({"projectId": project, "name": "tests", "argv": ["cargo", "test"]})).await;
        act(&s, "noteAdd", json!({"projectId": project, "kind": "research", "title": "Note", "body": "Body"})).await;
        let note = json!({"projectId": project, "name": "build", "description": "d", "body": "Use make."});
        s.bridge.coord_store_for_handoff().act(&crate::coord::Who::Person, "memoryWrite", &note).unwrap();
        (s, project)
    }

    /// Makes the folder dialog answer with `folder`.
    fn picks(s: &Setup, folder: Option<&Path>) {
        *s.dialog.picks.lock().unwrap() = folder.map(|f| vec![f.to_path_buf()]);
    }

    fn board(s: &Setup) -> Board {
        s.bridge.develop_store().load().unwrap()
    }

    /// Exports the project into the test folder and returns the new folder.
    async fn exported(s: &Setup, project: &str) -> PathBuf {
        picks(s, Some(&s.dir));
        s.answers(Some(true));
        let v = act(s, "handoffExport", json!({"projectId": project})).await;
        assert_eq!(v["ok"], true, "{v}");
        PathBuf::from(v["value"]["folder"].as_str().unwrap())
    }

    /// Changes board.json in the folder the way another program would, with a new manifest.
    fn edit(folder: &Path, change: impl FnOnce(&mut Value)) {
        let read = |name: &str| -> Value { serde_json::from_slice(&std::fs::read(folder.join(name)).unwrap()).unwrap() };
        let (mut b, mut m) = (read("board.json"), read("manifest.json"));
        change(&mut b);
        let text = b.to_string();
        for e in m["files"].as_array_mut().unwrap().iter_mut().filter(|e| e["path"] == "board.json") {
            e["bytes"] = json!(text.len());
            e["sha256"] = json!(crate::audit::sha256_hex_bytes(text.as_bytes()));
        }
        std::fs::write(folder.join("board.json"), text).unwrap();
        std::fs::write(folder.join("manifest.json"), m.to_string()).unwrap();
    }

    /// A folder that differs in one item, adds one, and deletes the note.
    async fn changed_folder(s: &Setup, project: &str) -> PathBuf {
        let folder = exported(s, project).await;
        edit(&folder, |b| {
            b["items"][0]["title"] = json!("Item from the file");
            let mut more = b["items"][0].clone();
            more["id"] = json!("it_00000000000000ff");
            b["items"].as_array_mut().unwrap().push(more);
            let gone = b["notes"].as_array_mut().unwrap().pop().unwrap();
            b["tombstones"] = json!([{"id": gone["id"], "kind": "note", "rev": 9}]);
        });
        picks(s, Some(&folder));
        folder
    }

    #[tokio::test]
    async fn only_the_person_can_use_the_folder_calls() {
        let (s, project) = with_project("handoff-model").await;
        picks(&s, Some(&s.dir));
        s.answers(Some(true));
        let before = board(&s);
        for action in ["handoffPreview", "handoffExport", "handoffOpen", "handoffApply"] {
            let p = json!({"projectId": project, "token": "x"});
            let v = s.ok("develop.act", json!({ "action": action, "payload": p, "as": "model" })).await;
            assert_eq!((code(&v), &v["error"]), ("E_BAD_REQUEST", &json!("Only the person can do that.")), "{action}");
        }
        assert_eq!((s.asked(), board(&s) == before), (0, true));
        assert!(!s.dir.join("demo.nexus-handoff").exists());
    }

    #[tokio::test]
    async fn preview_and_export_show_the_same_counts() {
        let (s, project) = with_project("handoff-export").await;
        let seen = act(&s, "handoffPreview", json!({"projectId": project})).await["value"].clone();
        assert_eq!((&seen["items"], &seen["checks"], &seen["notes"], &seen["memory"]), (&json!(1), &json!(1), &json!(1), &json!(1)));
        assert_eq!(s.asked(), 0, "a preview asks nothing");
        for p in [json!({}), json!({"projectId": 1}), json!({"projectId": "pj_../x"}), json!({"projectId": "pj_00000000000000ff"})] {
            for action in ["handoffPreview", "handoffExport", "handoffOpen"] {
                assert_eq!(code(&act(&s, action, p.clone()).await), "E_BAD_REQUEST", "{action} {p}");
            }
        }
        // Cancelled in the folder dialog, then in the pop-up: nothing is written.
        for (folder, asked) in [(None, 0), (Some(s.dir.as_path()), 1)] {
            picks(&s, folder);
            let v = act(&s, "handoffExport", json!({"projectId": project})).await;
            assert_eq!((code(&v), &v["declined"], s.asked()), ("E_DECLINED", &json!(true), asked));
        }
        assert!(!s.dir.join("demo.nexus-handoff").exists());

        let folder = exported(&s, &project).await;
        assert_eq!(folder, s.dir.join("demo.nexus-handoff"));
        let text = s.dialog.asked.lock().unwrap().last().unwrap().detail.clone();
        let line = format!("1 items, 1 checks, 1 notes, 1 plans, 1 memory notes, in {} files ({} bytes)", seen["files"], seen["bytes"]);
        assert!(text.contains(&line) && text.contains("demo.nexus-handoff"), "{text}");
        assert_eq!(exported(&s, &project).await, s.dir.join("demo-2.nexus-handoff"));
        let last = s.audit.list(1).await.unwrap().remove(0);
        assert_eq!((last.action.as_str(), last.target.as_str()), ("develop.handoffExport", "demo-2.nexus-handoff"));
        // The place is gone when the answer comes.
        let place = s.dir.join("stick");
        std::fs::create_dir(&place).unwrap();
        picks(&s, Some(&place));
        *s.dialog.meanwhile.lock().unwrap() = Some(Box::new(move || std::fs::remove_dir(place).unwrap()));
        let v = act(&s, "handoffExport", json!({"projectId": project})).await;
        assert_eq!((code(&v), s.audit.list(1).await.unwrap()[0].decision.as_str()), ("E_IO", "failed"), "{v}");
    }

    #[tokio::test]
    async fn a_folder_is_opened_and_applied_with_the_choices_of_the_person() {
        let (s, project) = with_project("handoff-apply").await;
        changed_folder(&s, &project).await;
        let before = board(&s);
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        assert!(board(&s) == before, "opening changes nothing");
        let (item, note) = (before.items[0].id.clone(), before.notes[0].id.clone());
        assert_eq!(v["folderName"], "demo.nexus-handoff");
        assert_eq!((&v["added"], &v["same"]), (&json!({"items": 1, "checks": 0, "notes": 0}), &json!(1)));
        assert_eq!(v["conflicts"], json!([{"id": item, "kind": "item", "title": "Item", "local": {"title": "Item"},
                                          "incoming": {"title": "Item from the file"}}]));
        assert_eq!(v["deletions"], json!([{"id": note, "kind": "note", "title": "Note", "rev": 1}]));
        assert_eq!((&v["memory"], &v["rules"]), (&json!([]), &json!([])));
        assert!(v["texts"].to_string().contains("Item from the file"), "{v}");

        let token = v["token"].as_str().unwrap().to_string();
        let asked = s.asked();
        let both = json!({ item.as_str(): "incoming" });
        // A missing choice, a wrong choice, something that is not in the folder, another token.
        for (payload, want) in [
            (json!({ "token": token }), "E_BAD_REQUEST"),
            (json!({ "token": token, "resolve": { item.as_str(): "mine" } }), "E_BAD_REQUEST"),
            (json!({ "token": token, "resolve": { item.as_str(): "local", "it_00000000000000ff": "incoming" } }), "E_BAD_REQUEST"),
            (json!({ "token": token, "resolve": both, "deletions": [item] }), "E_BAD_REQUEST"),
            (json!({ "token": token, "resolve": both, "memory": ["build"] }), "E_BAD_REQUEST"),
            (json!({ "token": token, "resolve": both, "memory": "build" }), "E_BAD_REQUEST"),
            (json!({ "token": "0".repeat(32), "resolve": both }), "E_NOT_FOUND"),
            (json!({ "resolve": both }), "E_NOT_FOUND"),
        ] {
            let r = act(&s, "handoffApply", payload.clone()).await;
            assert_eq!(code(&r), want, "{payload}: {r}");
        }
        assert_eq!((s.asked(), board(&s) == before), (asked, true));
        // A no keeps the folder open.
        let payload = json!({ "token": token, "resolve": both, "deletions": [note] });
        s.answers(Some(false));
        assert_eq!(code(&act(&s, "handoffApply", payload.clone()).await), "E_DECLINED");
        assert!(board(&s) == before);
        // The folder on disk changes now. What was checked is what is applied.
        edit(&s.dir.join("demo.nexus-handoff"), |b| b["items"][0]["title"] = json!("Swapped"));
        s.answers(Some(true));
        let r = act(&s, "handoffApply", payload.clone()).await;
        assert_eq!(r["value"], json!({
            "added": {"items": 1, "checks": 0, "notes": 0}, "updated": {"items": 1, "checks": 0, "notes": 0},
            "deleted": 1, "kept": 0, "memory": 0, "suggestions": 0, "doneToReview": 0, "approvalsCleared": 0,
        }), "{r}");
        let text = s.dialog.asked.lock().unwrap().last().unwrap().detail.clone();
        assert!(text.contains("New: 1 items, 0 checks, 0 notes.") && text.contains("Deleted here: 1."), "{text}");
        let after = board(&s);
        assert_eq!((after.items[0].title.as_str(), after.items.len(), after.notes.len()), ("Item from the file", 2, 0));
        assert_eq!(r["rev"], json!(after.rev));
        // The token works once.
        assert_eq!(code(&act(&s, "handoffApply", payload).await), "E_NOT_FOUND");
    }

    #[tokio::test]
    async fn a_folder_that_is_old_or_does_not_fit_any_more_is_not_applied() {
        let (s, project) = with_project("handoff-stale").await;
        changed_folder(&s, &project).await;
        let item = board(&s).items[0].id.clone();
        let open = || async {
            let v = act(&s, "handoffOpen", json!({"projectId": project})).await;
            json!({ "token": v["value"]["token"], "resolve": { item.as_str(): "local" } })
        };
        let rename = |title: &str| {
            let (store, p) = (s.bridge.develop_store(), json!({ "id": item, "title": title }));
            move || {
                store.act(Actor::Person, "itemUpdate", &p).unwrap();
            }
        };
        let payload = open().await;
        *s.clock.lock().unwrap() += KEEP_MS + 1.0;
        assert_eq!(code(&act(&s, "handoffApply", payload).await), "E_NOT_FOUND");
        // A second folder takes the place of the first.
        let (first, _) = (open().await, open().await);
        assert_eq!(code(&act(&s, "handoffApply", first).await), "E_NOT_FOUND");
        // An edit before the call, then one while the question is open.
        let payload = open().await;
        rename("Edited")();
        let asked = s.asked();
        let v = act(&s, "handoffApply", payload).await;
        assert_eq!((code(&v), &v["error"], s.asked()), ("E_NOT_FOUND", &json!(CHANGED), asked));
        let payload = open().await;
        *s.dialog.meanwhile.lock().unwrap() = Some(Box::new(rename("Edited again")));
        let v = act(&s, "handoffApply", payload).await;
        assert_eq!((code(&v), &v["error"], s.asked()), ("E_NOT_FOUND", &json!(CHANGED), asked + 1));
        let after = board(&s);
        assert_eq!((after.items.len(), after.items[0].title.as_str()), (1, "Edited again"));
        // An edit that has nothing to do with the folder does not matter.
        let payload = open().await;
        act(&s, "projectCreate", json!({"name": "Another"})).await;
        assert_eq!(act(&s, "handoffApply", payload).await["ok"], true);
    }

    #[tokio::test]
    async fn refused_folders_are_logged_and_one_question_is_open_at_a_time() {
        let (s, project) = with_project("handoff-refused").await;
        picks(&s, None);
        assert_eq!(code(&act(&s, "handoffOpen", json!({"projectId": project})).await), "E_DECLINED");
        picks(&s, Some(&s.dir));
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await;
        assert_eq!(code(&v), "E_BAD_REQUEST");
        let e = s.audit.list(1).await.unwrap().remove(0);
        assert_eq!((e.action.as_str(), e.decision.as_str(), json!(e.detail)), ("develop.handoffOpen", "failed", v["error"].clone()));
        let _turn = s.bridge.handoff.try_lock().unwrap();
        for (action, p) in [("handoffExport", json!({"projectId": project})), ("handoffOpen", json!({"projectId": project})), ("handoffApply", json!({}))] {
            assert_eq!(code(&act(&s, action, p).await), "E_BUSY", "{action}");
        }
        assert_eq!(act(&s, "handoffPreview", json!({"projectId": project})).await["ok"], true);
    }

    /// A yes to a deletion is for the record as the person saw it, whatever revision the file claims.
    #[tokio::test]
    async fn an_edit_after_opening_stops_a_deletion() {
        let (s, project) = with_project("handoff-delete").await;
        changed_folder(&s, &project).await;
        let (item, note) = (board(&s).items[0].id.clone(), board(&s).notes[0].id.clone());
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        act(&s, "noteUpdate", json!({"id": note, "body": "Hours of new work"})).await;
        let payload = json!({"token": v["token"], "resolve": {item.as_str(): "local"}, "deletions": [note]});
        assert_eq!(act(&s, "handoffApply", payload).await["error"], CHANGED);
        assert_eq!(board(&s).notes[0].body, "Hours of new work");
    }

    /// The pop-up says that no command of the folder runs without a yes. That must also hold while Bypass is open.
    #[tokio::test]
    async fn bypass_does_not_approve_an_imported_command() {
        let (s, project) = with_project("handoff-bypass").await;
        let folder = exported(&s, &project).await;
        edit(&folder, |b| {
            b["checks"] = json!([{"id": "ck_00000000000000ff", "name": "x", "argv": ["cargo", "run"], "source": "model"}]);
        });
        picks(&s, Some(&folder));
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        assert_eq!(act(&s, "handoffApply", json!({"token": v["token"]})).await["ok"], true);
        assert_eq!(act(&s, "bypassSet", json!({"projectId": project, "minutes": 15})).await["ok"], true);
        let approve = |id: String| json!({"action": "checkApprove", "payload": {"id": id}, "as": "model"});
        let r = s.ok("develop.act", approve("ck_00000000000000ff".into())).await;
        assert!(r["error"].as_str().is_some_and(|e| e.contains("imported file")), "{r}");
        assert_eq!(board(&s).checks[1].approved_digest, None);
        // The person's own check still can be approved, and the person can approve the imported one.
        assert_eq!(s.ok("develop.act", approve(board(&s).checks[0].id.clone())).await["ok"], true);
        assert_eq!(act(&s, "checkApprove", json!({"id": "ck_00000000000000ff"})).await["ok"], true);
    }

    /// Memory notes and rules lie in a second file. When that one fails, the answer says what was imported.
    #[tokio::test]
    async fn memory_is_saved_after_the_board_and_a_failure_is_reported() {
        let (s, project) = with_project("handoff-memory").await;
        let folder = exported(&s, &project).await;
        edit(&folder, |b| b["items"][0]["id"] = json!("it_00000000000000ff"));
        // Without the note here, the one in the folder is new.
        let coord = s.bridge.coord_store_for_handoff();
        let forget = json!({"projectId": project, "name": "build"});
        coord.act(&crate::coord::Who::Person, "memoryRemove", &forget).unwrap();
        picks(&s, Some(&folder));
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        assert_eq!(v["memory"], json!([{"name": "imp-build", "description": "d"}]));
        let payload = json!({"token": v["token"], "memory": ["imp-build"]});
        // Another program fills the name while the question is open: the offer changes, nothing is imported.
        let taken = json!({"projectId": project, "name": "imp-build", "description": "d", "body": "mine"});
        *s.dialog.meanwhile.lock().unwrap() = Some(Box::new(move || {
            coord.act(&crate::coord::Who::Person, "memoryWrite", &taken).unwrap();
        }));
        assert_eq!(act(&s, "handoffApply", payload).await["error"], CHANGED);
        assert_eq!(board(&s).items.len(), 1);

        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        let payload = json!({"token": v["token"], "memory": ["imp-build-2"]});
        // The lock file of the second store is held by somebody, so only the board can be written.
        let lock = s.bridge.deps.develop_dir.join("coord.lock");
        std::fs::write(&lock, "x").unwrap();
        let v = act(&s, "handoffApply", payload).await;
        assert_eq!((code(&v), &v["value"]["added"]["items"], &v["value"]["memory"]), ("E_IO", &json!(1), &json!(0)), "{v}");
        assert!(v["error"].as_str().unwrap().starts_with("The items, checks and notes were imported."), "{v}");
        assert_eq!((board(&s).items.len(), s.audit.list(1).await.unwrap()[0].decision.as_str()), (2, "failed"));
        std::fs::remove_file(&lock).unwrap();
        // Opening the same folder again offers the rest.
        let v = act(&s, "handoffOpen", json!({"projectId": project})).await["value"].clone();
        assert_eq!((&v["added"]["items"], &v["memory"][0]["name"]), (&json!(0), &json!("imp-build-2")));
        let v = act(&s, "handoffApply", json!({"token": v["token"], "memory": ["imp-build-2"]})).await;
        assert_eq!((&v["ok"], &v["value"]["memory"]), (&json!(true), &json!(1)), "{v}");
        let bodies: Vec<String> = s.bridge.coord_store_for_handoff().load().unwrap().memory.into_iter().map(|d| d.body).collect();
        assert_eq!(bodies, ["mine", "Use make."]);
    }
}
