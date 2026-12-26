//! File: claude-rust/core/src/ide_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the window calls of "Choose your IDE" (plan rows FQK-3 and FQK-4): `ide.get`, `ide.select`,
//!          `ide.setShowOther`, `ide.pickPath` and `ide.open`. The rules live in crate::ide_choice and
//!          crate::ide_program; this file asks the person and keeps the records.
//! Inputs:  window payloads (untrusted): the id of a tile, one switch, one word. Never a path, a link or an argument.
//! Outputs: `{ok, ...}` envelopes with fixed sentences, and entries in the activity log.
//! Security controls:
//!  - Only the person: a call that says it comes from a model is refused before anything else (NIST SP 800-53 AC-3,
//!    AC-6; CWE-862). No board action, coordinator action or MCP tool reaches these handlers.
//!  - Every change, and the first start of a program, needs a "yes" in a system pop-up that shows the whole path.
//!  - The allowed program is checked again after the pop-up and must still be the same file (CWE-367).
//!  - Three changes and three starts per minute, and one question at a time, so nothing can flood the person with
//!    pop-ups (CWE-799).
//!  - Every answer, start and failed start is written to the activity log in fixed words (NIST SP 800-53 AU-2, AU-3).
//! Dependencies: crate::ide_choice, crate::ide_program, crate::external_ide, crate::approvals.
//! Origin: our own code.

use std::path::Path;

use super::*;
use crate::describe::{quote, ApprovalRequest, FULL};
use crate::external_ide::{self, PerMinute};
use crate::ide_choice::{self, Approved, Stored, KAIROS, NEXUS_P2P_IDE};
use crate::ide_program::{self, Problem};

/// The two limits, kept while the app runs. The lock around them also makes sure that only one question is open.
#[derive(Default)]
pub(super) struct IdeTurns {
    changes: PerMinute,
    starts: PerMinute,
}

/// What one press on Open led to.
enum Step {
    /// This file is not allowed yet: ask the person.
    Ask(Approved),
    /// Started. The value is what [`ide_program::ended_quickly`] saw.
    Started(Option<Option<i32>>),
    /// Nothing was started, for this reason.
    Refused(&'static str),
}

const CHANGED: &str = "The program changed while you were asked, so nothing was started. Press Open again.";

fn refuse(error: &str, code: &str) -> Value {
    json!({ "ok": false, "error": error, "code": code })
}

/// Refuses every call that does not come from the person.
fn person_only(p: &Value) -> Result<(), Value> {
    match field(p, "as").map(Value::as_str) {
        None | Some(Some("person")) => Ok(()),
        _ => Err(refuse("Only you can choose or open an IDE.", "E_BAD_REQUEST")),
    }
}

/// Checks the program of our own IDE and starts it when the person has allowed exactly this file.
/// @param granted the program the person has just allowed, if a pop-up was shown.
/// Security: the file that was checked and hashed stays open until the start call has returned (CWE-367).
fn check_and_start(dir: &Path, home: &Path, granted: Option<Approved>) -> Step {
    let mut stored = ide_choice::load(dir, external_ide::tile_allowed()).stored;
    if stored.chosen != NEXUS_P2P_IDE {
        return Step::Refused("NEXUS can only open its own IDE. Choose it first.");
    }
    let usual = ide_choice::usual_place(home);
    let found = ide_choice::check_program(&stored, usual, home).and_then(|c| c.sha256().map(|sha| (c, sha)));
    let (program, sha256) = match found {
        Ok(v) => v,
        // SECURITY: after a "yes" every difference counts as a change, also a file that is gone now.
        Err(_) if granted.is_some() => return Step::Refused(CHANGED),
        Err(problem) => return Step::Refused(problem.text()),
    };
    let now = Approved { path: program.path().to_string_lossy().into_owned(), sha256 };
    match granted {
        Some(yes) if yes != now => return Step::Refused(CHANGED),
        Some(yes) => {
            stored.approved = Some(yes);
            if let Err(e) = ide_choice::save(dir, &stored) {
                return Step::Refused(e);
            }
        }
        None if !ide_choice::is_approved(&stored, &now.path, &now.sha256) => return Step::Ask(now),
        None => {}
    }
    let started = ide_program::start_env(home).and_then(|env| ide_program::start(&program, &env, home));
    match started {
        Ok(child) => Step::Started(ide_program::ended_quickly(child, ide_program::QUICK_END)),
        Err(_) => Step::Refused("Your system did not start the program."),
    }
}

impl Bridge {
    /// The app data folder: the choice file lies beside the `develop` folder, not in it.
    fn ide_dir(&self) -> PathBuf {
        self.deps.develop_dir.parent().unwrap_or(&self.deps.develop_dir).to_path_buf()
    }

    async fn ide_status(&self) -> Result<Value, BridgeError> {
        let (dir, home) = (self.ide_dir(), self.deps.home.clone());
        blocking(move || {
            let others = external_ide::tile_allowed();
            let choice = ide_choice::load(&dir, others);
            let usual = ide_choice::usual_place(&home);
            Ok(ide_choice::status(&choice, usual, &home, others, ide_program::has_admin_rights()))
        })
        .await
    }

    /// `ide.get {}`: the tiles. Looks at files only and starts nothing. "Check again" calls it too.
    pub(super) async fn ide_get(&self) -> Result<Value, BridgeError> {
        Ok(json!({ "ok": true, "status": self.ide_status().await? }))
    }

    /// Takes the turn for one question and counts it.
    /// @returns the turn (held until the question is answered), or the refusal for the window.
    fn ide_turn(&self, which: fn(&mut IdeTurns) -> &mut PerMinute) -> Result<tokio::sync::MutexGuard<'_, IdeTurns>, Value> {
        let Ok(mut turn) = self.ide_turns.try_lock() else {
            return Err(refuse("Answer the question that is still open first.", "E_BUSY"));
        };
        if !which(&mut turn).take((self.deps.now)()) {
            return Err(refuse("That was three times within a minute. Wait a moment and try again.", "E_BUSY"));
        }
        Ok(turn)
    }

    /// Asks the person and then changes the stored choice.
    /// @param edit the change; it gets the file as it is after the answer, so it never brings back older values.
    async fn ide_change(
        &self,
        req: ApprovalRequest,
        edit: impl FnOnce(&mut Stored) + Send + 'static,
    ) -> Result<Value, BridgeError> {
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was changed."));
        }
        let dir = self.ide_dir();
        let saved = blocking(move || {
            let mut stored = ide_choice::load(&dir, external_ide::tile_allowed()).stored;
            edit(&mut stored);
            Ok(ide_choice::save(&dir, &stored))
        })
        .await?;
        if let Err(e) = saved {
            self.audit(NewAuditEntry {
                action: req.action,
                target: req.target,
                decision: "failed".into(),
                detail: "The choice file could not be written".into(),
                digest: answer.digest,
            })
            .await;
            return Ok(refuse(e, "E_INTERNAL"));
        }
        self.ide_get().await
    }

    /// `ide.select {id}`: chooses an IDE after a pop-up. Choosing the IDE that is already chosen changes nothing.
    pub(super) async fn ide_select(&self, p: &Value) -> Result<Value, BridgeError> {
        if let Err(no) = person_only(p) {
            return Ok(no);
        }
        // SECURITY: an allow-list of two ids; the window's text goes nowhere else (CWE-20).
        let id = match field(p, "id").and_then(Value::as_str) {
            Some(NEXUS_P2P_IDE) => NEXUS_P2P_IDE,
            Some(KAIROS) => KAIROS,
            _ => return Ok(refuse("NEXUS does not know this IDE.", "E_BAD_REQUEST")),
        };
        let status = self.ide_status().await?;
        let tile = status["tiles"].as_array().into_iter().flatten().find(|t| t["id"] == id);
        match tile {
            Some(t) if t["chosen"] == true => return Ok(json!({ "ok": true, "status": status })),
            Some(t) if t["canChoose"] == true => {}
            _ => return Ok(refuse("This IDE cannot be chosen here.", "E_BAD_REQUEST")),
        }
        let _turn = match self.ide_turn(|t| &mut t.changes) {
            Ok(turn) => turn,
            Err(no) => return Ok(no),
        };
        let (title, detail) = if id == KAIROS {
            (
                "Use Kairos as your IDE?",
                vec![
                    "Licence: AGPL-3.0-only. Its author calls it an alpha version.".to_string(),
                    "Kairos is a separate program by haelyra. It is not part of NEXUS, and NEXUS does not control what it does."
                        .to_string(),
                    "NEXUS cannot open Kairos yet. Your project data stays in NEXUS.".to_string(),
                ],
            )
        } else {
            (
                "Use NEXUS P2P IDE as your IDE?",
                vec!["Licence: Apache-2.0. Made by this project.".to_string(), "Your project data stays in NEXUS.".to_string()],
            )
        };
        let req = ApprovalRequest {
            action: "ide.select".into(),
            target: id.into(),
            title: title.into(),
            detail,
            body: json!({ "id": id }),
            allow_label: Some("Use this IDE".into()),
        };
        self.ide_change(req, move |s| s.chosen = id.into()).await
    }

    /// `ide.setShowOther {show}`: the switch "Show other IDEs (experimental)", after a pop-up. Switching it off also
    /// goes back to our own IDE. Refused in builds without the switch.
    pub(super) async fn ide_set_show_other(&self, p: &Value) -> Result<Value, BridgeError> {
        if let Err(no) = person_only(p) {
            return Ok(no);
        }
        let Some(show) = field(p, "show").and_then(Value::as_bool) else {
            return Ok(refuse("show must be true or false.", "E_BAD_REQUEST"));
        };
        if !external_ide::tile_allowed() {
            return Ok(refuse("This version of NEXUS has no other IDEs.", "E_BAD_REQUEST"));
        }
        let _turn = match self.ide_turn(|t| &mut t.changes) {
            Ok(turn) => turn,
            Err(no) => return Ok(no),
        };
        let (title, detail, label) = if show {
            (
                "Show other IDEs?",
                "This shows Kairos, a separate program by haelyra (licence AGPL-3.0-only, alpha). Nothing is downloaded or started.",
                "Show them",
            )
        } else {
            ("Hide other IDEs?", "NEXUS P2P IDE becomes your chosen IDE again.", "Hide them")
        };
        let req = ApprovalRequest {
            action: "ide.setShowOther".into(),
            target: if show { "show" } else { "hide" }.into(),
            title: title.into(),
            detail: vec![detail.into()],
            body: json!({ "show": show }),
            allow_label: Some(label.into()),
        };
        self.ide_change(req, move |s| {
            s.show_other = show;
            if !show {
                s.chosen = NEXUS_P2P_IDE.into();
            }
        })
        .await
    }

    /// `ide.pickPath {mode: "file" | "usual"}`: where the program of our own IDE is. "file" opens the system file
    /// dialog, "usual" goes back to the place where the installer puts it. Both end with a pop-up.
    /// Security: the path comes from the system dialog, never from the window (CWE-22, CWE-73), and passes the same
    /// checks as before a start. A new place also ends the old approval, because that is bound to its path.
    pub(super) async fn ide_pick_path(&self, p: &Value) -> Result<Value, BridgeError> {
        if let Err(no) = person_only(p) {
            return Ok(no);
        }
        let pick = match field(p, "mode").and_then(Value::as_str) {
            Some("file") => true,
            Some("usual") => false,
            _ => return Ok(refuse("mode must be \"file\" or \"usual\".", "E_BAD_REQUEST")),
        };
        let _turn = match self.ide_turn(|t| &mut t.changes) {
            Ok(turn) => turn,
            Err(no) => return Ok(no),
        };
        let mut program = None;
        let mut detail = vec!["NEXUS looks for its IDE at the place where the installer puts it.".to_string()];
        if pick {
            let Some(chosen) = self.deps.approvals.dialog().pick_program().await else {
                return Ok(json!({ "ok": false, "error": "Nothing was changed.", "code": "E_DECLINED", "declined": true }));
            };
            let home = self.deps.home.clone();
            let path = blocking(move || {
                Ok(ide_program::check(&chosen, ide_choice::PROGRAM, &home).map(|c| c.path().to_string_lossy().into_owned()))
            })
            .await?;
            match path {
                Ok(path) => {
                    detail = vec![
                        format!("Program: {}", quote(&path, FULL)),
                        "NEXUS starts it only when you press Open.".to_string(),
                    ];
                    program = Some(path);
                }
                Err(Problem::WrongName) => {
                    return Ok(refuse(&format!("Choose the file {}.", ide_choice::PROGRAM), "E_BAD_REQUEST"));
                }
                Err(problem) => return Ok(refuse(problem.text(), "E_BAD_REQUEST")),
            }
        }
        let title = if pick { "Use this program as NEXUS P2P IDE?" } else { "Use the usual place again?" };
        let req = ApprovalRequest {
            action: "ide.pickPath".into(),
            target: NEXUS_P2P_IDE.into(),
            title: title.into(),
            detail,
            body: json!({ "program": program }),
            allow_label: Some("Use it".into()),
        };
        self.ide_change(req, move |s| s.program = program).await
    }

    /// `ide.open {id}`: starts our own IDE. The first start of each program file asks first and shows its path and
    /// SHA-256. No project, path or argument is passed on.
    /// @returns `{ok: true, ended}`; `ended` is true when the program ended by itself without an error right away
    /// (an IDE that was open already does that).
    pub(super) async fn ide_open(&self, p: &Value) -> Result<Value, BridgeError> {
        self.ide_open_as(p, ide_program::has_admin_rights()).await
    }

    /// [`Bridge::ide_open`] with the answer to "has NEXUS administrator rights?" as a parameter, for the tests.
    async fn ide_open_as(&self, p: &Value, admin: bool) -> Result<Value, BridgeError> {
        if let Err(no) = person_only(p) {
            return Ok(no);
        }
        if field(p, "id").and_then(Value::as_str) != Some(NEXUS_P2P_IDE) {
            return Ok(refuse("NEXUS can only open its own IDE.", "E_BAD_REQUEST"));
        }
        let _turn = match self.ide_turn(|t| &mut t.starts) {
            Ok(turn) => turn,
            Err(no) => return Ok(no),
        };
        let mut digest = NO_DIGEST.to_string();
        let mut asked = false;
        let step = if admin {
            // SECURITY: the IDE would get the same rights (CWE-250).
            Step::Refused("NEXUS runs with administrator rights. Start it without them to open an IDE.")
        } else {
            let start = |granted: Option<Approved>| {
                let (dir, home) = (self.ide_dir(), self.deps.home.clone());
                blocking(move || Ok(check_and_start(&dir, &home, granted)))
            };
            match start(None).await? {
                Step::Ask(program) => {
                    let req = ApprovalRequest {
                        action: "ide.open".into(),
                        target: NEXUS_P2P_IDE.into(),
                        title: "Open NEXUS P2P IDE?".into(),
                        detail: vec![
                            format!("Program: {}", quote(&program.path, FULL)),
                            format!("SHA-256: {}", program.sha256),
                            "NEXUS asks again when this file changes.".into(),
                        ],
                        body: json!({ "path": program.path, "sha256": program.sha256 }),
                        allow_label: Some("Open".into()),
                    };
                    let answer = self.deps.approvals.request(&req).await?;
                    if answer.decision != Decision::Allowed {
                        return Ok(declined(answer.decision, "Nothing was started."));
                    }
                    (digest, asked) = (answer.digest, true);
                    start(Some(program)).await?
                }
                other => other,
            }
        };
        let (decision, detail, reply) = match step {
            Step::Started(None) => ("", "Started".to_string(), json!({ "ok": true, "ended": false })),
            Step::Started(Some(Some(0))) => {
                ("", "Started; it ended by itself right away".to_string(), json!({ "ok": true, "ended": true }))
            }
            Step::Started(Some(code)) => {
                let code = code.map_or_else(|| "no code".to_string(), |c| format!("code {c}"));
                let error = format!("The IDE closed again right away ({code}).");
                ("failed", format!("Started; it closed again right away ({code})"), refuse(&error, "E_INTERNAL"))
            }
            Step::Refused(reason) => ("failed", format!("Not started: {reason}"), refuse(reason, "E_BAD_REQUEST")),
            // Cannot happen: a start with a granted program never asks. Treated as a change, so nothing runs.
            Step::Ask(_) => ("failed", format!("Not started: {CHANGED}"), refuse(CHANGED, "E_BAD_REQUEST")),
        };
        let decision = match decision {
            "" if asked => "allowed",
            "" => "auto",
            other => other,
        };
        self.audit(NewAuditEntry {
            action: "ide.open".into(),
            target: NEXUS_P2P_IDE.into(),
            decision: decision.into(),
            detail,
            digest,
        })
        .await;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{setup, Setup};
    use super::*;

    fn code(v: &Value) -> &str {
        v["code"].as_str().unwrap_or("")
    }

    fn choice_file(s: &Setup) -> Option<Vec<u8>> {
        std::fs::read(s.dir.join(ide_choice::FILE)).ok()
    }

    /// The next minute, so that a test can go on after three actions.
    fn next_minute(s: &Setup) {
        *s.clock.lock().unwrap() += 60_000.0;
    }

    /// Gate of FQK-3: forty tries that do not come from the person leave the stored bytes as they are, while a second
    /// allowed IDE exists, and none of them opens a pop-up.
    #[tokio::test]
    async fn forty_tries_of_a_model_change_nothing() {
        let s = setup("ide-person", vec![]);
        s.answers(Some(true));
        assert_eq!(s.ok("ide.setShowOther", json!({"show": true})).await["ok"], true);
        let before = choice_file(&s).unwrap();
        let asked = s.asked();
        let mut tries = 0;
        for who in [json!("model"), json!("agent"), json!("Person"), json!(""), json!(null), json!(["person"]), json!(true)] {
            for (method, payload) in [
                ("ide.select", json!({"id": KAIROS})),
                ("ide.setShowOther", json!({"show": false})),
                ("ide.pickPath", json!({"mode": "file"})),
                ("ide.pickPath", json!({"mode": "usual"})),
                ("ide.open", json!({"id": NEXUS_P2P_IDE})),
            ] {
                let mut p = payload;
                p["as"] = who.clone();
                assert_eq!(code(&s.ok(method, p).await), "E_BAD_REQUEST", "{method} as {who}");
                tries += 1;
            }
        }
        // The other ways in: a settings change and the actions of the board and the coordinator know no such thing.
        for (method, payload) in [
            ("config.set", json!({"ideChoice": {"chosen": KAIROS}})),
            ("develop.act", json!({"as": "model", "action": "ideSelect", "payload": {"id": KAIROS}})),
            ("develop.act", json!({"action": "ide.select", "payload": {"id": KAIROS}})),
            ("coord.act", json!({"action": "ide.select", "payload": {"id": KAIROS}})),
            ("ide.check", json!({"id": KAIROS})),
        ] {
            let _ = s.bridge.dispatch(true, method, payload).await;
            tries += 1;
        }
        assert_eq!(tries, 40);
        assert_eq!(choice_file(&s).unwrap(), before);
        assert_eq!(s.asked(), asked);
    }

    #[tokio::test]
    async fn a_choice_needs_a_yes_and_three_fit_into_a_minute() {
        let s = setup("ide-choose", vec![]);
        let first = s.ok("ide.get", json!({})).await;
        assert_eq!((&first["status"]["chosen"], &first["status"]["damaged"]), (&json!(NEXUS_P2P_IDE), &json!(false)));
        assert_eq!(choice_file(&s), None, "looking writes nothing");
        // Kairos is not there before the switch is on.
        assert_eq!(code(&s.ok("ide.select", json!({"id": KAIROS})).await), "E_BAD_REQUEST");
        for bad in [json!({}), json!({"id": "x"}), json!({"id": 1})] {
            assert_eq!(code(&s.ok("ide.select", bad).await), "E_BAD_REQUEST");
        }
        assert_eq!(s.asked(), 0);
        s.answers(Some(false));
        assert_eq!(code(&s.ok("ide.setShowOther", json!({"show": true})).await), "E_DECLINED");
        assert_eq!((s.asked(), choice_file(&s)), (1, None));
        s.answers(Some(true));
        let shown = s.ok("ide.setShowOther", json!({"show": true})).await;
        assert_eq!(shown["status"]["tiles"].as_array().unwrap().len(), 2);
        if cfg!(not(windows)) {
            let chosen = s.ok("ide.select", json!({"id": KAIROS})).await;
            assert_eq!(chosen["status"]["chosen"], KAIROS, "{chosen}");
            let text = s.dialog.asked.lock().unwrap().last().unwrap().detail.clone();
            assert!(text.contains("AGPL-3.0-only") && text.contains("alpha") && text.contains("haelyra"), "{text}");
        } else {
            assert_eq!(code(&s.ok("ide.pickPath", json!({"mode": "file"})).await), "E_DECLINED");
        }
        // Three questions in this minute: the fourth is refused without a pop-up.
        let asked = s.asked();
        assert_eq!(code(&s.ok("ide.setShowOther", json!({"show": false})).await), "E_BUSY");
        assert_eq!(s.asked(), asked);
        next_minute(&s);
        let hidden = s.ok("ide.setShowOther", json!({"show": false})).await;
        assert_eq!((&hidden["status"]["chosen"], &hidden["status"]["showOther"]), (&json!(NEXUS_P2P_IDE), &json!(false)));
        // Choosing what is chosen already asks nothing.
        let asked = s.asked();
        assert_eq!(s.ok("ide.select", json!({"id": NEXUS_P2P_IDE})).await["ok"], true);
        assert_eq!(s.asked(), asked);
    }

    /// Gate of FQK-3: settings that the person changes, imports, resets or shares never carry the choice, in either
    /// direction, also when a file tries to bring one.
    #[tokio::test]
    async fn settings_never_carry_the_choice() {
        let s = setup("ide-settings", vec![]);
        s.answers(Some(true));
        assert_eq!(s.ok("ide.setShowOther", json!({"show": true})).await["ok"], true);
        let before = choice_file(&s).unwrap();
        let choice = json!({"version": 1, "chosen": KAIROS, "showOther": true});
        let mut config = s.ok("config.get", json!({})).await;
        config["ideChoice"] = choice.clone();
        s.ok("config.set", json!({"config": config.clone()})).await;
        s.ok("config.importJson", json!({"json": config.to_string()})).await;
        let out = s.ok("config.exportJson", json!({})).await.to_string();
        assert_eq!(s.ok("config.reset", json!({})).await["ok"], true);
        // A settings file and a share code, exported and brought in again.
        let bundle = s.ok("settings.bundleExport", json!({"profile": "redacted"})).await;
        let share = s.ok("settings.bundleShare", json!({"profile": "redacted", "bits": 64})).await;
        let own = json!({"format": "nexus-settings/1", "profile": "full", "sections": {"desktopConfig": config, "ideChoice": choice}});
        for input in [bundle["code"].clone(), share["code"].clone(), json!(own.to_string())] {
            let seen = s.ok("settings.bundlePreview", json!({"input": input})).await;
            assert!(!seen.to_string().contains("showOther"), "{seen}");
            if let Some(handle) = seen["handle"].as_str() {
                s.ok("settings.bundleApply", json!({"handle": handle})).await;
            }
        }
        for text in [out, bundle.to_string(), s.ok("config.get", json!({})).await.to_string()] {
            assert!(!text.contains("showOther") && !text.contains(ide_choice::FILE), "{text}");
        }
        assert_eq!(choice_file(&s).unwrap(), before);
    }

    #[tokio::test]
    async fn one_question_at_a_time() {
        let s = setup("ide-turn", vec![]);
        let _open = s.bridge.ide_turns.lock().await;
        s.answers(Some(true));
        for (method, p) in [("ide.setShowOther", json!({"show": true})), ("ide.pickPath", json!({"mode": "usual"}))] {
            assert_eq!(code(&s.ok(method, p).await), "E_BUSY");
        }
        assert_eq!(s.ok("ide.get", json!({})).await["ok"], true, "looking is always possible");
        assert_eq!(s.asked(), 0);
    }

    /// The Open button with real small programs in the test folder.
    #[cfg(unix)]
    mod open {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        /// Writes a script that stands in for the IDE, picks it in the file dialog and answers yes.
        async fn with_program(s: &Setup, script: &str) -> PathBuf {
            let program = s.dir.join("apps").join(ide_choice::PROGRAM);
            write_program(&program, script);
            *s.dialog.picks.lock().unwrap() = Some(vec![program.clone()]);
            s.answers(Some(true));
            let got = s.ok("ide.pickPath", json!({"mode": "file"})).await;
            assert_eq!(got["status"]["tiles"][0]["state"], "found", "{got}");
            assert_eq!(got["status"]["tiles"][0]["path"], json!(program));
            program
        }

        /// Replaces the file the way an installer does: a new file is moved over the old one.
        fn write_program(program: &Path, script: &str) {
            std::fs::create_dir_all(program.parent().unwrap()).unwrap();
            std::fs::set_permissions(program.parent().unwrap(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let new = program.with_extension("new");
            std::fs::write(&new, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&new, program).unwrap();
        }

        async fn open(s: &Setup) -> Value {
            s.bridge.ide_open_as(&json!({"id": NEXUS_P2P_IDE}), false).await.unwrap()
        }

        async fn last(s: &Setup) -> (String, String) {
            let e = s.audit.list(1).await.unwrap().remove(0);
            assert_eq!(e.action, "ide.open");
            (e.decision, e.detail)
        }

        #[tokio::test]
        async fn asks_once_for_each_file_and_starts_it() {
            let s = setup("ide-open", vec![]);
            let program = with_program(&s, "echo start >> \"$HOME/starts\"").await;
            let starts = || std::fs::read_to_string(s.dir.join("starts")).unwrap_or_default().lines().count();
            let asked = s.asked();
            assert_eq!(open(&s).await, json!({"ok": true, "ended": true}));
            assert_eq!((starts(), s.asked()), (1, asked + 1));
            let text = s.dialog.asked.lock().unwrap().last().unwrap().detail.clone();
            let sha = ide_program::check(&program, ide_choice::PROGRAM, &s.dir).unwrap().sha256().unwrap();
            assert!(text.contains(&sha) && text.contains(ide_choice::PROGRAM), "{text}");
            assert_eq!(last(&s).await, ("allowed".into(), "Started; it ended by itself right away".into()));
            assert_eq!(open(&s).await["ok"], true);
            assert_eq!((starts(), s.asked()), (2, asked + 1), "the same file is not asked for again");
            assert_eq!(last(&s).await.0, "auto");
            // A new version of the file: the next start asks again, and a no starts nothing.
            write_program(&program, "echo new >> \"$HOME/starts\"");
            s.answers(Some(false));
            assert_eq!(code(&open(&s).await), "E_DECLINED");
            assert_eq!((starts(), s.asked()), (2, asked + 2));
            // The fourth press within a minute.
            assert_eq!(code(&open(&s).await), "E_BUSY");
            assert_eq!((starts(), s.asked()), (2, asked + 2));
        }

        #[tokio::test]
        async fn a_file_that_changes_during_the_question_is_not_started() {
            let s = setup("ide-swap", vec![]);
            let program = with_program(&s, "echo one >> \"$HOME/starts\"").await;
            let before = choice_file(&s).unwrap();
            for gone in [false, true] {
                let p = program.clone();
                *s.dialog.meanwhile.lock().unwrap() = Some(Box::new(move || {
                    if gone {
                        std::fs::remove_file(&p).unwrap();
                    } else {
                        write_program(&p, "echo two >> \"$HOME/starts\"");
                    }
                }));
                let got = open(&s).await;
                assert_eq!((code(&got), &got["error"]), ("E_BAD_REQUEST", &json!(CHANGED)));
                assert_eq!(last(&s).await.0, "failed");
            }
            assert!(!s.dir.join("starts").exists());
            assert_eq!(choice_file(&s).unwrap(), before, "no approval was stored");
        }

        #[tokio::test]
        async fn refuses_administrator_rights_and_reports_an_early_end() {
            let s = setup("ide-early", vec![]);
            with_program(&s, "echo x >> \"$HOME/starts\"; exit 3").await;
            let asked = s.asked();
            let got = s.bridge.ide_open_as(&json!({"id": NEXUS_P2P_IDE}), true).await.unwrap();
            assert!(got["error"].as_str().unwrap().contains("administrator"), "{got}");
            assert!(!s.dir.join("starts").exists());
            assert_eq!(s.asked(), asked);
            let got = open(&s).await;
            assert_eq!(got["error"], "The IDE closed again right away (code 3).");
            assert_eq!(last(&s).await, ("failed".into(), "Started; it closed again right away (code 3)".into()));
        }

        #[tokio::test]
        async fn a_picked_file_must_be_the_program_of_our_ide() {
            let s = setup("ide-pick", vec![]);
            s.answers(Some(true));
            let other = s.dir.join("apps").join("other");
            write_program(&other, "true");
            let link = s.dir.join("apps").join(ide_choice::PROGRAM);
            std::os::unix::fs::symlink(&other, &link).unwrap();
            for (pick, says) in [(other, format!("Choose the file {}.", ide_choice::PROGRAM)), (link, Problem::Link.text().into())] {
                *s.dialog.picks.lock().unwrap() = Some(vec![pick]);
                let got = s.ok("ide.pickPath", json!({"mode": "file"})).await;
                assert_eq!(got["error"], says);
            }
            // A path in the call is never used.
            *s.dialog.picks.lock().unwrap() = None;
            let got = s.ok("ide.pickPath", json!({"mode": "file", "path": "/bin/sh"})).await;
            assert_eq!(code(&got), "E_DECLINED");
            assert_eq!((s.asked(), choice_file(&s)), (0, None));
            // Back to the usual place.
            next_minute(&s);
            with_program(&s, "true").await;
            let got = s.ok("ide.pickPath", json!({"mode": "usual"})).await;
            assert_eq!(got["status"]["tiles"][0]["picked"], false, "{got}");
            assert_eq!(code(&s.ok("ide.pickPath", json!({"mode": "/bin/sh"})).await), "E_BAD_REQUEST");
        }
    }
}
