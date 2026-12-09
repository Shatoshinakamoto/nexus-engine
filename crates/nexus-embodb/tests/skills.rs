//! File: crates/nexus-embodb/tests/skills.rs
//!
//! Purpose: EMB-5 skill library tests: only proven routes compile, parameters for typed text, a full run on a
//! simulated app, divergence stops the run and replans, wrong start refused, reliability counts, export/import
//! with digest check, typed text never stored, MCP tools.
//!
//! Security tests: CWE-359 (typed argument absent from the raw library file), CWE-20 (unknown/oversized
//! arguments), CWE-345 (tampered export refused), OWASP LLM06 (skill write tools hidden without --allow-write).

use std::collections::HashMap;

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::mcp::Server;
use nexus_embodb::skills::{RunStatus, SkillLibrary};
use serde_json::json;

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    UiNode {
        role: "window".into(),
        name: Some(title.into()),
        children: buttons
            .iter()
            .map(|b| UiNode {
                role: "button".into(),
                name: Some((*b).into()),
                children: vec![],
            })
            .collect(),
    }
}

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

/// home -click File-> menu -click Save As-> dialog -type name-> typed -key enter-> saved
fn app(times: usize) -> (Atlas, Vec<String>) {
    let a = Atlas::memory().unwrap();
    let ids: Vec<String> = [
        ("Home", vec!["File"]),
        ("Home", vec!["File", "Save As"]),
        ("Save As", vec!["Name"]),
        ("Save As", vec!["Name", "Save"]),
        ("Saved", vec![]),
    ]
    .iter()
    .map(|(t, b)| a.observe_tree("ed", &screen(t, b)).unwrap().id)
    .collect();
    let acts = [
        act("click", "button:File"),
        act("click", "button:Save As"),
        act("type", "edit:Name"),
        act("key", "enter"),
    ];
    for _ in 0..times {
        for (k, ac) in acts.iter().enumerate() {
            a.record(&ids[k], ac, &ids[k + 1], true).unwrap();
        }
    }
    a.label(&ids[0], "home").unwrap();
    a.label(&ids[4], "saved").unwrap();
    (a, ids)
}

#[test]
fn compile_only_proven_routes() {
    let (a, ids) = app(2);
    let lib = SkillLibrary::memory().unwrap();
    assert_eq!(
        lib.compile(&a, "save-as", &ids[0], &ids[4], 3)
            .err()
            .unwrap()
            .0,
        "not_proven"
    );
    let k = lib.compile(&a, "save-as", &ids[0], &ids[4], 2).unwrap();
    assert_eq!(k.steps.len(), 4);
    assert_eq!(k.params, vec!["text_1"]);
    assert_eq!(
        lib.compile(&a, "save-as", &ids[0], &ids[4], 2)
            .err()
            .unwrap()
            .0,
        "skill_exists"
    );
    assert_eq!(
        lib.compile(&a, "bad name!", &ids[0], &ids[4], 2)
            .err()
            .unwrap()
            .0,
        "bad_name"
    );
    assert_eq!(
        lib.compile(&a, "back", &ids[4], &ids[0], 1)
            .err()
            .unwrap()
            .0,
        "no_route"
    );
    assert_eq!(
        lib.compile(&a, "here", &ids[0], &ids[0], 1)
            .err()
            .unwrap()
            .0,
        "already_there"
    );
    let sug = lib.suggest(&a, "ed", 2).unwrap();
    assert_eq!(sug, vec![("home".to_string(), "saved".to_string(), 4)]);
}

#[test]
fn full_run_and_privacy() {
    let dir = std::env::temp_dir().join(format!("embodb-skills-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("lib.nxskill");
    let _ = std::fs::remove_file(&path);
    let (a, ids) = app(3);
    {
        let mut lib = SkillLibrary::open(&path).unwrap();
        lib.compile(&a, "save-as", &ids[0], &ids[4], 3).unwrap();
        assert_eq!(
            lib.begin("save-as", &ids[1], HashMap::new())
                .err()
                .unwrap()
                .0,
            "wrong_start"
        );
        assert_eq!(
            lib.begin("save-as", &ids[0], HashMap::new())
                .err()
                .unwrap()
                .0,
            "missing_argument"
        );
        let bad = HashMap::from([("other".to_string(), "x".to_string())]);
        assert_eq!(
            lib.begin("save-as", &ids[0], bad).err().unwrap().0,
            "bad_argument"
        );
        let args = HashMap::from([(
            "text_1".to_string(),
            "quarterly-secret-report.docx".to_string(),
        )]);
        let mut step = lib.begin("save-as", &ids[0], args).unwrap();
        let mut done = false;
        for k in 0..4 {
            assert_eq!(step.index, k);
            if step.action.kind == "type" {
                assert_eq!(step.text.as_deref(), Some("quarterly-secret-report.docx"));
            }
            match lib.observe(&a, &step.run, &step.expect.clone()).unwrap() {
                RunStatus::Next(n) => step = n,
                RunStatus::Done { skill, .. } => {
                    assert_eq!(skill, "save-as");
                    done = true;
                }
                d => panic!("unexpected {d:?}"),
            }
        }
        assert!(done);
        let k = lib.get("save-as").unwrap().unwrap();
        assert_eq!((k.ok, k.fail), (1, 0));
    }
    let raw = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).to_string();
    assert!(
        !raw.contains("quarterly-secret-report"),
        "typed text must never be stored"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn divergence_stops_and_replans() {
    let (a, ids) = app(3);
    // An alternative known way from the menu to the dialog (keyboard).
    let popup = a.observe_tree("ed", &screen("Popup", &["OK"])).unwrap().id;
    a.record(&popup, &act("click", "button:OK"), &ids[2], true)
        .unwrap();
    let mut lib = SkillLibrary::memory().unwrap();
    lib.compile(&a, "save-as", &ids[0], &ids[4], 3).unwrap();
    let args = HashMap::from([("text_1".to_string(), "a.txt".to_string())]);
    let s0 = lib.begin("save-as", &ids[0], args).unwrap();
    let s1 = match lib.observe(&a, &s0.run, &ids[1]).unwrap() {
        RunStatus::Next(n) => n,
        x => panic!("{x:?}"),
    };
    // A popup appears instead of the dialog.
    match lib.observe(&a, &s1.run, &popup).unwrap() {
        RunStatus::Diverged {
            expected,
            observed,
            replan,
            ..
        } => {
            assert_eq!(expected, ids[2]);
            assert_eq!(observed, popup);
            let r = replan.expect("atlas knows a way from the popup");
            assert_eq!(r.steps[0].action, act("click", "button:OK"));
            assert_eq!(r.steps.len(), 3);
        }
        x => panic!("{x:?}"),
    }
    assert_eq!(
        lib.observe(&a, &s1.run, &ids[2]).err().unwrap().0,
        "unknown_run",
        "a diverged run is over"
    );
    let k = lib.get("save-as").unwrap().unwrap();
    assert_eq!((k.ok, k.fail), (0, 1));
    assert!(k.reliability < 0.5);
}

#[test]
fn export_import_digest() {
    let (a, ids) = app(3);
    let lib = SkillLibrary::memory().unwrap();
    lib.compile(&a, "save-as", &ids[0], &ids[4], 3).unwrap();
    let ex = lib.export("save-as").unwrap();
    let other = SkillLibrary::memory().unwrap();
    // Tampered: a step's target changed.
    let mut bad = ex.clone();
    bad["skill"]["steps"][0]["action"]["target"] = json!("button:Delete everything");
    assert_eq!(other.import(&a, &bad).err().unwrap().0, "digest_mismatch");
    // Unknown fields refused.
    let mut extra = ex.clone();
    extra["skill"]["evil"] = json!(1);
    assert_eq!(other.import(&a, &extra).err().unwrap().0, "bad_export");
    // A machine whose atlas has never seen these screens refuses it.
    let empty = Atlas::memory().unwrap();
    assert_eq!(other.import(&empty, &ex).err().unwrap().0, "unknown_state");
    assert_eq!(other.import(&a, &ex).unwrap(), "save-as");
    let k = other.get("save-as").unwrap().unwrap();
    assert_eq!((k.ok, k.fail, k.steps.len()), (0, 0, 4));
}

#[test]
fn mcp_skill_tools() {
    let (a, ids) = app(3);
    let mut s = Server {
        atlas: Some(a),
        ledger: None,
        code: None,
        skills: Some(SkillLibrary::memory().unwrap()),
        competence: None,
        trails: None,
        voices: None,
        vault: None,
        allow_write: false,
    };
    let list = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    let names: Vec<String> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().into())
        .collect();
    assert!(names.contains(&"skill_list".into()) && !names.contains(&"skill_compile".into()));
    s.allow_write = true;
    let call =
        |s: &mut Server, n: &str, a: serde_json::Value| s.call(n, a.as_object().unwrap()).unwrap();
    assert_eq!(
        call(
            &mut s,
            "skill_suggest",
            json!({"app": "ed", "min_successes": 3})
        )["candidates"][0]["to_label"],
        json!("saved")
    );
    call(
        &mut s,
        "skill_compile",
        json!({"name": "save-as", "from": ids[0], "goal": ids[4]}),
    );
    let mut st = call(
        &mut s,
        "skill_begin",
        json!({"name": "save-as", "current": ids[0], "args": {"text_1": "x.txt"}}),
    );
    let run = st["run"].as_str().unwrap().to_string();
    for id in &ids[1..=4] {
        st = call(&mut s, "skill_observe", json!({"run": run, "observed": id}));
    }
    assert_eq!(st["status"], json!("done"));
    assert_eq!(
        call(&mut s, "skill_list", json!({}))["skills"][0]["ok"],
        json!(1)
    );
}
