//! File: crates/nexus-embodb/tests/peer_steps_and_typing.rs
//!
//! Purpose: what a screen map or a skill from another machine may never do here, and what a compiled skill may never
//! leave out without a word.
//!   - A peer's step that sends, pays, publishes, deletes or touches credentials (ENW-12) is not taken into the map,
//!     not planned and not listed, also when an older version already stored it; the rest of the map stays useful.
//!     This machine's own such steps count here and are not shared.
//!   - A peer's skill with such a step is not taken in, and one that an older version stored is not handed out.
//!   - A route that passes a screen where text was typed (the screen stayed the same, or a list of suggestions opened
//!     and closed) becomes a skill only when the caller says what to do with the text.
//!
//! Inputs: made-up screens of one app and signed packs built in the test; temporary files. Outputs: assertions.
//! Security tests: OWASP LLM06 (excessive agency), CWE-345 (a peer's word is not this machine's evidence), CWE-20.

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::demo_capture::{DemoCapture, DemoStepInput};
use nexus_embodb::mcp::Server;
use nexus_embodb::pack::{self, Pack};
use nexus_embodb::skills::{RunStatus, SkillLibrary, Typing};
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;
use std::collections::HashMap;
use std::path::PathBuf;

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

/// A window named `title` with the given buttons: each one is another screen for the atlas.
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

/// The screens of a small mail program: inbox, message window, "sent" page.
fn mail(a: &Atlas) -> Vec<String> {
    [
        ("Inbox", vec!["New"]),
        ("Message", vec!["Send", "Close"]),
        ("Sent", vec![]),
    ]
    .iter()
    .map(|(t, b)| a.observe_tree("mail", &screen(t, b)).unwrap().id)
    .collect()
}

fn key() -> Ed25519KeyPair {
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
}

/// A fresh folder of this test process.
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("embodb-peer-steps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A correctly signed pack around hand-made segments (a publisher this machine trusts, of any version).
fn signed(segments: &[(&str, String)], k: &Ed25519KeyPair) -> Pack {
    let mut refs = Vec::new();
    let mut leaves = Vec::new();
    for (name, text) in segments {
        let digest = nexus_embodb::store::sha256_hex(text.as_bytes());
        let mut d = [0u8; 32];
        d.copy_from_slice(&hex::decode(&digest).unwrap());
        refs.push(pack::SegmentRef {
            name: (*name).to_string(),
            bytes: text.len() as u64,
            sha256: digest,
        });
        leaves.push(((*name).to_string(), d));
    }
    let head = serde_json::to_string(&pack::Head {
        format: pack::FORMAT.to_string(),
        created_at: 1,
        apps: vec!["mail".to_string()],
        segments: refs,
        merkle_scheme: pack::MERKLE_SCHEME.to_string(),
        merkle_root: hex::encode(pack::merkle_root(&leaves)),
        app_fps: Vec::new(),
    })
    .unwrap();
    Pack {
        signature: hex::encode(k.sign(head.as_bytes()).as_ref()),
        public_key: pack::public_key_hex(k),
        head,
        segments: segments
            .iter()
            .map(|(n, t)| ((*n).to_string(), t.clone()))
            .collect(),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    }
}

/// The map segment of a peer that opened a message and pressed "Send" ten times.
fn peer_map(ids: &[String]) -> String {
    let state = |id: &String| serde_json::json!({"id": id, "app": "mail", "source": "tree", "dhash": null, "nodes": 3, "label": null});
    serde_json::json!({
        "states": ids.iter().map(state).collect::<Vec<_>>(),
        "edges": [
            {"from": ids[0], "action": "click|button:New", "to": ids[1], "ok": 10, "fail": 0},
            {"from": ids[1], "action": "click|button:Send", "to": ids[2], "ok": 10, "fail": 0},
        ],
    })
    .to_string()
}

/// A peer's skill (the export format, digest included) that presses `button:Send`.
fn peer_skill(ids: &[String]) -> serde_json::Value {
    let step = |from: &String, target: &str, to: &String| serde_json::json!({"expect_from": from, "action": {"kind": "click", "target": target}, "expect_to": to, "param": null});
    let body = serde_json::json!({"kind": "nexus-embodb-skill-v1", "name": "mail-it", "app": "mail", "start_state": ids[0],
        "goal_state": ids[2], "steps": [step(&ids[0], "button:New", &ids[1]), step(&ids[1], "button:Send", &ids[2])], "params": []});
    serde_json::json!({"skill": body, "sha256": nexus_embodb::store::sha256_hex(body.to_string().as_bytes())})
}

#[test]
fn a_peers_step_that_sends_is_left_out_of_the_map() {
    let k = key();
    let trusted = [pack::public_key_hex(&k)];
    let ids = mail(&Atlas::memory().unwrap());
    let b = Atlas::memory().unwrap();
    let rep = pack::import(
        &signed(&[("atlas", peer_map(&ids))], &k),
        &trusted,
        None,
        Some(&b),
        None,
        None,
    )
    .unwrap();
    // The rest of the map is taken: the way to the message window is known. What was left out is said.
    let got = rep.atlas.unwrap();
    assert_eq!(
        (got.states_added, got.edges_added, got.edges_refused),
        (3, 1, 1)
    );
    assert!(b.plan(&ids[0], &ids[1], 0.2).unwrap().is_some());
    assert_eq!(b.plan(&ids[0], &ids[2], 0.2).unwrap(), None);
    assert!(b.affordances(&ids[1]).unwrap().is_empty());
}

#[test]
fn a_step_that_an_older_version_stored_is_not_planned() {
    let dir = scratch("stored");
    let path = dir.join("atlas.db");
    let a = Atlas::open(&path).unwrap();
    let ids = mail(&a);
    a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
        .unwrap();
    drop(a);
    // What an import of an earlier version wrote: the edge, and the note that a peer brought it.
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute(
        "INSERT INTO edges(from_id, action, to_id, ok, fail, last_ms) VALUES(?1, 'click|button:Send', ?2, 3, 0, 1)",
        [&ids[1], &ids[2]],
    )
    .unwrap();
    con.execute(
        "INSERT INTO peer_edges(from_id, action, to_id) VALUES(?1, 'click|button:Send', ?2)",
        [&ids[1], &ids[2]],
    )
    .unwrap();
    drop(con);
    let a = Atlas::open(&path).unwrap();
    assert_eq!(a.plan(&ids[0], &ids[2], 0.2).unwrap(), None);
    assert!(a.affordances(&ids[1]).unwrap().is_empty());
    // Nothing was deleted, and once this machine has done the step itself it is its own experience.
    assert_eq!(a.stats().unwrap().edges, 2);
    a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
        .unwrap();
    assert_eq!(
        a.plan(&ids[0], &ids[2], 0.2).unwrap().unwrap().steps.len(),
        2
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn own_steps_that_send_are_not_shared() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
        .unwrap();
    a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
        .unwrap();
    let p = pack::export(Some(&a), None, &["mail".to_string()], false, &key(), None).unwrap();
    assert!(p.segments["atlas"].contains("button:New"));
    assert!(!p.segments["atlas"].contains("button:Send"));

    // A skill over that step stays here as well, and is named.
    let lib = SkillLibrary::memory().unwrap();
    for (name, to) in [("open", 1), ("mail-it", 2)] {
        lib.compile(&a, name, &ids[0], &ids[to], 1).unwrap();
    }
    let apps = ["mail".to_string()];
    for map in [Some(&a), None] {
        let p = pack::export(map, Some(&lib), &apps, false, &key(), None).unwrap();
        let s = &p.segments["skills"];
        assert!(s.contains("\"open\"") && !s.contains("button:Send"), "{s}");
        let out = pack::skills_left_out(map, &lib, &apps).unwrap();
        assert_eq!(out, ["mail-it"]);
    }
}

/// A step that opens another program: a pack of one program alone does not hold that screen, and an import refuses a pack
/// that names a screen which it does not hold.
#[test]
fn a_pack_of_one_program_can_be_taken_in() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    let web = a.observe_tree("web", &screen("Page", &[])).unwrap().id;
    a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
        .unwrap();
    a.record(&ids[1], &act("open", "app:web"), &web, true)
        .unwrap();
    let k = key();
    let trusted = [pack::public_key_hex(&k)];
    for (apps, edges) in [(vec!["mail"], 1), (vec!["mail", "web"], 2)] {
        let apps: Vec<String> = apps.into_iter().map(String::from).collect();
        let p = pack::export(Some(&a), None, &apps, false, &k, None).unwrap();
        let b = Atlas::memory().unwrap();
        let got = pack::import(&p, &trusted, None, Some(&b), None, None).unwrap();
        assert_eq!(got.atlas.unwrap().edges_added, edges);
    }
}

#[test]
fn a_peers_skill_that_sends_is_neither_taken_nor_run() {
    let k = key();
    let trusted = [pack::public_key_hex(&k)];
    let ids = mail(&Atlas::memory().unwrap());
    let skills = serde_json::json!({"skills": [peer_skill(&ids)]}).to_string();
    let p = signed(&[("atlas", peer_map(&ids)), ("skills", skills)], &k);
    let (b, lib) = (Atlas::memory().unwrap(), SkillLibrary::memory().unwrap());
    let rep = pack::import(&p, &trusted, None, Some(&b), Some(&lib), None).unwrap();
    assert!(rep.skills_added.is_empty());
    assert_eq!(
        rep.skills_skipped,
        [("mail-it".to_string(), "irreversible_step".to_string())]
    );

    // One that an earlier version stored stays readable, but is not handed out step by step.
    let dir = scratch("skill");
    let path = dir.join("skills.db");
    let lib = SkillLibrary::open(&path).unwrap();
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    lib.import(&a, &peer_skill(&ids)).unwrap();
    drop(lib);
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute("INSERT INTO peer_skills(name) VALUES('mail-it')", [])
        .unwrap();
    drop(con);
    let mut lib = SkillLibrary::open(&path).unwrap();
    assert!(lib.get("mail-it").unwrap().is_some());
    assert_eq!(
        lib.begin("mail-it", &ids[0], HashMap::new()).unwrap_err().0,
        "irreversible_step"
    );
    drop(lib);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_route_past_typed_text_is_not_compiled_without_a_word() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    for _ in 0..3 {
        a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
            .unwrap();
        // The address: the message window looks the same before and after.
        a.record(&ids[1], &act("type", "edit:To"), &ids[1], true)
            .unwrap();
        a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
            .unwrap();
    }
    let lib = SkillLibrary::memory().unwrap();
    assert_eq!(
        lib.compile(&a, "mail-it", &ids[0], &ids[2], 3)
            .unwrap_err()
            .0,
        "typing_left_out"
    );
    assert!(lib.get("mail-it").unwrap().is_none());
}

/// A skill compiled here by an older version over a step that only a peer had shown: it stays, and it is not handed out
/// until this machine has done the step itself.
#[test]
fn an_own_skill_over_a_peers_step_waits_for_the_first_own_try() {
    let dir = scratch("mine");
    let path = dir.join("atlas.db");
    let ids = mail(&Atlas::open(&path).unwrap());
    let con = rusqlite::Connection::open(&path).unwrap();
    for table in [
        "INSERT INTO edges(from_id, action, to_id, ok, fail, last_ms) VALUES(?1, ?2, ?3, 3, 0, 1)",
        "INSERT INTO peer_edges(from_id, action, to_id) VALUES(?1, ?2, ?3)",
    ] {
        con.execute(table, [&ids[1], "click|button:Send", &ids[2]])
            .unwrap();
    }
    drop(con);
    let a = Atlas::open(&path).unwrap();
    let mut lib = SkillLibrary::memory().unwrap();
    lib.import(&a, &peer_skill(&ids)).unwrap();
    let begin = |lib: &mut SkillLibrary| lib.begin_on(&a, "mail-it", &ids[0], HashMap::new());
    assert_eq!(begin(&mut lib).unwrap_err().0, "irreversible_step");
    a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
        .unwrap();
    assert_eq!(begin(&mut lib).unwrap().of, 2);
    assert_eq!(
        lib.begin_on(&a, "nobody", &ids[0], HashMap::new())
            .unwrap_err()
            .0,
        "unknown_skill"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The steps of the mail form, three times: two fields and a box on the message window, in the order of the form.
fn form(a: &Atlas) -> (Vec<String>, [Action; 3]) {
    let ids = mail(a);
    let fields = [
        act("type", "edit:To"),
        act("type", "edit:Subject"),
        act("click", "checkbox:Copy to me"),
    ];
    for _ in 0..3 {
        a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
            .unwrap();
        for f in &fields {
            a.record(&ids[1], f, &ids[1], true).unwrap();
        }
        a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
            .unwrap();
        // On the last screen: after the skill, so it is no question, but it is named.
        a.record(&ids[2], &act("type", "edit:Search"), &ids[2], true)
            .unwrap();
    }
    (ids, fields)
}

#[test]
fn typed_text_is_put_in_or_named_as_told() {
    let a = Atlas::memory().unwrap();
    let (ids, [to, subject, tick]) = form(&a);
    let mut lib = SkillLibrary::memory().unwrap();
    let c = lib
        .compile_with(&a, "mail", &ids[0], &ids[2], 3, None, Typing::Include)
        .unwrap();
    let targets: Vec<&str> = c
        .skill
        .steps
        .iter()
        .map(|s| s.action.target.as_str())
        .collect();
    assert_eq!(
        targets,
        ["button:New", "edit:To", "edit:Subject", "button:Send"]
    );
    assert_eq!(c.skill.params, ["text_1", "text_2"]);
    let out = serde_json::to_value(&c).unwrap();
    assert_eq!(out["name"], "mail");
    assert_eq!(
        out["left_out"],
        serde_json::json!([
            {"state": ids[2], "action": act("type", "edit:Search")},
            {"state": ids[1], "action": tick},
        ])
    );

    // The run asks for both texts and hands them out before it presses "Send".
    let one = HashMap::from([("text_1".to_string(), "ann".to_string())]);
    assert_eq!(
        lib.begin("mail", &ids[0], one).unwrap_err().0,
        "missing_argument"
    );
    let both = [("text_1", "ann"), ("text_2", "Lunch")];
    let both = both
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into_iter();
    let run = lib.begin("mail", &ids[0], both.collect()).unwrap().run;
    let typed: Vec<Option<String>> = (0..3)
        .map(|_| match lib.observe(&a, &run, &ids[1]).unwrap() {
            RunStatus::Next(n) => n.text,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(typed, [Some("ann".into()), Some("Lunch".into()), None]);

    // Left out on request: said, not silent.
    let c = lib
        .compile_with(&a, "bare", &ids[0], &ids[2], 3, None, Typing::Skip)
        .unwrap();
    assert_eq!(c.skill.steps.len(), 2);
    let named: Vec<&Action> = c.left_out.iter().map(|l| &l.action).collect();
    assert_eq!(named, [&to, &subject, &act("type", "edit:Search"), &tick]);

    // Text that was typed less often than asked for is no proof either.
    a.record(&ids[1], &act("type", "edit:Bcc"), &ids[1], true)
        .unwrap();
    let more = lib.compile_with(&a, "more", &ids[0], &ids[2], 3, None, Typing::Include);
    assert_eq!(more.unwrap_err().0, "not_proven");
    assert_eq!(Typing::parse(Some("maybe")).unwrap_err().0, "bad_typing");
}

#[test]
fn text_that_opens_a_list_for_a_moment_is_named_too() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    let list = a
        .observe_tree("mail", &screen("Suggestions", &["Ann"]))
        .unwrap()
        .id;
    let to = act("type", "edit:To");
    for _ in 0..3 {
        a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
            .unwrap();
        a.record(&ids[1], &to, &list, true).unwrap();
        a.record(&list, &act("click", "button:Ann"), &ids[1], true)
            .unwrap();
        a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
            .unwrap();
    }
    let lib = SkillLibrary::memory().unwrap();
    let make =
        |name: &str, goal: &str, typing| lib.compile_with(&a, name, &ids[0], goal, 3, None, typing);
    assert_eq!(
        make("mail", &ids[2], Typing::Ask).unwrap_err().0,
        "typing_left_out"
    );
    for (name, typing) in [("all", Typing::Include), ("bare", Typing::Skip)] {
        let left = serde_json::to_value(make(name, &ids[2], typing).unwrap()).unwrap();
        assert_eq!(
            left["left_out"],
            serde_json::json!([{"state": ids[1], "action": to, "to": list}])
        );
    }
    // Up to the list, the typing is the route's own step: nothing is left out, and it is typed once.
    let c = make("list", &list, Typing::Ask).unwrap();
    assert_eq!((c.skill.params.len(), c.left_out.len()), (1, 0));
}

#[test]
fn a_demo_asks_about_text_that_it_does_not_hold_and_counts_once() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    a.record(&ids[1], &act("type", "edit:Note"), &ids[1], true)
        .unwrap();
    let step = |from: usize, target: &str, to: usize| DemoStepInput {
        from_state: ids[from].clone(),
        action: act("click", target),
        to_state: ids[to].clone(),
        typed_input: None,
    };
    let steps = [step(0, "button:New", 1), step(1, "button:Send", 2)];
    let demo = DemoCapture::memory().unwrap();
    demo.record_demo("d1", "mail", true, &steps, None).unwrap();
    let lib = SkillLibrary::memory().unwrap();
    let tried = || {
        a.edge_counts(&ids[0], &act("click", "button:New"), &ids[1])
            .unwrap()
    };
    let refused = demo.compile_to_skill("d1", "mail-it", &a, &lib);
    assert_eq!(refused.unwrap_err().0, "typing_left_out");
    assert_eq!(tried(), (0, 0), "a refused compile counts nothing");
    let c = demo
        .compile_to_skill_with("d1", "mail-it", &a, &lib, Typing::Skip)
        .unwrap();
    assert_eq!((c.skill.steps.len(), c.left_out.len()), (2, 1));
    let again = demo.compile_to_skill_with("d1", "mail-it", &a, &lib, Typing::Skip);
    assert_eq!(again.unwrap_err().0, "skill_exists");
    assert_eq!(tried(), (1, 0));
}

/// The skill of a demonstration is what the person showed, not a shorter way that the map knows: that way could go on
/// without the text.
#[test]
fn a_demo_skill_holds_the_steps_that_were_shown() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    let list = a
        .observe_tree("mail", &screen("People", &["Ann"]))
        .unwrap()
        .id;
    // The map knows the direct way from "New" to "Sent" well.
    for _ in 0..5 {
        a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
            .unwrap();
    }
    let step = |from: &String, action: Action, to: &String| DemoStepInput {
        from_state: from.clone(),
        typed_input: (action.kind == "type").then(|| "ann".to_string()),
        action,
        to_state: to.clone(),
    };
    let shown = [
        step(&ids[1], act("type", "edit:To"), &list),
        step(&list, act("click", "row:Ann"), &ids[1]),
        step(&ids[1], act("click", "button:Send"), &ids[2]),
    ];
    let demo = DemoCapture::memory().unwrap();
    demo.record_demo("d1", "mail", true, &shown, None).unwrap();
    let lib = SkillLibrary::memory().unwrap();
    let c = demo
        .compile_to_skill_with("d1", "send", &a, &lib, Typing::Ask)
        .unwrap();
    let got: Vec<&str> = c
        .skill
        .steps
        .iter()
        .map(|s| s.action.target.as_str())
        .collect();
    assert_eq!(got, ["edit:To", "row:Ann", "button:Send"]);
    assert_eq!((c.skill.params.len(), c.left_out.len()), (1, 0));

    // Text beside the way that was not shown: the refusal counts nothing.
    a.record(&ids[1], &act("type", "edit:Bcc"), &ids[1], true)
        .unwrap();
    demo.record_demo("d2", "mail", true, &shown, None).unwrap();
    let e = demo.compile_to_skill_with("d2", "again", &a, &lib, Typing::Ask);
    assert_eq!(e.unwrap_err().0, "typing_left_out");
    let n = a.edge_counts(&ids[1], &act("type", "edit:To"), &list);
    assert_eq!(n.unwrap(), (1, 0));
}

/// The list of what a skill leaves out has an end; typed text comes first and the rest is counted.
#[test]
fn a_long_list_of_what_is_left_out_names_text_first() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    for i in 0..70 {
        a.record(
            &ids[0],
            &act("click", &format!("checkbox:c{i}")),
            &ids[0],
            true,
        )
        .unwrap();
    }
    a.record(&ids[0], &act("type", "edit:Zip"), &ids[0], true)
        .unwrap();
    a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
        .unwrap();
    let c = SkillLibrary::memory()
        .unwrap()
        .compile_with(&a, "new", &ids[0], &ids[1], 1, None, Typing::Skip)
        .unwrap();
    assert_eq!(c.left_out[0].action.target, "edit:Zip");
    assert_eq!((c.left_out.len(), c.left_out_more), (64, 7));
}

/// The same questions and answers through the tools a model calls.
#[test]
fn the_tools_ask_and_name_what_is_left_out() {
    let a = Atlas::memory().unwrap();
    let (ids, _) = form(&a);
    let mut s = Server {
        atlas: Some(a),
        skills: Some(SkillLibrary::memory().unwrap()),
        allow_write: true,
        ..Default::default()
    };
    let mut call = |tool: &str, args: serde_json::Value| s.call(tool, args.as_object().unwrap());
    let args = |typing: Option<&str>| {
        let mut v = serde_json::json!({"name": "mail", "from": ids[0], "goal": ids[2]});
        if let Some(t) = typing {
            v["typing"] = t.into();
        }
        v
    };
    for (typing, code) in [(None, "typing_left_out"), (Some("maybe"), "bad_typing")] {
        assert_eq!(call("skill_compile", args(typing)).unwrap_err().0, code);
    }
    let made = call("skill_compile", args(Some("skip"))).unwrap();
    assert_eq!(made["steps"], 2);
    assert_eq!(made["left_out"].as_array().unwrap().len(), 4);
    let next = call(
        "skill_begin",
        serde_json::json!({"name": "mail", "current": ids[0]}),
    )
    .unwrap();
    assert_eq!(next["action"]["target"], "button:New");
}

/// The way back from the text can have more than one step (pick from a list, then confirm). The compile does not stop
/// then, because a search that opened its results looks the same, but it names the text.
#[test]
fn text_that_comes_back_after_more_steps_is_named() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    let see = |title: &str| a.observe_tree("mail", &screen(title, &["Go"])).unwrap().id;
    let (list, picked, found) = (see("People"), see("Picked"), see("Found"));
    let (to, search) = (act("type", "edit:To"), act("type", "edit:Search"));
    for _ in 0..3 {
        a.record(&ids[1], &to, &list, true).unwrap();
        a.record(&list, &act("click", "row:Ann"), &picked, true)
            .unwrap();
        a.record(&picked, &act("click", "button:OK"), &ids[1], true)
            .unwrap();
        a.record(&ids[1], &act("click", "button:Send"), &ids[2], true)
            .unwrap();
        // Text that nothing led back from is another way, not a part of this one.
        a.record(&ids[1], &search, &found, true).unwrap();
    }
    // A way back that did not work is none.
    a.record(&found, &act("click", "button:Back"), &ids[1], false)
        .unwrap();
    let c = SkillLibrary::memory()
        .unwrap()
        .compile_with(&a, "send", &ids[1], &ids[2], 3, None, Typing::Ask)
        .unwrap();
    assert_eq!(c.skill.steps.len(), 1);
    assert_eq!(
        serde_json::to_value(&c).unwrap()["left_out"],
        serde_json::json!([{"state": ids[1], "action": to, "to": list}])
    );
}

/// The person chooses which apps a pack shows (CWE-200). A skill that goes into another app would name a screen of it, and
/// no import could use it without that screen.
#[test]
fn a_skill_that_touches_an_app_that_was_not_chosen_stays_here() {
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    let web = a.observe_tree("web", &screen("Page", &[])).unwrap().id;
    for _ in 0..3 {
        a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
            .unwrap();
        a.record(&ids[1], &act("open", "app:web"), &web, true)
            .unwrap();
        a.record(&web, &act("open", "app:mail"), &ids[2], true)
            .unwrap();
    }
    let lib = SkillLibrary::memory().unwrap();
    lib.compile(&a, "write", &ids[0], &ids[1], 3).unwrap();
    lib.compile(&a, "look-up", &ids[0], &web, 3).unwrap();
    // The other app is only on the way: it begins and ends in the mail.
    lib.compile(&a, "round", &ids[0], &ids[2], 3).unwrap();
    let k = key();
    let skills = |atlas: Option<&Atlas>, apps: &[&str]| {
        let apps: Vec<String> = apps.iter().map(|s| s.to_string()).collect();
        let p = pack::export(atlas, Some(&lib), &apps, false, &k, None).unwrap();
        let text = p.segments["skills"].clone();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let names: Vec<String> = v["skills"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["skill"]["name"].as_str().unwrap().to_string())
            .collect();
        (names, text.contains(&web))
    };
    assert_eq!(
        skills(Some(&a), &["mail"]),
        (vec!["write".to_string()], false)
    );
    assert_eq!(skills(Some(&a), &["mail", "web"]).0.len(), 3);
    // Without the map nobody can say where an `open` step leads: such a skill stays here too.
    assert_eq!(skills(None, &["mail"]), (vec!["write".to_string()], false));
}

/// Names of screens are a person's words (CWE-359): one that came from another machine is not shared under this
/// machine's key, whatever `include_labels` says, until the person here names the screen.
#[test]
fn a_name_that_a_peer_gave_is_not_shared() {
    let first = Atlas::memory().unwrap();
    let ids = mail(&first);
    first.label(&ids[0], "anns-inbox").unwrap();
    first.label(&ids[1], "write").unwrap();
    let apps = ["mail".to_string()];
    let k = key();
    let p = pack::export(Some(&first), None, &apps, true, &k, None).unwrap();
    assert!(p.segments["atlas"].contains("anns-inbox"));

    let dir = scratch("labels");
    let path = dir.join("atlas.db");
    let here = Atlas::open(&path).unwrap();
    let trusted = [pack::public_key_hex(&k)];
    let got = pack::import(&p, &trusted, None, Some(&here), None, None).unwrap();
    assert_eq!(got.atlas.unwrap().labels_added, 2);
    // This machine then sees the same screens itself, so it shares them, but not with the other person's words.
    mail(&here);
    here.label(&ids[2], "my-sent").unwrap();
    let share = |a: &Atlas| {
        let p = pack::export(Some(a), None, &apps, true, &k, None).unwrap();
        p.segments["atlas"].clone()
    };
    let out = share(&here);
    assert!(
        out.contains("my-sent") && !out.contains("anns-inbox"),
        "{out}"
    );
    // Named here, with the same word or another one, it is this person's name.
    here.label(&ids[1], "write").unwrap();
    assert!(share(&here).contains("\"write\""));

    // A file in which an older version took names from others does not say whose they are: none of them is shared, and
    // nothing is deleted.
    drop(here);
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "DROP TABLE IF EXISTS peer_labels;
         INSERT INTO states VALUES('00000000000000000000000000000000','mail','tree',NULL,1,NULL,0,1,1);",
    )
    .unwrap();
    drop(con);
    let here = Atlas::open(&path).unwrap();
    let out = share(&here);
    assert!(
        !out.contains("my-sent") && !out.contains("anns-inbox"),
        "{out}"
    );
    assert_eq!(here.labels("mail").unwrap().len(), 3);
    here.label(&ids[2], "my-sent").unwrap();
    assert!(share(&here).contains("my-sent"));
    drop(here);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import could leave no trace but the names themselves (every step was known here already), so in a file of an older
/// version every name counts as of unknown origin until it is given again.
#[test]
fn names_of_an_older_file_are_not_shared_even_without_a_trace_of_an_import() {
    let path = scratch("older").join("atlas.db");
    let a = Atlas::open(&path).unwrap();
    let ids = mail(&a);
    a.label(&ids[0], "anns-inbox").unwrap();
    drop(a);
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch("DROP TABLE peer_labels;").unwrap();
    drop(con);
    let a = Atlas::open(&path).unwrap();
    let share = || {
        let apps = ["mail".to_string()];
        let p = pack::export(Some(&a), None, &apps, true, &key(), None).unwrap();
        p.segments["atlas"].contains("anns-inbox")
    };
    assert!(!share());
    a.label(&ids[0], "anns-inbox").unwrap();
    assert!(share());
}

/// A peer's skill that could not be marked as one is not kept: it would later be shared as this person's own.
#[test]
fn a_peers_skill_is_stored_with_its_mark_or_not_at_all() {
    let k = key();
    let trusted = [pack::public_key_hex(&k)];
    let a = Atlas::memory().unwrap();
    let ids = mail(&a);
    a.record(&ids[0], &act("click", "button:New"), &ids[1], true)
        .unwrap();
    let own = SkillLibrary::memory().unwrap();
    own.compile(&a, "open", &ids[0], &ids[1], 1).unwrap();
    let p = pack::export(Some(&a), Some(&own), &["mail".into()], false, &k, None).unwrap();

    let path = scratch("unmarked").join("skills.db");
    drop(SkillLibrary::open(&path).unwrap());
    let con = rusqlite::Connection::open(&path).unwrap();
    con.execute_batch(
        "CREATE TRIGGER no_mark BEFORE INSERT ON peer_skills BEGIN SELECT RAISE(ABORT, 'x'); END;",
    )
    .unwrap();
    drop(con);
    let (b, lib) = (Atlas::memory().unwrap(), SkillLibrary::open(&path).unwrap());
    let _ = pack::import(&p, &trusted, None, Some(&b), Some(&lib), None);
    assert!(lib.get("open").unwrap().is_none());
}
