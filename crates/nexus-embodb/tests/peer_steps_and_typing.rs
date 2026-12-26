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
use nexus_embodb::pack::{self, Pack};
use nexus_embodb::skills::SkillLibrary;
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
    // The rest of the map is taken: the way to the message window is known.
    assert_eq!(rep.atlas.unwrap().states_added, 3);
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
