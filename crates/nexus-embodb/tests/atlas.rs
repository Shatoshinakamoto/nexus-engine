//! File: crates/nexus-embodb/tests/atlas.rs
//!
//! Purpose: EMB-1 screen atlas tests: stable state ids, digit masking, privacy (no screen text, password
//! names and typed text never stored), picture-hash matching, reliability-weighted routes, labels,
//! input bounds, and a simulated-app comparison of planned routes vs blind exploration.
//!
//! Security tests: CWE-359 (raw file contains no screen text), CWE-400 (deep/huge trees refused),
//! CWE-20 (unknown action kinds, bad app ids refused), CWE-59 (symlinked atlas refused).

use std::collections::{HashSet, VecDeque};

use nexus_embodb::atlas::{dhash, Action, Atlas, UiNode, DEFAULT_MIN_RELIABILITY};

fn node(role: &str, name: &str, children: Vec<UiNode>) -> UiNode {
    UiNode {
        role: role.into(),
        name: if name.is_empty() {
            None
        } else {
            Some(name.into())
        },
        children,
    }
}

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    node(
        "window",
        title,
        buttons.iter().map(|b| node("button", b, vec![])).collect(),
    )
}

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

#[test]
fn same_structure_same_state_and_digits_masked() {
    let a = Atlas::memory().unwrap();
    let s1 = a
        .observe_tree("mail", &screen("Inbox (12)", &["Compose"]))
        .unwrap();
    let s2 = a
        .observe_tree("mail", &screen("Inbox (13)", &["Compose"]))
        .unwrap();
    assert_eq!(s1.id, s2.id, "counters must not create new states");
    assert!(s1.new && !s2.new);
    assert_eq!(s2.seen, 2);
    let s3 = a
        .observe_tree("mail", &screen("Inbox (12)", &["Compose", "Delete"]))
        .unwrap();
    assert_ne!(s1.id, s3.id);
    // Same structure in another app is another state.
    let s4 = a
        .observe_tree("notes", &screen("Inbox (12)", &["Compose"]))
        .unwrap();
    assert_ne!(s1.id, s4.id);
}

#[test]
fn privacy_no_screen_text_in_file() {
    let dir = std::env::temp_dir().join(format!("embodb-atlas-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.atlas");
    let _ = std::fs::remove_file(&path);
    {
        let a = Atlas::open(&path).unwrap();
        let t = node(
            "window",
            "Secret Project Falcon",
            vec![
                node("password", "hunter2-correct-horse", vec![]),
                node("edit", "alice@example.org", vec![]),
            ],
        );
        let s = a.observe_tree("mail", &t).unwrap();
        let t2 = screen("Sent", &[]);
        let s2 = a.observe_tree("mail", &t2).unwrap();
        a.record(&s.id, &act("type", "edit:To"), &s2.id, true)
            .unwrap();
    }
    let raw = std::fs::read(&path).unwrap();
    let hay = String::from_utf8_lossy(&raw).to_lowercase();
    for secret in [
        "secret project falcon",
        "hunter2",
        "alice@example.org",
        "falcon",
    ] {
        assert!(!hay.contains(secret), "screen text leaked: {secret}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn password_names_do_not_change_state() {
    let a = Atlas::memory().unwrap();
    let x = a
        .observe_tree(
            "app",
            &node("window", "Login", vec![node("password", "aaa", vec![])]),
        )
        .unwrap();
    let y = a
        .observe_tree(
            "app",
            &node("window", "Login", vec![node("password", "bbb", vec![])]),
        )
        .unwrap();
    assert_eq!(x.id, y.id);
}

#[cfg(unix)]
#[test]
fn symlinked_atlas_refused() {
    let dir = std::env::temp_dir().join(format!("embodb-atlas-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let real = dir.join("real");
    std::fs::write(&real, b"").unwrap();
    let link = dir.join("link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(Atlas::open(&link).err().unwrap().0, "not_a_file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bounds_and_allow_lists() {
    let a = Atlas::memory().unwrap();
    let mut deep = node("leaf", "", vec![]);
    for _ in 0..70 {
        deep = node("group", "", vec![deep]);
    }
    assert_eq!(
        a.observe_tree("app", &deep).err().unwrap().0,
        "tree_too_deep"
    );
    let wide = node(
        "window",
        "",
        (0..20_001).map(|_| node("b", "", vec![])).collect(),
    );
    assert_eq!(
        a.observe_tree("app", &wide).err().unwrap().0,
        "tree_too_big"
    );
    assert_eq!(
        a.observe_tree("bad app/..", &screen("x", &[]))
            .err()
            .unwrap()
            .0,
        "bad_app"
    );
    let s = a.observe_tree("app", &screen("x", &[])).unwrap();
    assert_eq!(
        a.record(&s.id, &act("rm -rf", ""), &s.id, true)
            .err()
            .unwrap()
            .0,
        "bad_action"
    );
    assert_eq!(
        a.record(&s.id, &act("click", "a|b"), &s.id, true)
            .err()
            .unwrap()
            .0,
        "bad_action"
    );
    assert_eq!(
        a.record(
            &s.id,
            &act("click", "x"),
            "00000000000000000000000000000000",
            true
        )
        .err()
        .unwrap()
        .0,
        "unknown_state"
    );
    let o = a.observe_tree("other", &screen("x", &[])).unwrap();
    assert_eq!(
        a.record(&s.id, &act("click", "x"), &o.id, true)
            .err()
            .unwrap()
            .0,
        "cross_app"
    );
    assert_eq!(a.label(&s.id, "bad\nlabel").err().unwrap().0, "bad_label");
}

fn frame(seed: u8, noise: u8) -> Vec<u8> {
    // 64x48 gradient picture with a seed-dependent block, plus small noise.
    let (w, h) = (64usize, 48usize);
    let mut v = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut p = ((x * 4) as u8).wrapping_add((y * 2) as u8);
            if (x / 16 + y / 12) % 4 == (seed as usize % 4) {
                p = p.wrapping_add(90);
            }
            p = p.saturating_add(((x * 7 + y * 13) % (noise as usize + 1)) as u8);
            v[y * w + x] = p;
        }
    }
    v
}

#[test]
fn picture_states_match_within_radius() {
    let a = Atlas::memory().unwrap();
    let s1 = a.observe_pixels("game", &frame(1, 0), 64, 48).unwrap();
    let s1b = a.observe_pixels("game", &frame(1, 3), 64, 48).unwrap();
    assert_eq!(s1.id, s1b.id, "small noise is the same screen");
    let s2 = a.observe_pixels("game", &frame(2, 0), 64, 48).unwrap();
    assert_ne!(s1.id, s2.id);
    assert_eq!(dhash(&[0u8; 10], 5, 2).err().unwrap().0, "bad_frame");
    assert_eq!(dhash(&[0u8; 100], 10, 8).err().unwrap().0, "bad_frame");
}

#[test]
fn plans_most_reliable_route_and_labels() {
    let a = Atlas::memory().unwrap();
    let home = a.observe_tree("ed", &screen("Home", &["File"])).unwrap().id;
    let menu = a
        .observe_tree("ed", &screen("Home", &["File", "Export", "Open"]))
        .unwrap()
        .id;
    let dlg = a
        .observe_tree("ed", &screen("Export", &["PDF", "Cancel"]))
        .unwrap()
        .id;
    let toolbar = a
        .observe_tree("ed", &screen("Home", &["Toolbar"]))
        .unwrap()
        .id;
    // Reliable two-step path via the menu.
    for _ in 0..8 {
        a.record(&home, &act("click", "button:File"), &menu, true)
            .unwrap();
        a.record(&menu, &act("click", "button:Export"), &dlg, true)
            .unwrap();
    }
    // Unreliable shortcut: Ctrl+E works 1 time in 5.
    a.record(&home, &act("key", "ctrl+e"), &dlg, true).unwrap();
    for _ in 0..4 {
        a.record(&home, &act("key", "ctrl+e"), &dlg, false).unwrap();
    }
    a.record(&home, &act("click", "button:Toolbar"), &toolbar, true)
        .unwrap();
    let r = a
        .plan(&home, &dlg, DEFAULT_MIN_RELIABILITY)
        .unwrap()
        .unwrap();
    assert_eq!(
        r.steps.len(),
        2,
        "reliable menu route beats the flaky shortcut: {r:?}"
    );
    assert_eq!(r.steps[0].action, act("click", "button:File"));
    assert!(r.probability > 0.8);
    // Already there.
    assert!(a.plan(&dlg, &dlg, 0.2).unwrap().unwrap().steps.is_empty());
    // No route back.
    assert!(a.plan(&dlg, &home, 0.2).unwrap().is_none());
    // Labels.
    a.label(&dlg, "export dialog").unwrap();
    assert_eq!(
        a.find_label("ed", "export dialog").unwrap().as_deref(),
        Some(dlg.as_str())
    );
    assert_eq!(
        a.label(&home, "export dialog").err().unwrap().0,
        "label_taken"
    );
    let st = a.stats().unwrap();
    assert_eq!((st.apps, st.states, st.labelled), (1, 4, 1));
    let aff = a.affordances(&home).unwrap();
    assert_eq!(aff[0].action, act("click", "button:File"));
}

/// Simulated app: a deterministic tree of screens. Mechanism check only (real apps: EMB-PC-1).
/// Compares actions needed to reach each screen with a learned atlas vs breadth-first exploration
/// from home (each exploration step = one action + one look).
#[test]
fn simulated_app_route_vs_exploration() {
    // 40 screens; screen i has buttons to 3*i+1..3*i+3 (a menu tree) and "back" to its parent.
    let n = 40usize;
    let children = |i: usize| (1..=3).map(move |k| 3 * i + k).filter(move |&c| c < n);
    let a = Atlas::memory().unwrap();
    let ids: Vec<String> = (0..n)
        .map(|i| {
            a.observe_tree(
                "sim",
                &screen(
                    &format!("Screen{}", (b'A' + (i % 26) as u8) as char),
                    &[&format!("s{}", "x".repeat(i + 1))],
                ),
            )
            .unwrap()
            .id
        })
        .collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), n);
    // Learning session: the agent explored once and recorded every edge.
    for i in 0..n {
        for c in children(i) {
            a.record(
                &ids[i],
                &act("click", &format!("button:to{c}")),
                &ids[c],
                true,
            )
            .unwrap();
            a.record(&ids[c], &act("click", "button:back"), &ids[i], true)
                .unwrap();
        }
    }
    let mut planned = 0usize;
    let mut explored = 0usize;
    for goal in 1..n {
        planned += a
            .plan(&ids[0], &ids[goal], 0.2)
            .unwrap()
            .unwrap()
            .steps
            .len();
        // BFS exploration: count actions taken until the goal screen is seen (expanding = trying every button).
        let mut q = VecDeque::from([0usize]);
        let mut seen = HashSet::from([0usize]);
        let mut actions = 0usize;
        'bfs: while let Some(s) = q.pop_front() {
            for c in children(s) {
                actions += 2; // go there and come back to continue the search
                if c == goal {
                    break 'bfs;
                }
                if seen.insert(c) {
                    q.push_back(c);
                }
            }
        }
        explored += actions;
    }
    println!("EMB-1 simulated app: planned actions {planned}, exploration actions {explored}, ratio {:.1}x", explored as f64 / planned as f64);
    assert!(
        planned * 3 < explored,
        "planning must need far fewer actions than exploring"
    );
}
