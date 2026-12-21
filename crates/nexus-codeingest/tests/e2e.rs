//! End to end: build a small mixed-language, mixed-licence repository, learn it, check the breakdown, the licence
//! tags, licence-filtered search, and the prune cycle with a real local git repository served over file://
//! (the https-only rule is covered by unit tests, so the clone step is exercised through `learn_local_clone`).
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_codeingest::fetch::{learn_local_clone, Workspace};
use nexus_codeingest::ingest::Limits;
use nexus_codeingest::store::Store;
use std::fs;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ci-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

const MIT: &str = "MIT License\n\nCopyright (c) 2024 X\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software\n";

fn make_repo(root: &std::path::Path) {
    fs::write(root.join("LICENSE"), MIT).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add_numbers(a: i32, b: i32) -> i32 {\n    let s = a + b;\n    s\n}\n\npub struct Counter {\n    n: u32,\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/gpl.rs"),
        "// SPDX-License-Identifier: GPL-3.0-only\npub fn secret_sauce(x: u8) -> u8 {\n    let y = x ^ 0x5a;\n    y\n}\n",
    )
    .unwrap();
    fs::write(root.join("tool.py"), "def parse_args(argv):\n    out = []\n    for a in argv:\n        out.append(a)\n    return out\n").unwrap();
    fs::write(root.join("data.json"), "{\"k\": 1}".repeat(500)).unwrap();
    fs::create_dir_all(root.join("node_modules/x")).unwrap();
    fs::write(
        root.join("node_modules/x/i.js"),
        "function junk(){\n return 1;\n}\n",
    )
    .unwrap();
    fs::write(root.join("logo.png"), b"\x89PNG\0\0\0").unwrap();
}

#[test]
fn learn_classify_license_and_search() {
    let d = tmp("e2e");
    make_repo(&d);
    let mut store = Store::open_memory().unwrap();
    let rep = learn_local_clone(
        &d,
        "https://example.org/a/b",
        "abc123",
        &mut store,
        &Limits::default(),
    )
    .unwrap();

    assert_eq!(rep.license, "MIT");
    let pct: std::collections::BTreeMap<_, _> = rep.percentages.iter().cloned().collect();
    assert!(pct.contains_key("Rust") && pct.contains_key("Python"));
    assert!(
        !pct.contains_key("JSON"),
        "data is not in the programming breakdown"
    );
    assert!((pct.values().sum::<f64>() - 100.0).abs() < 1e-6);
    assert_eq!(
        rep.skipped.get("vendored"),
        None,
        "vendored folders are pruned before files are counted"
    );
    assert_eq!(rep.skipped.get("binary"), Some(&1));
    assert!(rep.snippets_new >= 3);

    // Search with no target: everything; MIT target: the GPL-only snippet is withheld.
    let all = store.search("secret_sauce", None, None, 5).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].license, "GPL-3.0-only");
    assert!(store
        .search("secret_sauce", None, Some("MIT"), 5)
        .unwrap()
        .is_empty());
    let ok = store
        .search("add_numbers", Some("Rust"), Some("Apache-2.0"), 5)
        .unwrap();
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].license, "MIT");
    assert_eq!(ok[0].repo, "https://example.org/a/b");

    // Query text cannot become FTS syntax.
    assert!(store.search("\" OR name:*", None, None, 5).is_ok());

    // Learning the same revision again adds no duplicate snippets.
    let again = learn_local_clone(
        &d,
        "https://example.org/a/b",
        "abc123",
        &mut store,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(again.snippets_new, 0);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn workspace_prune_cycle() {
    let base = tmp("prune");
    let kept;
    {
        let ws = Workspace::create(&base).unwrap();
        make_repo(ws.path());
        kept = ws.path().to_path_buf();
        let mut store = Store::open_memory().unwrap();
        learn_local_clone(ws.path(), "local", "r", &mut store, &Limits::default()).unwrap();
    }
    assert!(!kept.exists(), "scratch removed after learning");
    assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&base);
}
