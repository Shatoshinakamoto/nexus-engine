//! File: crates/nexus-embodb/tests/pack.rs
//!
//! Purpose: EMB-14/15 signed pack tests. Machine A learns an app and compiles a skill; it exports a signed pack;
//! machine B (empty) imports it, can plan the route and run the skill without exploring; peer counts are capped
//! and local evidence wins; labels travel only on request; one segment verifies alone against the signed root.
//!
//! Security tests: CWE-347 (tampered head, segment, signature, swapped key refused), CWE-345 (untrusted publisher
//! refused, own key accepted), CWE-20 (state outside the declared apps, edge to an unknown state, bad ids
//! refused, nothing written), CWE-400 (oversize file refused), CWE-732 (key and pack files 0600), CWE-359
//! (labels absent unless opted in).

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::pack::{self, Pack, PEER_COUNT_CAP};
use nexus_embodb::skills::{RunStatus, SkillLibrary};
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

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

const SCREENS: [(&str, &[&str]); 4] = [
    ("Home", &["File"]),
    ("Home", &["File", "Export"]),
    ("Export", &["Format", "OK"]),
    ("Done", &[]),
];

fn acts() -> [Action; 3] {
    [
        act("click", "button:File"),
        act("click", "button:Export"),
        act("click", "button:OK"),
    ]
}

/// Machine A: learns the app with `times` successful runs, labels two screens, compiles a skill.
fn machine_a(times: usize) -> (Atlas, SkillLibrary, Vec<String>) {
    let a = Atlas::memory().unwrap();
    let ids: Vec<String> = SCREENS
        .iter()
        .map(|(t, b)| a.observe_tree("ed", &screen(t, b)).unwrap().id)
        .collect();
    for _ in 0..times {
        for (k, ac) in acts().iter().enumerate() {
            a.record(&ids[k], ac, &ids[k + 1], true).unwrap();
        }
    }
    a.label(&ids[0], "home").unwrap();
    a.label(&ids[3], "my private name").unwrap();
    // Another app that must not travel.
    a.observe_tree("other", &screen("Secret app", &["X"]))
        .unwrap();
    let lib = SkillLibrary::memory().unwrap();
    lib.compile(&a, "export", &ids[0], &ids[3], 2).unwrap();
    (a, lib, ids)
}

fn key() -> Ed25519KeyPair {
    let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap()
}

fn apps() -> Vec<String> {
    vec!["ed".to_string()]
}

#[test]
fn peer_uses_pack_without_exploring() {
    let (a, lib, ids) = machine_a(10);
    let k = key();
    let p = pack::export(Some(&a), Some(&lib), &apps(), false, &k, None).unwrap();
    let pubk = pack::public_key_hex(&k);
    let trusted = [pubk.clone()];

    // Machine B: empty databases. Before the import it cannot plan.
    let b = Atlas::memory().unwrap();
    let mut bl = SkillLibrary::memory().unwrap();
    assert!(
        b.plan(&ids[0], &ids[3], 0.2).is_err() || b.plan(&ids[0], &ids[3], 0.2).unwrap().is_none()
    );
    let rep = pack::import(&p, &trusted, None, Some(&b), Some(&bl), None).unwrap();
    let ai = rep.atlas.clone().unwrap();
    assert_eq!(ai.states_added, 4, "only the declared app's states");
    assert_eq!(ai.edges_added, 3);
    assert_eq!(ai.labels_added, 0, "labels stay home unless asked");
    assert_eq!(rep.skills_added, vec!["export".to_string()]);
    assert_eq!(rep.publisher, pubk);

    // B plans the route straight away.
    let route = b
        .plan(&ids[0], &ids[3], 0.2)
        .unwrap()
        .expect("route from the pack");
    assert_eq!(route.steps.len(), 3);
    // Peer counts are capped: 10 successes arrive as PEER_COUNT_CAP.
    assert_eq!(
        b.edge_counts(&ids[0], &acts()[0], &ids[1]).unwrap(),
        (PEER_COUNT_CAP, 0)
    );
    // And B runs the imported skill, each step checked against its own screen.
    let mut step = bl.begin("export", &ids[0], Default::default()).unwrap();
    for k in 0..3 {
        match bl.observe(&b, &step.run, &ids[k + 1]).unwrap() {
            RunStatus::Next(n) => step = n,
            RunStatus::Done { .. } => assert_eq!(k, 2),
            other => panic!("unexpected {other:?}"),
        }
    }
    // Nothing from the other app arrived.
    assert_eq!(b.stats().unwrap().apps, 1);

    // B never re-publishes A's knowledge under its own key (EMB-15).
    let kb = key();
    let again = pack::export(Some(&b), Some(&bl), &apps(), true, &kb, None).unwrap();
    let seg: serde_json::Value = serde_json::from_str(&again.segments["atlas"]).unwrap();
    assert_eq!(
        (
            seg["states"].as_array().unwrap().len(),
            seg["edges"].as_array().unwrap().len()
        ),
        (0, 0)
    );
    assert!(!again.segments["skills"].contains("export"));
    // Once B sees the screens and tries the first step itself, its own outcome replaces the peer's prior and
    // that edge (only) becomes B's to share.
    for (t, bt) in SCREENS.iter().take(2) {
        b.observe_tree("ed", &screen(t, bt)).unwrap();
    }
    b.record(&ids[0], &acts()[0], &ids[1], true).unwrap();
    assert_eq!(b.edge_counts(&ids[0], &acts()[0], &ids[1]).unwrap(), (1, 0));
    let again = pack::export(Some(&b), Some(&bl), &apps(), false, &kb, None).unwrap();
    let seg: serde_json::Value = serde_json::from_str(&again.segments["atlas"]).unwrap();
    assert_eq!(
        (
            seg["states"].as_array().unwrap().len(),
            seg["edges"].as_array().unwrap().len()
        ),
        (2, 1)
    );
}

#[test]
fn local_evidence_wins_and_labels_only_on_request() {
    let (a, lib, ids) = machine_a(5);
    let k = key();
    let pubk = pack::public_key_hex(&k);
    // B already knows the first screen pair, with one failure of its own.
    let b = Atlas::memory().unwrap();
    for (t, bt) in SCREENS.iter().take(2) {
        b.observe_tree("ed", &screen(t, bt)).unwrap();
    }
    b.record(&ids[0], &acts()[0], &ids[1], false).unwrap();
    b.label(&ids[0], "start").unwrap();
    let p = pack::export(Some(&a), Some(&lib), &apps(), true, &k, None).unwrap();
    assert!(p.segments["atlas"].contains("my private name"));
    let rep = pack::import(
        &p,
        &[pubk],
        None,
        Some(&b),
        None,
        Some(&["atlas".to_string()]),
    )
    .unwrap();
    let ai = rep.atlas.unwrap();
    assert_eq!(
        (ai.states_added, ai.edges_added, ai.edges_kept_local),
        (2, 2, 1)
    );
    // The local edge kept its own counts (0 ok, 1 fail), not the peer's 5 successes.
    assert_eq!(b.edge_counts(&ids[0], &acts()[0], &ids[1]).unwrap(), (0, 1));
    // The local label stays; the free one ("my private name") was added.
    assert_eq!(ai.labels_added, 1);
    assert_eq!(
        b.find_label("ed", "start").unwrap().as_deref(),
        Some(ids[0].as_str())
    );
    assert!(rep.skills_added.is_empty(), "skills were not asked for");
}

#[test]
fn signatures_publishers_and_merkle_root() {
    let (a, lib, _) = machine_a(3);
    let k = key();
    let pubk = pack::public_key_hex(&k);
    let trusted = [pubk.clone()];
    let p = pack::export(Some(&a), Some(&lib), &apps(), false, &k, None).unwrap();
    let b = || Atlas::memory().unwrap();
    let imp = |p: &Pack, t: &[String], own: Option<&str>| {
        let bb = b();
        pack::import(
            p,
            t,
            own,
            Some(&bb),
            Some(&SkillLibrary::memory().unwrap()),
            None,
        )
        .map(|_| bb.stats().unwrap().states)
    };
    // Untrusted publisher refused; own key accepted.
    assert_eq!(imp(&p, &[], None).unwrap_err().0, "untrusted_publisher");
    assert_eq!(imp(&p, &[], Some(&pubk)).unwrap(), 4);
    // Tampered segment: digest mismatch, nothing written.
    let mut t = p.clone();
    t.segments.insert(
        "atlas".into(),
        t.segments["atlas"].replace("\"ok\":3", "\"ok\":9"),
    );
    assert_eq!(imp(&t, &trusted, None).unwrap_err().0, "bad_pack");
    // Tampered head (e.g. a new digest for the tampered segment) breaks the signature.
    let mut t = p.clone();
    t.head = t
        .head
        .replace("\"apps\":[\"ed\"]", "\"apps\":[\"ed\",\"other\"]");
    assert_eq!(imp(&t, &trusted, None).unwrap_err().0, "bad_pack");
    // A different key re-signing a changed head is just an untrusted publisher.
    let k2 = key();
    let mut t = p.clone();
    t.public_key = pack::public_key_hex(&k2);
    t.signature = hex::encode(k2.sign(t.head.as_bytes()).as_ref());
    assert_eq!(
        imp(&t, &trusted, None).unwrap_err().0,
        "untrusted_publisher"
    );
    // Bad signature text.
    let mut t = p.clone();
    t.signature = "00".repeat(64);
    assert_eq!(imp(&t, &trusted, None).unwrap_err().0, "bad_pack");
    // One segment alone verifies against the signed root (a peer fetched only `skills`).
    let mut only = p.clone();
    only.segments.remove("atlas");
    let h = pack::verify_head(&only, &trusted, None).unwrap();
    pack::verify_segment(&h, "skills", &only.segments["skills"]).unwrap();
    assert_eq!(
        pack::verify_segment(&h, "skills", &p.segments["atlas"])
            .unwrap_err()
            .0,
        "bad_pack"
    );
    // Merkle root: order and content sensitive.
    let d = [1u8; 32];
    let e = [2u8; 32];
    let r1 = pack::merkle_root(&[("atlas".into(), d), ("skills".into(), e)]);
    let r2 = pack::merkle_root(&[("atlas".into(), e), ("skills".into(), d)]);
    assert_ne!(r1, r2);
    assert_ne!(
        pack::merkle_root(&[("atlas".into(), d)]),
        pack::merkle_root(&[("skills".into(), d)])
    );
}

/// Builds a correctly signed pack around a hand-made atlas segment (a hostile publisher we trust).
fn signed_with(seg: &str, apps: &[&str], k: &Ed25519KeyPair) -> Pack {
    let digest = nexus_embodb::store::sha256_hex(seg.as_bytes());
    let mut d = [0u8; 32];
    d.copy_from_slice(&hex::decode(&digest).unwrap());
    let head = pack::Head {
        format: pack::FORMAT.to_string(),
        created_at: 1,
        apps: apps.iter().map(|app| (*app).to_string()).collect(),
        segments: vec![pack::SegmentRef {
            name: "atlas".to_string(),
            bytes: seg.len() as u64,
            sha256: digest,
        }],
        merkle_scheme: pack::MERKLE_SCHEME.to_string(),
        merkle_root: hex::encode(pack::merkle_root(&[("atlas".into(), d)])),
        app_fps: Vec::new(),
    };
    let head = serde_json::to_string(&head).unwrap();
    Pack {
        signature: hex::encode(k.sign(head.as_bytes()).as_ref()),
        public_key: pack::public_key_hex(k),
        head,
        segments: [("atlas".to_string(), seg.to_string())]
            .into_iter()
            .collect(),
        // An Ed25519-only (envelope v1) pack: old packs still verify (NTI-106).
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    }
}

#[test]
fn trusted_but_hostile_content_refused_whole() {
    let k = key();
    let t = [pack::public_key_hex(&k)];
    let id = "0123456789abcdef0123456789abcdef";
    let id2 = "fedcba9876543210fedcba9876543210";
    let st = |id: &str, app: &str| {
        format!(
            r#"{{"id":"{id}","app":"{app}","source":"tree","dhash":null,"nodes":3,"label":null}}"#
        )
    };
    let cases = [
        // State outside the declared apps.
        format!(r#"{{"states":[{}],"edges":[]}}"#, st(id, "other")),
        // Bad id.
        format!(r#"{{"states":[{}],"edges":[]}}"#, st("../../x", "ed")),
        // Edge to a state the pack does not carry.
        format!(
            r#"{{"states":[{}],"edges":[{{"from":"{id}","action":"click|button:A","to":"{id2}","ok":1,"fail":0}}]}}"#,
            st(id, "ed")
        ),
        // Unknown action kind.
        format!(
            r#"{{"states":[{},{}],"edges":[{{"from":"{id}","action":"shell|rm -rf","to":"{id2}","ok":1,"fail":0}}]}}"#,
            st(id, "ed"),
            st(id2, "ed")
        ),
        // Negative counts.
        format!(
            r#"{{"states":[{},{}],"edges":[{{"from":"{id}","action":"click|b","to":"{id2}","ok":-5,"fail":0}}]}}"#,
            st(id, "ed"),
            st(id2, "ed")
        ),
        // Unknown field.
        r#"{"states":[],"edges":[],"sql":"DROP TABLE states"}"#.to_string(),
        // Pixel state without a hash.
        format!(
            r#"{{"states":[{}],"edges":[]}}"#,
            st(id, "ed").replace("\"tree\"", "\"pixels\"")
        ),
    ];
    for seg in cases.iter() {
        let b = Atlas::memory().unwrap();
        let p = signed_with(seg, &["ed"], &k);
        assert_eq!(
            pack::import(&p, &t, None, Some(&b), None, None)
                .unwrap_err()
                .0,
            "bad_pack",
            "{seg}"
        );
        assert_eq!(b.stats().unwrap().states, 0, "nothing written: {seg}");
    }
    // A future head time is refused.
    let seg = format!(r#"{{"states":[{}],"edges":[]}}"#, st(id, "ed"));
    let mut p = signed_with(&seg, &["ed"], &k);
    p.head = p
        .head
        .replace("\"created_at\":1", "\"created_at\":99999999999999");
    p.signature = hex::encode(k.sign(p.head.as_bytes()).as_ref());
    assert_eq!(pack::verify_head(&p, &t, None).unwrap_err().0, "bad_pack");
    // The same valid segment imports.
    let b = Atlas::memory().unwrap();
    pack::import(
        &signed_with(&seg, &["ed"], &k),
        &t,
        None,
        Some(&b),
        None,
        None,
    )
    .unwrap();
    assert_eq!(b.stats().unwrap().states, 1);
}

#[test]
fn files_keys_and_cli() {
    let dir = std::env::temp_dir().join(format!("embodb-pack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let k = pack::load_or_create_key(&dir).unwrap();
    let k_again = pack::load_or_create_key(&dir).unwrap();
    assert_eq!(pack::public_key_hex(&k), pack::public_key_hex(&k_again));
    let (a, lib, _) = machine_a(3);
    let p = pack::export(Some(&a), Some(&lib), &apps(), false, &k, None).unwrap();
    let f = dir.join("ed.nxemb");
    pack::write_file(&f, &p).unwrap();
    assert_eq!(
        pack::write_file(&f, &p).unwrap_err().0,
        "io",
        "never overwrites"
    );
    assert_eq!(pack::read_file(&f).unwrap(), p);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in [pack::KEY_FILE, "ed.nxemb"] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
        // A link in place of the key is refused.
        let d2 = dir.join("k2");
        std::fs::create_dir_all(&d2).unwrap();
        std::os::unix::fs::symlink(dir.join(pack::KEY_FILE), d2.join(pack::KEY_FILE)).unwrap();
        assert_eq!(pack::load_or_create_key(&d2).err().unwrap().0, "io");
    }
    #[cfg(windows)]
    {
        // SECURITY (CWE-732): the key and pack carry one non-inherited ACE for the current user only. icacls
        // marks inherited entries "(I)". The group names are the English ones (an English Windows install).
        for name in [pack::KEY_FILE, "ed.nxemb"] {
            let out = std::process::Command::new("icacls")
                .arg(dir.join(name))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            assert!(out.status.success(), "{text}");
            assert!(!text.contains("(I)"), "inherited ACE on {name}: {text}");
            for group in ["Authenticated Users", "BUILTIN\\Users", "Everyone"] {
                assert!(!text.contains(group), "{group} on {name}: {text}");
            }
            assert!(text.contains("(F)"), "owner full control on {name}: {text}");
        }
    }
    // A missing key folder is created on first use (PC run 2026-12-09 found `io` here).
    let nested = dir.join("new").join("keys");
    let k3 = pack::load_or_create_key(&nested).unwrap();
    #[cfg(windows)]
    {
        // SECURITY: a key folder the loader created is owner-only too, so the key cannot be swapped (CWE-732).
        let out = std::process::Command::new("icacls")
            .arg(&nested)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success(), "{text}");
        for group in ["Authenticated Users", "BUILTIN\\Users", "Everyone"] {
            assert!(!text.contains(group), "{group} on key folder: {text}");
        }
    }
    assert_eq!(
        pack::public_key_hex(&k3),
        pack::public_key_hex(&pack::load_or_create_key(&nested).unwrap())
    );
    // Oversize file refused before parsing.
    let big = dir.join("big.nxemb");
    let fh = std::fs::File::create(&big).unwrap();
    fh.set_len(pack::MAX_PACK_BYTES + 1).unwrap();
    assert_eq!(pack::read_file(&big).unwrap_err().0, "too_large");

    // CLI: verify with the own key folder, then import into fresh files.
    let exe = env!("CARGO_BIN_EXE_nexus-embodb");
    let out = std::process::Command::new(exe)
        .args([
            "pack-verify",
            "--in",
            f.to_str().unwrap(),
            "--key-dir",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["apps"], serde_json::json!(["ed"]));
    let out = std::process::Command::new(exe)
        .args(["pack-verify", "--in", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "untrusted without --trust or own key"
    );
    let out = std::process::Command::new(exe)
        .args([
            "pack-import",
            "--in",
            f.to_str().unwrap(),
            "--trust",
            &pack::public_key_hex(&k),
            "--atlas",
            dir.join("b-atlas.db").to_str().unwrap(),
            "--skills",
            dir.join("b-skills.db").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["skills_added"], serde_json::json!(["export"]));
    assert_eq!(v["atlas"]["states_added"], 4);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Flips one hex digit at `i` (keeps it valid lowercase hex).
fn flip(s: &str, i: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}

/// NTI-106: packs signed with the machine's ML-DSA-65 key are hybrid (envelope v2): both signatures needed, the pq
/// fields survive the file round trip, stripping them is no downgrade, and old (v1) packs still verify unless the
/// person requires post-quantum signatures (CWE-347, FIPS 204).
#[test]
fn hybrid_packs_need_both_signatures_and_old_packs_still_verify() {
    use nexus_pq_sign::Policy;
    let on = Policy { require_pq: true };
    let off = Policy { require_pq: false };
    let dir = std::env::temp_dir().join(format!("embodb-nti106-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let k = pack::load_or_create_key(&dir).unwrap();
    let q = pack::load_or_create_pq_key(&dir).unwrap();
    let (a, lib, ids) = machine_a(10);
    let p = pack::export(Some(&a), Some(&lib), &apps(), false, &k, Some(&q)).unwrap();
    let trusted = [pack::public_key_hex(&k)];
    assert_eq!(p.pq_alg.as_deref(), Some("ml-dsa-65"));
    assert_eq!(
        p.pq_public_key.as_deref(),
        Some(q.public_key_hex().as_str())
    );
    assert!(pack::verify_head_with(&p, &trusted, None, on).is_ok());

    // The file keeps the pq fields; a v2 pack imports and the peer can plan without exploring.
    let f = dir.join("hybrid.nxpack");
    pack::write_file(&f, &p).unwrap();
    let back = pack::read_file(&f).unwrap();
    assert_eq!(back, p);
    let b = Atlas::memory().unwrap();
    let bl = SkillLibrary::memory().unwrap();
    pack::import(&back, &trusted, None, Some(&b), Some(&bl), None).unwrap();
    assert!(b.plan(&ids[0], &ids[3], 0.2).unwrap().is_some());

    // Either broken signature refuses the pack; so do stripping and a partial pq field set.
    let bad_pq = Pack {
        pq_signature: Some(flip(p.pq_signature.as_ref().unwrap(), 33)),
        ..p.clone()
    };
    assert_eq!(
        pack::verify_head_with(&bad_pq, &trusted, None, off)
            .unwrap_err()
            .0,
        "bad_pack"
    );
    let bad_ed = Pack {
        signature: flip(&p.signature, 9),
        ..p.clone()
    };
    assert_eq!(
        pack::verify_head_with(&bad_ed, &trusted, None, off)
            .unwrap_err()
            .0,
        "bad_pack"
    );
    let stripped = Pack {
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
        ..p.clone()
    };
    assert_eq!(
        pack::verify_head_with(&stripped, &trusted, None, off)
            .unwrap_err()
            .0,
        "bad_pack"
    );
    let partial = Pack {
        pq_alg: None,
        ..p.clone()
    };
    assert_eq!(
        pack::verify_head_with(&partial, &trusted, None, off)
            .unwrap_err()
            .0,
        "bad_pack"
    );

    // An old pack (Ed25519 over the bare head) still verifies, and is refused only when pq is required.
    let v1 = pack::export(Some(&a), Some(&lib), &apps(), false, &k, None).unwrap();
    assert!(v1.pq_alg.is_none());
    assert!(!serde_json::to_string(&v1).unwrap().contains("pq_"));
    assert!(pack::verify_head_with(&v1, &trusted, None, off).is_ok());
    assert_eq!(
        pack::verify_head_with(&v1, &trusted, None, on)
            .unwrap_err()
            .0,
        "pq_required"
    );

    // The ML-DSA-65 key file is owner-only and stable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(pack::PQ_KEY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(
        pack::load_or_create_pq_key(&dir).unwrap().key_id(),
        q.key_id()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// ENW-29: a pack written by an NXDB body with one intent-tagged and one untagged skill (shared vector, copied from
/// nexus-database `crates/nxdb/tests/data/enw29-intent-pack-vectors.json`). nexus-embodb verifies and imports it,
/// keeps the tag and re-exports both skills byte for byte; a changed tag breaks the digest; an off-menu word is refused.
#[test]
fn enw29_intent_tagged_pack_from_nxdb() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("data/enw29-intent-pack-vectors.json")).unwrap();
    let p: Pack = serde_json::from_value(doc["pack"].clone()).unwrap();
    let trusted = vec![doc["publisher"].as_str().unwrap().to_string()];
    let (b, bl) = (Atlas::memory().unwrap(), SkillLibrary::memory().unwrap());
    let rep = pack::import(&p, &trusted, None, Some(&b), Some(&bl), None).unwrap();
    assert_eq!(rep.skills_added.len(), 2);
    for (name, want) in doc["intents"].as_object().unwrap() {
        assert_eq!(
            bl.get(name).unwrap().unwrap().intent.as_deref(),
            want.as_str(),
            "{name}"
        );
        assert_eq!(bl.export(name).unwrap(), doc["exports"][name], "{name}");
    }
    // SECURITY: the tag is digested content (CWE-345) and a menu word (CWE-20).
    let mut tampered = doc["exports"]["save-as"].clone();
    tampered["skill"]["intent"] = "read".into();
    let fresh = SkillLibrary::memory().unwrap();
    assert_eq!(
        fresh.import(&b, &tampered).unwrap_err().0,
        "digest_mismatch"
    );
    let (a, lib, ids) = machine_a(2);
    assert_eq!(
        lib.compile_tagged(&a, "x", &ids[0], &ids[3], 2, Some("pay"))
            .unwrap_err()
            .0,
        "bad_intent"
    );
    let k = lib
        .compile_tagged(&a, "y", &ids[0], &ids[3], 2, Some("navigate"))
        .unwrap();
    assert_eq!(k.intent.as_deref(), Some("navigate"));
    lib.forget("y").unwrap();
    assert!(lib.get("y").unwrap().is_none());
}

/// NXDB-101 regression: pack headers refuse free-text or oversized app IDs (in both export and verify_head),
/// and peer-imported edges (tracked in `peer_edges`) never count as local proof for SkillLibrary or Competence.
#[test]
fn nxdb101_bad_app_id_rejected_and_peer_edges_not_local_proof() {
    use nexus_embodb::competence::Competence;
    use nexus_embodb::pack_v2;

    let (a, lib, ids) = machine_a(5);
    let k = key();

    // 1. Both pack v1 and v2 export refuse invalid or oversized app IDs even without atlas export.
    for bad_app in [
        "bad app!",
        "app/slash",
        &"a".repeat(65),
        &"z".repeat(70_000),
    ] {
        assert_eq!(
            pack::export(None, Some(&lib), &[bad_app.to_string()], false, &k, None)
                .unwrap_err()
                .0,
            "bad_app"
        );
        assert_eq!(
            pack_v2::export(
                &[bad_app.to_string()],
                std::collections::BTreeMap::new(),
                &pack_v2::V2Content::default(),
                &k,
                None,
                1_796_000_000_000,
            )
            .unwrap_err()
            .0,
            "bad_app"
        );
    }

    // 2. Signed canonical v1 head carrying an invalid app ID passes signature verification and is refused by check_app.
    let valid = pack::export(Some(&a), Some(&lib), &apps(), false, &k, None).unwrap();
    let mut head: pack::Head = serde_json::from_str(&valid.head).unwrap();
    head.apps = vec!["bad app!".into()];
    let bad_head = serde_json::to_string(&head).unwrap();
    let sig = nexus_pq_sign::hybrid::sign(pack::SIG_DOMAIN, &k, None, bad_head.as_bytes()).unwrap();
    let forged = Pack {
        head: bad_head,
        public_key: sig.public_key,
        signature: sig.signature,
        segments: valid.segments.clone(),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
    };
    let trusted = [pack::public_key_hex(&k)];
    assert_eq!(
        pack::verify_head(&forged, &trusted, None).unwrap_err().0,
        "bad_pack"
    );

    // 3. Peer-only imported edges never count as local proof in compile, suggest, or competence seeding.
    let b = Atlas::memory().unwrap();
    let bl = SkillLibrary::memory().unwrap();
    pack::import(
        &valid,
        &trusted,
        None,
        Some(&b),
        None,
        Some(&["atlas".to_string()]),
    )
    .unwrap();
    let acts_v = acts();
    // Peer counts exist (capped at PEER_COUNT_CAP = 3), while local_edge_counts stay (0, 0).
    assert_eq!(
        b.edge_counts(&ids[0], &acts_v[0], &ids[1]).unwrap(),
        (PEER_COUNT_CAP, 0)
    );
    assert_eq!(
        b.local_edge_counts(&ids[0], &acts_v[0], &ids[1]).unwrap(),
        (0, 0)
    );
    assert_eq!(
        bl.compile(&b, "from-peer", &ids[0], &ids[3], 1)
            .unwrap_err()
            .0,
        "not_proven"
    );
    assert!(bl.suggest(&b, "ed", 1).unwrap().is_empty());

    let comp = Competence::memory().unwrap();
    assert_eq!(comp.seed_from_atlas(&b, "ed", &ids).unwrap(), 3);
    let peer_only = comp.assess("app:ed").unwrap();
    assert_eq!(
        (peer_only.successes, peer_only.total, peer_only.advice),
        (0.0, 0.0, "ask_person"),
        "peer edges must not seed local app competence"
    );

    // Once B locally observes every step twice, local_edge_counts reflect it and compile/competence succeed.
    for _ in 0..2 {
        for (idx, ac) in acts_v.iter().enumerate() {
            b.record(&ids[idx], ac, &ids[idx + 1], true).unwrap();
        }
    }
    assert_eq!(
        b.local_edge_counts(&ids[0], &acts_v[0], &ids[1]).unwrap(),
        (2, 0)
    );
    assert!(bl.compile(&b, "local-now", &ids[0], &ids[3], 2).is_ok());
    comp.seed_from_atlas(&b, "ed", &ids).unwrap();
    let app_ass = comp.assess("app:ed").unwrap();
    assert!(
        app_ass.total > 5.99 && (app_ass.successes - app_ass.total).abs() < 1e-9,
        "unexpected local competence: {app_ass:?}"
    );
}
