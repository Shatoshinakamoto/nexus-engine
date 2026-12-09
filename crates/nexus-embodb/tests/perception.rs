//! File: crates/nexus-embodb/tests/perception.rs
//!
//! Purpose: EMB-6 / EMB-8 / EMB-10 / EMB-11 tests: surprising keyframes only, recall with links, sound
//! fingerprints recognise labelled chimes under noise and reject others, competence advice (conservative,
//! decays, seeded from atlas and skills), associative recall and named trails.
//!
//! Security tests: CWE-359 (no pixels / audio in the episode file), CWE-20 (bad refs, streams, domains), CWE-770
//! (session window bounded).

use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::competence::{wilson_lower, Competence};
use nexus_embodb::episodes::{fingerprint, Episodes};
use nexus_embodb::skills::SkillLibrary;
use nexus_embodb::trails::{TrailStep, Trails};

fn frame(seed: u8, noise: u8) -> Vec<u8> {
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
fn keyframes_only_when_surprising() {
    let dir = std::env::temp_dir().join(format!("embodb-ep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ep.db");
    let _ = std::fs::remove_file(&path);
    let e = Episodes::open(&path).unwrap();
    let first = e
        .see(
            "screen0",
            &frame(1, 0),
            64,
            48,
            None,
            Some(7),
            Some("opened the build log"),
        )
        .unwrap();
    assert!(first.kept && first.surprise == 64);
    // 50 nearly identical frames: none kept.
    for k in 0..50 {
        assert!(
            !e.see(
                "screen0",
                &frame(1, (k % 4) as u8),
                64,
                48,
                None,
                None,
                None
            )
            .unwrap()
            .kept
        );
    }
    let change = e
        .see(
            "screen0",
            &frame(2, 0),
            64,
            48,
            None,
            None,
            Some("error dialog appeared"),
        )
        .unwrap();
    assert!(change.kept);
    assert_eq!(e.count("screen0").unwrap(), 2);
    // Recall: a later noisy look at the first screen finds it with its links.
    let hits = e.recall(&frame(1, 3), 64, 48, 6, 5).unwrap();
    assert_eq!(hits[0].task, Some(7));
    assert_eq!(hits[0].note.as_deref(), Some("opened the build log"));
    assert_eq!(
        e.see("bad stream!", &frame(1, 0), 64, 48, None, None, None)
            .err()
            .unwrap()
            .0,
        "bad_stream"
    );
    assert_eq!(
        e.see("s", &frame(1, 0), 64, 48, Some("not-a-state"), None, None)
            .err()
            .unwrap()
            .0,
        "bad_note"
    );
    drop(e);
    // No pixel rows in the file: the 64-byte first row of frame 2 never appears.
    let raw = std::fs::read(&path).unwrap();
    let row = &frame(2, 0)[64 * 10..64 * 11];
    assert!(!raw.windows(64).any(|w| w == row));
    let _ = std::fs::remove_dir_all(&dir);
}

fn tones(freqs: &[(f64, f64)], secs: f64, sr: u32, noise: f64, seed: u32) -> Vec<i16> {
    let mut s = seed;
    (0..(secs * sr as f64) as usize)
        .map(|i| {
            let t = i as f64 / sr as f64;
            let mut v: f64 = freqs
                .iter()
                .map(|(f, a)| a * (2.0 * std::f64::consts::PI * f * t).sin())
                .sum();
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            v += noise * ((s as f64 / u32::MAX as f64) * 2.0 - 1.0);
            (v * 10000.0).clamp(-32768.0, 32767.0) as i16
        })
        .collect()
}

#[test]
fn sound_events_recognised() {
    let sr = 16_000;
    let e = Episodes::memory().unwrap();
    let chime = tones(
        &[(880.0, 1.0), (1320.0, 0.6), (2640.0, 0.3)],
        1.5,
        sr,
        0.0,
        1,
    );
    let alarm = tones(
        &[(400.0, 1.0), (3100.0, 0.8), (5200.0, 0.5)],
        1.5,
        sr,
        0.0,
        2,
    );
    e.learn_sound("build finished chime", &chime, sr).unwrap();
    e.learn_sound("smoke alarm", &alarm, sr).unwrap();
    // A noisy, longer recording that contains the chime in the middle.
    let mut rec = tones(&[], 0.7, sr, 0.15, 9);
    rec.extend(tones(
        &[(880.0, 1.0), (1320.0, 0.6), (2640.0, 0.3)],
        1.0,
        sr,
        0.15,
        10,
    ));
    rec.extend(tones(&[], 0.7, sr, 0.15, 11));
    let m = e.hear(&rec, sr, 0.6).unwrap();
    assert_eq!(m.len(), 1, "{m:?}");
    assert_eq!(m[0].label, "build finished chime");
    // Speech-like other sound and pure noise match nothing.
    let other = tones(
        &[(250.0, 1.0), (700.0, 0.5), (1900.0, 0.4)],
        1.0,
        sr,
        0.05,
        3,
    );
    assert!(e.hear(&other, sr, 0.6).unwrap().is_empty());
    assert!(e
        .hear(&tones(&[], 1.0, sr, 0.5, 4), sr, 0.6)
        .unwrap()
        .is_empty());
    assert_eq!(
        e.learn_sound("silence", &vec![0i16; sr as usize], sr)
            .err()
            .unwrap()
            .0,
        "silent"
    );
    assert_eq!(fingerprint(&chime, 4000).err().unwrap().0, "bad_rate");
    e.forget_sound("smoke alarm").unwrap();
    assert_eq!(
        e.forget_sound("smoke alarm").err().unwrap().0,
        "unknown_sound"
    );
}

#[test]
fn competence_is_conservative_and_decays() {
    let c = Competence::memory().unwrap();
    let now = 1_000_000_000_000i64;
    // New domain: ask the person.
    assert_eq!(c.assess_at("app:mail", now).unwrap().advice, "ask_person");
    // 3/3 is not enough to act alone.
    for _ in 0..3 {
        c.record_at("app:mail", true, 1.0, now).unwrap();
    }
    assert_eq!(c.assess_at("app:mail", now).unwrap().advice, "ask_person");
    for _ in 0..30 {
        c.record_at("app:mail", true, 1.0, now).unwrap();
    }
    let a = c.assess_at("app:mail", now).unwrap();
    assert_eq!(a.advice, "act", "{a:?}");
    // A run of recent failures pulls it down; old successes have faded a year later.
    for _ in 0..10 {
        c.record_at("app:mail", false, 1.0, now + 365 * 86_400_000)
            .unwrap();
    }
    assert_eq!(
        c.assess_at("app:mail", now + 365 * 86_400_000)
            .unwrap()
            .advice,
        "ask_person"
    );
    assert!((wilson_lower(0.0, 0.0)).abs() < 1e-12);
    assert!(wilson_lower(8.0, 10.0) > 0.45 && wilson_lower(8.0, 10.0) < 0.5);
    assert_eq!(c.record("no-colon", true).err().unwrap().0, "bad_domain");
    assert_eq!(
        c.record_at("app:x", true, 0.0, now).err().unwrap().0,
        "bad_weight"
    );
}

#[test]
fn competence_seeded_from_atlas_and_skills() {
    let a = Atlas::memory().unwrap();
    let mk = |t: &str| {
        a.observe_tree(
            "ed",
            &UiNode {
                role: "window".into(),
                name: Some(t.into()),
                children: vec![],
            },
        )
        .unwrap()
        .id
    };
    let (x, y) = (mk("One"), mk("Two"));
    let act = Action {
        kind: "click".into(),
        target: "button:Go".into(),
    };
    for _ in 0..40 {
        a.record(&x, &act, &y, true).unwrap();
    }
    let lib = SkillLibrary::memory().unwrap();
    lib.compile(&a, "go", &x, &y, 3).unwrap();
    let c = Competence::memory().unwrap();
    assert_eq!(
        c.seed_from_atlas(&a, "ed", &[x.clone(), y.clone()])
            .unwrap(),
        1
    );
    assert_eq!(c.assess("app:ed").unwrap().advice, "act");
    c.seed_from_skills(&lib).unwrap();
    let r = c.report().unwrap();
    assert_eq!(r[0].domain, "app:ed");
}

#[test]
fn associative_recall_and_trails() {
    let mut t = Trails::memory().unwrap();
    let now = 1_000_000_000_000i64;
    // Working on the parser: the function, its test, the doc and a screen are touched together, twice.
    for k in 0..2 {
        for item in [
            "symbol:src/parse.rs:parse_header",
            "symbol:tests/parse.rs:header_ok",
            "file:docs/format.md",
            "state:0123456789abcdef0123456789abcdef",
        ] {
            t.touch_at("work", item, now + k).unwrap();
        }
    }
    // Unrelated session.
    t.touch_at("other", "symbol:src/net.rs:connect", now)
        .unwrap();
    t.touch_at("other", "url:https://example.org/rfc", now)
        .unwrap();
    let r = t
        .recall_at("symbol:src/parse.rs:parse_header", None, 10, now)
        .unwrap();
    let items: Vec<&str> = r.iter().map(|x| x.item.as_str()).collect();
    assert_eq!(items.len(), 3);
    assert!(!items.contains(&"symbol:src/net.rs:connect"));
    let only_syms = t
        .recall_at("symbol:src/parse.rs:parse_header", Some("symbol"), 10, now)
        .unwrap();
    assert_eq!(only_syms[0].item, "symbol:tests/parse.rs:header_ok");
    // Decay: a month later strengths are lower.
    let later = t
        .recall_at(
            "symbol:src/parse.rs:parse_header",
            None,
            10,
            now + 30 * 86_400_000,
        )
        .unwrap();
    assert!(later[0].strength < r[0].strength / 3.0);
    // Window bound: 40 distinct touches keep at most 16 in the window, so the first item is not linked to the last.
    for k in 0..40 {
        t.touch_at("big", &format!("file:f{k}"), now).unwrap();
    }
    assert!(t
        .recall_at("file:f39", None, 100, now)
        .unwrap()
        .iter()
        .all(|x| x.item != "file:f0"));
    // Named trail.
    t.save_trail(
        "login-bug",
        "How the login bug was tracked down",
        &[
            TrailStep {
                item: "state:0123456789abcdef0123456789abcdef".into(),
                note: Some("error shown here".into()),
            },
            TrailStep {
                item: "symbol:src/parse.rs:parse_header".into(),
                note: Some("header length off by one".into()),
            },
        ],
    )
    .unwrap();
    let (title, steps) = t.trail("login-bug").unwrap();
    assert_eq!(title, "How the login bug was tracked down");
    assert_eq!(steps.len(), 2);
    assert_eq!(
        t.trails_through("symbol:src/parse.rs:parse_header")
            .unwrap()[0]
            .0,
        "login-bug"
    );
    // Forget removes it everywhere.
    t.forget("symbol:src/parse.rs:parse_header").unwrap();
    assert!(t
        .recall_at("symbol:tests/parse.rs:header_ok", Some("symbol"), 10, now)
        .unwrap()
        .is_empty());
    assert_eq!(t.trail("login-bug").unwrap().1.len(), 1);
    for bad in ["nokind", "exe:rm -rf", "url:", "file:a\nb"] {
        assert!(t.touch("work", bad).is_err(), "{bad}");
    }
}
