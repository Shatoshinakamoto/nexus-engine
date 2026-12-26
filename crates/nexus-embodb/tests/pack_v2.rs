//! File: crates/nexus-embodb/tests/pack_v2.rs
//!
//! Purpose: pack v2 tests (ENW-11 app fingerprints, EMB-45 recipes, ENW-14 sounds/vocal with signed consent) and the
//! cross-language vector `testdata/pack-v2-vector.json` that the Go reader in P2P-AI checks (ENW-R7).
//! Regenerate the vector with `UPDATE_VECTOR=1 cargo test -p nexus-embodb --test pack_v2`.
//!
//! Security: the negative tests prove a pack is refused for values in recipes (CWE-359), voice-derived items without
//! a valid sharing consent (NIST AC-3), a fingerprint for an app the head does not list, v2 content in a v1 head and
//! tampered segments (CWE-345, CWE-347).

use std::collections::BTreeMap;

use nexus_embodb::pack::{self, Pack};
use nexus_embodb::pack_v2::{
    self, AppFp, Recipe, RecipeStep, RecipesSegment, SignedConsent, SoundItem, SoundsSegment,
    V2Content, VocalItem, VocalSegment,
};
use nexus_embodb::vocal_gestures::GestureProgram;
use nexus_embodb::voice::Consent;
use ring::signature::{Ed25519KeyPair, KeyPair};

const VECTOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/pack-v2-vector.json");
/// Fixed time for the vector (2026-11-30); the reader refuses only heads from the future.
const CREATED: i64 = 1_796_000_000_000;
/// Consent expiry for the vector: 2100-01-01.
const EXPIRES: i64 = 4_102_444_800_000;

fn key(seed: u8) -> Ed25519KeyPair {
    // Test-only deterministic keys so the vector is reproducible; real keys come from the OS CSPRNG.
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn consent(uses: &[&str], expires: i64) -> SignedConsent {
    let speaker = key(9);
    let c = Consent {
        kind: "nexus-voice-consent-v1".into(),
        voice_id: "test-speaker".into(),
        speaker: "Test Speaker".into(),
        granted_to: "nexus-embodb test vector".into(),
        uses: uses.iter().map(|u| u.to_string()).collect(),
        expires_ms: expires,
        public_key: hex::encode(speaker.public_key().as_ref()),
    };
    let sig = speaker.sign(&c.signing_bytes());
    SignedConsent {
        consent: c,
        signature: hex::encode(sig.as_ref()),
    }
}

fn program(name: &str) -> GestureProgram {
    GestureProgram {
        name: name.into(),
        duration_ms: 600,
        sample_rate: 22_050,
        f0_start_hz: 220.0,
        f0_end_hz: 180.0,
        am_hz: 6.0,
        noise_mix: 0.3,
        gain: 0.5,
        notes: "soft hum".into(),
    }
}

fn content() -> V2Content {
    V2Content {
        app_fps: vec![
            AppFp {
                app: "notepad".into(),
                version_label: "11.2410".into(),
                kind: "sha256-main-binary".into(),
                value: "5f".repeat(32),
            },
            AppFp {
                app: "forms".into(),
                version_label: "3.1".into(),
                kind: "package-id".into(),
                value: "org.example.forms_3.1".into(),
            },
        ],
        recipes: Some(RecipesSegment {
            recipes: vec![Recipe {
                name: "renew-library-card".into(),
                title: "Renew a library card".into(),
                app: Some("forms".into()),
                doc_kinds: vec!["proof-of-address".into(), "library-card".into()],
                steps: vec![
                    RecipeStep {
                        text: "Open the renewal form".into(),
                        needs: vec![],
                        checkpoint: false,
                    },
                    RecipeStep {
                        text: "Fill the street with {vault:address.home.street}".into(),
                        needs: vec!["proof-of-address".into()],
                        checkpoint: false,
                    },
                    RecipeStep {
                        text: "Check the summary with the person before sending".into(),
                        needs: vec!["library-card".into()],
                        checkpoint: true,
                    },
                ],
                contributors: 5,
            }],
        }),
        sounds: Some(SoundsSegment {
            events: vec![SoundItem {
                label: "notification chime".into(),
                masks: vec![0x0000_00f0, 0x0000_01f0, 0x0000_00e0],
                voice_derived: false,
                consent: None,
            }],
        }),
        vocal: Some(VocalSegment {
            gestures: vec![VocalItem {
                program: program("hum"),
                voice_derived: true,
                consent: Some(consent(&["share", "singing"], EXPIRES)),
            }],
        }),
    }
}

fn apps() -> Vec<String> {
    vec!["forms".into(), "notepad".into()]
}

fn build(c: &V2Content) -> Result<Pack, nexus_embodb::store::EmbError> {
    pack_v2::export(&apps(), BTreeMap::new(), c, &key(7), None, CREATED)
}

fn trust() -> Vec<String> {
    vec![hex::encode(key(7).public_key().as_ref())]
}

#[test]
fn vector_is_stable_and_verifies() {
    let p = build(&content()).unwrap();
    let text = serde_json::to_string_pretty(&p).unwrap() + "\n";
    if std::env::var("UPDATE_VECTOR").as_deref() == Ok("1") {
        std::fs::create_dir_all(std::path::Path::new(VECTOR).parent().unwrap()).unwrap();
        std::fs::write(VECTOR, &text).unwrap();
    }
    let on_disk =
        std::fs::read_to_string(VECTOR).expect("vector missing: run with UPDATE_VECTOR=1");
    assert_eq!(
        on_disk, text,
        "vector changed: the format moved; tell the P2P-AI network thread"
    );
    let read: Pack = serde_json::from_str(&on_disk).unwrap();
    let h = pack::verify_head(&read, &trust(), None).unwrap();
    assert_eq!(h.format, "nexus-embodb-pack-v2");
    assert_eq!(h.app_fps.len(), 2);
    for (n, t) in &read.segments {
        pack::verify_segment(&h, n, t).unwrap();
    }
    let rep = pack::import(&read, &trust(), None, None, None, None).unwrap();
    assert_eq!((rep.v2.recipes, rep.v2.sounds, rep.v2.vocal), (1, 1, 1));
    // Segment order in the head is name order.
    let names: Vec<_> = h.segments.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["recipes", "sounds", "vocal"]);
}

#[test]
fn recipes_with_values_are_refused() {
    for bad in [
        "Type 4111 1111 1111 1111 as the card",
        "Mail it to someone@example.org",
        "Call 0207-946-0018",
        "Passport 123456789",
        "Broken handle {vault:Bad Name}",
    ] {
        let mut c = content();
        c.recipes.as_mut().unwrap().recipes[0].steps[0].text = bad.into();
        assert!(build(&c).is_err(), "{bad}");
    }
    // Short numbers (step 2, 3 pages) are fine.
    let mut c = content();
    c.recipes.as_mut().unwrap().recipes[0].steps[0].text = "Step 2 of 3: open page 12".into();
    build(&c).unwrap();
    // A step may only need documents the recipe lists.
    let mut c = content();
    c.recipes.as_mut().unwrap().recipes[0].steps[0].needs = vec!["passport".into()];
    assert!(build(&c).is_err());
    let mut c = content();
    c.recipes.as_mut().unwrap().recipes[0].contributors = 0;
    assert!(build(&c).is_err());
}

#[test]
fn voice_derived_items_need_a_valid_sharing_consent() {
    let mut c = content();
    c.vocal.as_mut().unwrap().gestures[0].consent = None;
    assert_eq!(build(&c).unwrap_err().0, "needs_consent");
    let mut c = content();
    c.vocal.as_mut().unwrap().gestures[0].consent = Some(consent(&["singing"], EXPIRES));
    assert_eq!(build(&c).unwrap_err().0, "consent_not_share");
    let mut c = content();
    c.vocal.as_mut().unwrap().gestures[0].consent = Some(consent(&["share"], 1_000));
    assert_eq!(build(&c).unwrap_err().0, "consent_expired");
    let mut c = content();
    let mut sc = consent(&["share"], EXPIRES);
    sc.consent.voice_id = "someone-else".into(); // terms changed after signing
    c.vocal.as_mut().unwrap().gestures[0].consent = Some(sc);
    assert_eq!(build(&c).unwrap_err().0, "bad_signature");
    // A consent on an item that is not voice-derived is refused too (it would leak the speaker's identity).
    let mut c = content();
    c.sounds.as_mut().unwrap().events[0].consent = Some(consent(&["share"], EXPIRES));
    assert!(build(&c).is_err());
    // Out-of-range programs are refused, not clamped.
    let mut c = content();
    c.vocal.as_mut().unwrap().gestures[0].program.gain = 3.0;
    assert!(build(&c).is_err());
}

#[test]
fn fingerprints_and_format_rules() {
    let mut c = content();
    c.app_fps[0].app = "excel".into(); // not in apps
    assert!(build(&c).is_err());
    let mut c = content();
    c.app_fps[0].value = "XYZ".into();
    assert!(build(&c).is_err());
    let mut c = content();
    c.app_fps.push(c.app_fps[0].clone()); // two for one app
    assert!(build(&c).is_err());

    // A v1 head carrying app_fps or a v2 segment is refused.
    let p = build(&content()).unwrap();
    let k = key(7);
    for edit in ["fps", "segment"] {
        let mut h: serde_json::Value = serde_json::from_str(&p.head).unwrap();
        h["format"] = "nexus-embodb-pack-v1".into();
        if edit == "segment" {
            h.as_object_mut().unwrap().remove("app_fps");
        }
        let head = h.to_string();
        let forged = Pack {
            head: head.clone(),
            public_key: p.public_key.clone(),
            signature: hex::encode(k.sign(head.as_bytes()).as_ref()),
            segments: p.segments.clone(),
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        };
        assert_eq!(
            pack::verify_head(&forged, &trust(), None).unwrap_err().0,
            "bad_pack",
            "{edit}"
        );
    }

    // Tampering with a segment breaks it; an untrusted key is refused.
    let mut t = build(&content()).unwrap();
    let s = t.segments.get_mut("recipes").unwrap();
    *s = s.replace("Renew", "Renov");
    assert!(pack::import(&t, &trust(), None, None, None, None).is_err());
    assert_eq!(
        pack::import(&build(&content()).unwrap(), &[], None, None, None, None)
            .unwrap_err()
            .0,
        "untrusted_publisher"
    );
}

/// NTI-106: a v2-content pack signed with an ML-DSA-65 key is hybrid; its content checks still run after both
/// signatures pass, and a broken ML-DSA-65 signature alone refuses it.
#[test]
fn v2_content_packs_can_be_hybrid_signed() {
    let q = nexus_pq_sign::PqSigningKey::generate().unwrap();
    let p = pack_v2::export(
        &apps(),
        BTreeMap::new(),
        &content(),
        &key(7),
        Some(&q),
        CREATED,
    )
    .unwrap();
    assert_eq!(p.pq_alg.as_deref(), Some("ml-dsa-65"));
    let on = nexus_pq_sign::Policy { require_pq: true };
    let h = pack::verify_head_with(&p, &trust(), None, on).unwrap();
    assert_eq!(h.format, pack::FORMAT_V2);
    assert!(pack_v2::check_segments(&p).is_ok());
    let mut sig = p.pq_signature.clone().unwrap().into_bytes();
    sig[100] = if sig[100] == b'0' { b'1' } else { b'0' };
    let bad = Pack {
        pq_signature: Some(String::from_utf8(sig).unwrap()),
        ..p.clone()
    };
    assert_eq!(
        pack::verify_head_with(&bad, &trust(), None, on)
            .unwrap_err()
            .0,
        "bad_pack"
    );
}

/// NXDB-101 (found in nexus-database by NXDB-100, 2026-12-26): `serde` also reads a struct from a bare JSON list in
/// field order, while the Go reader (`P2P-AI-Nodes/Go/embodiedpack`) and now `nxdb` refuse such a text. One signed
/// pack would then mean one thing here and another there (CWE-436). Every pack text this crate parses must refuse it.
///
/// The segment is signed with this machine's own key, so the pack is sound in every other way: only the shape of the
/// JSON decides.
#[test]
fn a_segment_written_as_a_bare_list_is_refused() {
    let p = build(&content()).unwrap();
    let k = key(7);
    // A recipes segment whose recipe objects are written as lists, in the order the fields are declared in.
    let seg: serde_json::Value = serde_json::from_str(&p.segments["recipes"]).unwrap();
    let as_lists: Vec<serde_json::Value> = seg["recipes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| serde_json::Value::Array(r.as_object().unwrap().values().cloned().collect()))
        .collect();
    assert!(!as_lists.is_empty(), "the test content holds recipes");
    for text in [
        serde_json::json!({ "recipes": as_lists }).to_string(),
        // The segment itself as a list.
        serde_json::json!([seg["recipes"].clone()]).to_string(),
    ] {
        let mut segments = p.segments.clone();
        segments.insert("recipes".into(), text.clone());
        // The head names the segment by its hash, so it is signed again over the new text.
        let mut h: serde_json::Value = serde_json::from_str(&p.head).unwrap();
        for s in h["segments"].as_array_mut().unwrap() {
            if s["name"] == "recipes" {
                s["bytes"] = serde_json::json!(text.len());
                s["sha256"] = serde_json::json!(hex::encode(
                    <sha2::Sha256 as sha2::Digest>::digest(text.as_bytes())
                ));
            }
        }
        let head = h.to_string();
        let signed = Pack {
            head: head.clone(),
            public_key: p.public_key.clone(),
            signature: hex::encode(k.sign(head.as_bytes()).as_ref()),
            segments,
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        };
        // The head's canonical form changed with the new hash, so it is parsed again here, not forged.
        assert_eq!(
            pack_v2::check_segments(&signed).unwrap_err().0,
            "bad_pack",
            "a list in place of named fields must be refused: {text}"
        );
    }
}
