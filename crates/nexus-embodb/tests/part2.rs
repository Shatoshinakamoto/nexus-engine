//! File: crates/nexus-embodb/tests/part2.rs
//!
//! Purpose: Integration & security tests covering Embodied Intelligence DB Part 2 (EMB-18..34):
//! saga journal, prospective memory, affordance manual, overlay rehearsal, preference ledger,
//! signed action receipts + daily Merkle digest, effector ladder, document twin (CSV/JSON/INI/MD),
//! demo capture -> skill with vault handle scrubbing, world atlas over devices, vocal gesture bank,
//! body schema, learned settle waits, budgeted sandbox curiosity, done criteria gating, turn-taking
//! cadence memory, single-query explain trace, and MCP read/write gating.
//!
//! Security references in this file: CWE-20 (cited in the comments below).

use std::collections::HashMap;
use std::path::PathBuf;

use nexus_embodb::affordance::{AffordanceManual, Observation};
use nexus_embodb::atlas::{Action, Atlas, UiNode};
use nexus_embodb::body_schema::{BodySchema, DisplayInfo, HardwareProfile};
use nexus_embodb::competence::Competence;
use nexus_embodb::curiosity::CuriosityExplorer;
use nexus_embodb::demo_capture::{DemoCapture, DemoStepInput};
use nexus_embodb::doctwin::DocTwin;
use nexus_embodb::done_criteria::{CriterionRule, DoneCriteria, DoneSpec};
use nexus_embodb::effector::{EffectorLadder, EffectorTier, DEFAULT_MIN_SUCCESS};
use nexus_embodb::explain::{explain_task, ExplainContext};
use nexus_embodb::ledger::Ledger;
use nexus_embodb::mcp::Server;
use nexus_embodb::pack::public_key_hex;
use nexus_embodb::preferences::Preferences;
use nexus_embodb::prospective::{sign_trigger, ProspectiveMemory, TriggerSpec};
use nexus_embodb::receipts::ReceiptLog;
use nexus_embodb::rehearsal::{BatchOp, RehearsalStore};
use nexus_embodb::saga::{CompensatingAction, Reversibility, SagaJournal};
use nexus_embodb::skills::SkillLibrary;
use nexus_embodb::turn_taking::TurnTakingMemory;
use nexus_embodb::vault::{Policy, Vault};
use nexus_embodb::vocal_gestures::VocalGestureBank;
use nexus_embodb::waits::WaitBook;
use nexus_embodb::world_atlas::{DeviceDomain, WorldAtlas};
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;
use serde_json::json;

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nexus-embodb-p2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn test_keypair() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

#[test]
fn emb18_saga_irreversible_gate_and_reverse_rollback() {
    let saga = SagaJournal::memory().unwrap();
    // Irreversible step refused without explicit human approval.
    assert_eq!(
        saga.record(
            "sess1",
            "send_email",
            "alice@example.org",
            Reversibility::Irreversible,
            None,
            false
        )
        .unwrap_err()
        .0,
        "needs_approval"
    );
    // Compensable requires compensating action.
    assert_eq!(
        saga.record(
            "sess1",
            "move_file",
            "a.txt",
            Reversibility::Compensable,
            None,
            true
        )
        .unwrap_err()
        .0,
        "missing_compensation"
    );
    // Approved irreversible boundary followed by two undoable/compensable actions.
    saga.record(
        "sess1",
        "send_invoice",
        "inv-101",
        Reversibility::Irreversible,
        None,
        true,
    )
    .unwrap();
    let comp = CompensatingAction {
        kind: "rename".into(),
        target: "draft_renamed.txt".into(),
        payload_json: r#"{"restore":"draft.txt"}"#.into(),
    };
    saga.record(
        "sess1",
        "rename",
        "draft.txt",
        Reversibility::Compensable,
        Some(&comp),
        false,
    )
    .unwrap();
    saga.record(
        "sess1",
        "set_theme",
        "dark",
        Reversibility::Undoable,
        None,
        false,
    )
    .unwrap();

    // Reverse rollback undoes step 3 and step 2, and stops cleanly at step 1 (irreversible).
    let plan = saga.rollback_last("sess1", 10).unwrap();
    assert_eq!(plan.undone_seqs.len(), 2);
    assert!(plan.stopped_at_irreversible);
    assert_eq!(plan.actions.len(), 1);
    assert_eq!(plan.actions[0].kind, "rename");
}

#[test]
fn emb19_prospective_signed_triggers_and_rate_limits() {
    let key = test_keypair();
    let pub_hex = public_key_hex(&key);
    let other_key = test_keypair();
    let pm = ProspectiveMemory::memory().unwrap();
    let ledger = Ledger::memory().unwrap();

    let spec = TriggerSpec {
        name: "build-failed-hook".into(),
        event_kind: "file".into(),
        match_pattern: "logs/build-*".into(),
        task_title: "Inspect build error log".into(),
        task_check: Some("cargo check".into()),
        task_max_tries: 3,
        min_interval_ms: 5_000,
        max_fires: Some(2),
        expires_ms: None,
    };
    let signed = sign_trigger(&key, &spec).unwrap();
    // Untrusted key refused.
    assert_eq!(
        pm.register(&signed, &[public_key_hex(&other_key)], None)
            .unwrap_err()
            .0,
        "untrusted_publisher"
    );
    // Tampered signature refused.
    let mut tampered = signed.clone();
    tampered.body_json = tampered.body_json.replace("cargo check", "evil");
    assert_eq!(
        pm.register(&tampered, std::slice::from_ref(&pub_hex), None)
            .unwrap_err()
            .0,
        "bad_signature"
    );
    pm.register(&signed, std::slice::from_ref(&pub_hex), None)
        .unwrap();

    let out1 = pm
        .evaluate_event(
            "file",
            "logs/build-1.err",
            10_000,
            std::slice::from_ref(&pub_hex),
            None,
            &ledger,
        )
        .unwrap();
    assert_eq!(out1.fired.len(), 1);
    // Rate limited inside 5,000ms cooldown window.
    let out2 = pm
        .evaluate_event(
            "file",
            "logs/build-2.err",
            12_000,
            std::slice::from_ref(&pub_hex),
            None,
            &ledger,
        )
        .unwrap();
    assert!(out2.fired.is_empty());
    assert_eq!(out2.rate_limited, vec!["build-failed-hook".to_string()]);
    // Fires again once cooldown expires, then hits max_fires=2.
    let out3 = pm
        .evaluate_event(
            "file",
            "logs/build-3.err",
            16_000,
            std::slice::from_ref(&pub_hex),
            None,
            &ledger,
        )
        .unwrap();
    assert_eq!(out3.fired.len(), 1);
    let out4 = pm
        .evaluate_event(
            "file",
            "logs/build-4.err",
            25_000,
            &[pub_hex],
            None,
            &ledger,
        )
        .unwrap();
    assert!(out4.fired.is_empty());
    assert_eq!(out4.rate_limited, vec!["build-failed-hook".to_string()]);
}

#[test]
fn emb20_affordance_and_emb21_rehearsal() {
    let aff = AffordanceManual::memory().unwrap();
    for _ in 0..4 {
        aff.observe(Observation {
            app: "editor",
            control: "button:Format",
            state_changed: true,
            files_touched: 1,
            network_seen: false,
            reversible: true,
            settle_ms: 85,
            effect_summary: Some("formatted document buffer"),
        })
        .unwrap();
    }
    aff.observe(Observation {
        app: "mail",
        control: "button:SendNow",
        state_changed: true,
        files_touched: 0,
        network_seen: true,
        reversible: false,
        settle_ms: 420,
        effect_summary: Some("sent SMTP payload"),
    })
    .unwrap();
    let safe_pred = aff.predict_reversible("editor", "button:Format").unwrap();
    assert!(safe_pred.predicted_reversible && !safe_pred.needs_confirmation);
    let risky_pred = aff.predict_reversible("mail", "button:SendNow").unwrap();
    assert!(!risky_pred.predicted_reversible && risky_pred.needs_confirmation);

    // EMB-21 overlay rehearsal blocks conflicting or protected batch before live mutation.
    let rh = RehearsalStore::memory().unwrap();
    let mut live: HashMap<String, (String, String)> = HashMap::from([
        ("a".into(), ("file_a.txt".into(), "v1".into())),
        ("b".into(), ("file_b.txt".into(), "v2".into())),
    ]);
    let bad_ops = vec![
        BatchOp {
            item_id: "a".into(),
            target: "dup.txt".into(),
            expected_before: Some("v1".into()),
            new_value: "v1_new".into(),
            protected: false,
        },
        BatchOp {
            item_id: "b".into(),
            target: "dup.txt".into(),
            expected_before: Some("v2".into()),
            new_value: "v2_new".into(),
            protected: false,
        },
    ];
    let bad_rep = rh.rehearse("s-rehearse", &live, &bad_ops).unwrap();
    assert!(!bad_rep.clean && bad_rep.conflicts.len() == 1);
    assert_eq!(
        rh.commit_to_live(bad_rep.run_id, &mut live).unwrap_err().0,
        "rehearsal_conflict"
    );
    assert_eq!(live["a"].0, "file_a.txt");

    let good_ops = vec![BatchOp {
        item_id: "a".into(),
        target: "file_a_renamed.txt".into(),
        expected_before: Some("v1".into()),
        new_value: "v1_new".into(),
        protected: false,
    }];
    let good_rep = rh.rehearse("s-rehearse", &live, &good_ops).unwrap();
    assert!(good_rep.clean);
    assert_eq!(
        rh.commit_to_live(good_rep.run_id, &mut live).unwrap_err().0,
        "needs_approval"
    );
    rh.approve(good_rep.run_id, &good_rep.diff_sha256).unwrap();
    assert_eq!(rh.commit_to_live(good_rep.run_id, &mut live).unwrap(), 1);
    assert_eq!(live["a"], ("file_a_renamed.txt".into(), "v1_new".into()));
}

#[test]
fn emb22_preferences_and_emb23_receipts() {
    let prefs = Preferences::memory().unwrap();
    let t0 = 1_700_000_000_000i64;
    prefs
        .learn_at(
            "billing",
            "folder",
            "Receipts",
            "user first saved here",
            Some(10.0),
            t0,
        )
        .unwrap();
    // 20 days later (2 half-lives), user corrects preference to Finance.
    let t1 = t0 + 20 * 86_400_000i64;
    prefs
        .contradict_at(
            "billing",
            "folder",
            "Receipts",
            "no, invoices belong in Finance",
            t1,
        )
        .unwrap();
    prefs
        .learn_at(
            "billing",
            "folder",
            "Finance",
            "user moved invoice PDF",
            Some(30.0),
            t1,
        )
        .unwrap();
    let top = prefs
        .preferred_at("billing", "folder", t1 + 1000)
        .unwrap()
        .unwrap();
    assert_eq!(top.value, "Finance");
    assert!(!top.evidence.is_empty());
    assert_eq!(prefs.forget("billing", "folder").unwrap(), 2);

    // EMB-23 signed action receipts + daily Merkle digest.
    let key = test_keypair();
    let receipts = ReceiptLog::memory().unwrap();
    let r1 = receipts
        .record(
            &key,
            "2026-12-09",
            Some(1),
            "cli",
            "convert",
            "m.dbrt",
            "ok",
            None,
        )
        .unwrap();
    let r2 = receipts
        .record(
            &key,
            "2026-12-09",
            Some(1),
            "mcp",
            "atlas_record",
            "btn:Ok",
            "ok",
            None,
        )
        .unwrap();
    assert_eq!(r2.prev_hash, r1.receipt_hash);
    assert_eq!(receipts.verify_all().unwrap(), 2);
    let mut digest = receipts.build_daily_digest(&key, "2026-12-09").unwrap();
    assert!(receipts.verify_daily_digest(&digest).unwrap());
    // Tampering count fails Merkle digest verification.
    digest.count = 1;
    assert!(!receipts.verify_daily_digest(&digest).unwrap());
}

#[test]
fn emb24_effector_emb25_doctwin_emb26_demo_capture() {
    let ladder = EffectorLadder::memory().unwrap();
    for _ in 0..3 {
        ladder
            .record("rename-file", EffectorTier::Cli, true, 90, 20)
            .unwrap();
    }
    let rec = ladder
        .recommend("rename-file", DEFAULT_MIN_SUCCESS)
        .unwrap();
    assert_eq!(rec.start_tier, "cli");
    // When CLI fails repeatedly for another family, ladder automatically starts at API.
    for _ in 0..3 {
        ladder
            .record("browser-export", EffectorTier::Cli, false, 120, 40)
            .unwrap();
    }
    let rec2 = ladder
        .recommend("browser-export", DEFAULT_MIN_SUCCESS)
        .unwrap();
    assert_eq!(rec2.start_tier, "api");

    // EMB-25 Document twin: CSV cells, JSON keys, INI, Markdown + symlink escape refusal.
    let dir = temp_dir("doctwin");
    std::fs::write(dir.join("sheet.csv"), "item,qty\napples,10\n").unwrap();
    std::fs::write(
        dir.join("cfg.json"),
        "{\n  \"mode\": \"fast\",\n  \"port\": 8080\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("settings.ini"), "[net]\nretries = 3\n").unwrap();
    std::fs::write(
        dir.join("deck.md"),
        "# Slide One\nHello world\n---\nSecond slide\n",
    )
    .unwrap();
    let dt = DocTwin::memory(&dir).unwrap();
    let stats = dt.index().unwrap();
    assert_eq!(stats.docs, 4);
    let csv_u = dt.outline("sheet.csv").unwrap();
    let qty_cell = csv_u.iter().find(|u| u.name == "R2C2").unwrap();
    let read_cell = dt.read_handle(&qty_cell.handle).unwrap();
    assert_eq!(read_cell.text, "10");
    let edit = dt
        .replace(&qty_cell.handle, &read_cell.unit.sha256, "42")
        .unwrap();
    assert_eq!(dt.read_handle(&qty_cell.handle).unwrap().text, "42");
    dt.undo(edit.edit_id).unwrap();
    assert_eq!(dt.read_handle(&qty_cell.handle).unwrap().text, "10");
    assert_eq!(dt.outline("../etc/passwd").unwrap_err().0, "bad_path");
    let _ = std::fs::remove_dir_all(&dir);

    // EMB-26 DemoCapture -> skill with literal secret converted to {vault:secret} handle.
    let vault = Vault::memory(&[9u8; 32]).unwrap();
    vault
        .put(
            "api.token",
            "tok_demo_super_secret_9876",
            &Policy {
                allow: vec!["app:cli".into()],
                ask_first: false,
                max_per_day: 10,
            },
        )
        .unwrap();
    let atlas = Atlas::memory().unwrap();
    let skills = SkillLibrary::memory().unwrap();
    let demo = DemoCapture::memory().unwrap();
    let s1 = atlas
        .observe_tree(
            "app:cli",
            &UiNode {
                role: "window".into(),
                name: Some("LoginScreen".into()),
                children: vec![],
            },
        )
        .unwrap();
    let s2 = atlas
        .observe_tree(
            "app:cli",
            &UiNode {
                role: "window".into(),
                name: Some("DashboardScreen".into()),
                children: vec![],
            },
        )
        .unwrap();
    let steps = vec![DemoStepInput {
        from_state: s1.id.clone(),
        action: Action {
            kind: "type".into(),
            target: "token_box".into(),
        },
        to_state: s2.id.clone(),
        typed_input: Some("tok_demo_super_secret_9876".into()),
    }];
    assert_eq!(
        demo.record_demo("d1", "app:cli", false, &steps, Some(&vault))
            .unwrap_err()
            .0,
        "needs_consent"
    );
    let (session, args) = demo
        .record_demo("d1", "app:cli", true, &steps, Some(&vault))
        .unwrap();
    assert_eq!(
        session.steps[0].binding.as_deref(),
        Some("{vault:api.token}")
    );
    assert_eq!(
        args.get("text_0").map(String::as_str),
        Some("{vault:api.token}")
    );
    let compiled = demo
        .compile_to_skill("d1", "paste-token", &atlas, &skills)
        .unwrap();
    assert_eq!(compiled.name, "paste-token");
}

#[test]
fn emb27_to_emb34_remaining_faculties_and_mcp_gate() {
    // EMB-27 WorldAtlas Dijkstra routing
    let world = WorldAtlas::memory().unwrap();
    world
        .upsert_state(
            "ha-thermostat",
            "eco",
            DeviceDomain::HomeAssistant,
            r#"{"temp":18}"#,
        )
        .unwrap();
    world
        .upsert_state(
            "ha-thermostat",
            "comfort",
            DeviceDomain::HomeAssistant,
            r#"{"temp":22}"#,
        )
        .unwrap();
    world
        .record_transition(
            "ha-thermostat",
            "eco",
            "comfort",
            "set_hvac_comfort",
            120,
            true,
        )
        .unwrap();
    let route = world
        .find_route("ha-thermostat", "eco", "comfort")
        .unwrap()
        .unwrap();
    assert_eq!(route.steps.len(), 1);
    assert_eq!(route.steps[0].action, "set_hvac_comfort");

    // EMB-28 VocalGestureBank compact presets & PCM render
    let vocals = VocalGestureBank::memory().unwrap();
    assert_eq!(vocals.list().unwrap().len(), 5);
    let pcm = vocals.render("click").unwrap();
    assert_eq!(pcm.samples.len(), 16_000 * 80 / 1000);
    assert_eq!(pcm.human_listener_eval, "untested_needs_pc_emb_pc_10");

    // EMB-29 BodySchema 4K -> laptop scale adaptation
    let body = BodySchema::memory().unwrap();
    body.upsert_profile(&HardwareProfile {
        name: "workstation-4k".into(),
        displays: vec![DisplayInfo {
            id: "DP-1".into(),
            width: 3840,
            height: 2160,
            dpi_scale: 2.0,
            primary: true,
        }],
        has_keyboard: true,
        has_mouse: true,
        has_touch: false,
        has_mic: true,
        has_camera: false,
        has_speakers: true,
        gpu_name: Some("RTX".into()),
        gpu_display_safe: false,
    })
    .unwrap();
    body.upsert_profile(&HardwareProfile {
        name: "laptop".into(),
        displays: vec![DisplayInfo {
            id: "eDP-1".into(),
            width: 1366,
            height: 768,
            dpi_scale: 1.0,
            primary: true,
        }],
        has_keyboard: true,
        has_mouse: true,
        has_touch: true,
        has_mic: true,
        has_camera: true,
        has_speakers: true,
        gpu_name: None,
        gpu_display_safe: true,
    })
    .unwrap();
    let adapted = body
        .adapt_point("workstation-4k", "laptop", "calc", 1920, 1080)
        .unwrap();
    assert_eq!((adapted.x, adapted.y), (683, 384));

    // EMB-30 WaitBook p95 recommendation
    let waits = WaitBook::memory().unwrap();
    for &ms in &[40u32, 50, 420] {
        waits.observe("browser", "open-dialog", ms).unwrap();
    }
    let w = waits.recommend("browser", "open-dialog").unwrap();
    assert_eq!(w.wait_ms, 50 + 15); // ((3-1)*95)/100 == idx 1 == 50ms when sorted [40,50,420]
    waits.observe("browser", "open-dialog", 430).unwrap();
    let w2 = waits.recommend("browser", "open-dialog").unwrap();
    assert!(w2.p95_ms >= 420);

    // EMB-31 CuriosityExplorer hard sandbox gate
    let cur = CuriosityExplorer::memory().unwrap();
    assert_eq!(
        cur.start_session("live", false, 10).unwrap_err().0,
        "sandbox_required"
    );
    cur.start_session("vm-1", true, 5).unwrap();
    cur.record_observation(
        "vm-1",
        "home",
        &[("open", "settings"), ("open_about", "about")],
    )
    .unwrap();
    let next = cur.next_step("vm-1", "home").unwrap().unwrap();
    assert_eq!(next.to_visits, 0);

    // EMB-32 DoneCriteria proof enforcement + EMB-34 ExplainReport
    let dc = DoneCriteria::memory().unwrap();
    dc.register(&DoneSpec {
        task_type: "patch-file".into(),
        rules: vec![CriterionRule::CommandExitZero],
    })
    .unwrap();
    let ledger = Ledger::memory().unwrap();
    let tid = ledger
        .add(None, "Update config", Some("exit 0"), 2)
        .unwrap();
    let lease = ledger.start(tid, 60_000).unwrap();
    assert_eq!(
        dc.finish_checked(
            &ledger,
            tid,
            &lease.token,
            "patch-file",
            &json!({"exit_code": 1})
        )
        .unwrap_err()
        .0,
        "criteria_unmet"
    );
    assert_eq!(ledger.get(tid).unwrap().status, "running");
    let done = dc
        .finish_checked(
            &ledger,
            tid,
            &lease.token,
            "patch-file",
            &json!({"exit_code": 0}),
        )
        .unwrap();
    assert!(done.passed);
    assert_eq!(ledger.get(tid).unwrap().status, "done");

    let explain = explain_task(
        &ledger,
        tid,
        ExplainContext::default(),
        Some(&Competence::memory().unwrap()),
        Some(&SkillLibrary::memory().unwrap()),
        Some(&Preferences::memory().unwrap()),
        Some(&AffordanceManual::memory().unwrap()),
        Some(&SagaJournal::memory().unwrap()),
        Some(&ReceiptLog::memory().unwrap()),
    )
    .unwrap();
    assert!(explain.summary.contains("Update config"));

    // EMB-33 TurnTakingMemory
    let tt = TurnTakingMemory::memory().unwrap();
    for _ in 0..8 {
        tt.record_pause("thoughtful", 480, true).unwrap();
    }
    assert_eq!(
        tt.classify_pause("thoughtful", 450).unwrap().action,
        "hold_floor"
    );

    // MCP read-only vs allow_write gating on Part 2 tools
    let mut ro = Server {
        ledger: Some(Ledger::memory().unwrap()),
        saga: Some(SagaJournal::memory().unwrap()),
        vocal_gestures: Some(VocalGestureBank::memory().unwrap()),
        effector: Some(EffectorLadder::memory().unwrap()),
        allow_write: false,
        ..Default::default()
    };
    let tool_names: Vec<String> = ro
        .tools()
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(tool_names.contains(&"vocal_list".into()));
    assert!(tool_names.contains(&"explain_task".into()));
    assert!(!tool_names.contains(&"saga_record".into()));
    let denied = ro
        .handle(&json!({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": {"name": "saga_record", "arguments": {"session": "s", "action_kind": "set", "target": "x", "reversibility": "undoable"}}
        }))
        .unwrap();
    assert_eq!(denied["result"]["isError"], json!(true));
}

/// EMB-34 fix (2026-12-13, found by the NXDB-58.34 bench): `explain_task` with an app must ask competence about
/// `app:<app>`, the domain the atlas seeds. Before the fix it asked about the bare app name, which is never a valid
/// domain, so `competence_advice` was always `None`.
#[test]
fn emb34_explain_asks_competence_for_the_app_domain() {
    let ledger = Ledger::memory().unwrap();
    let tid = ledger.add(None, "Save the file", None, 2).unwrap();
    let comp = Competence::memory().unwrap();
    for _ in 0..20 {
        comp.record("app:notepad", true).unwrap();
    }
    // SECURITY: a bare name is still refused as a domain (allow-list, CWE-20); explain builds the prefixed form.
    assert_eq!(comp.assess("notepad").unwrap_err().0, "bad_domain");
    let ctx = ExplainContext {
        app: Some("notepad"),
        ..ExplainContext::default()
    };
    let report =
        explain_task(&ledger, tid, ctx, Some(&comp), None, None, None, None, None).unwrap();
    let advice = report.competence_advice.expect("advice for app:notepad");
    assert_eq!(advice.domain, "app:notepad");
    assert!(advice.total > 19.0, "{}", advice.total);
    // No app: no advice, as before.
    let none = explain_task(
        &ledger,
        tid,
        ExplainContext::default(),
        Some(&comp),
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(none.competence_advice.is_none());
}
