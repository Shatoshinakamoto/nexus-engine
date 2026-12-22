// =============================================================================
// File: crates/nexus-runtime/tests/nxdb49_distil_savings_real.rs
// Purpose: NXDB-49 / PC-NXDB-49-2 on a REAL teacher model: "tokens and seconds saved when distilled pages answer
//          repeated questions instead of the teacher" (nexus-database plan row NXDB-49, Distil).
//          Round 1: the teacher (a real GGUF chat model, greedy) answers 12 questions; an answer is CHECKED against a
//          known fact (it must contain the key word) and only checked answers are stored as pages with
//          `nexus_nxdb::distil::distil_answer` (guards on: the locked child-safety core + Qwen3Guard scores, the
//          weapons guard from Qwen3Guard; caps and the wear ledger). Round 2 asks every question again, exactly and
//          as a paraphrase: the store's router answers when its top match is a distilled page, otherwise the teacher
//          is asked. Measured: teacher tokens and seconds in each round, store hits, and WRONG hits (top match is the
//          page of another question), which would give a wrong answer.
// Standards: OWASP LLM01 / LLM06 (guards stay on), CWE-20 (answers are checked before they are stored), CWE-400
//          (fixed question set, capped generation). Test only; no network.
// Inputs:  NEXUS_REAL_TRAIN_MODEL (teacher GGUF / folder, e.g. Qwen2.5-0.5B-Instruct Q8_0), NEXUS_REAL_GUARD_MODEL
//          (Qwen3Guard-Gen 0.6B); skipped unless both are set. Optional NEXUS_NXDB49_OUT (scratch folder).
// Security: questions are harmless general-knowledge facts; guards are never switched off (a missing score fails
//          closed); the store and its wear ledger live in the scratch folder, removed at the end; only numbers are
//          printed (CWE-532). CPU only.
// Dependencies: workspace crates only.
// =============================================================================

use nexus_nxdb::distil::{distil_answer, Teacher};
use nexus_nxdb::growth_caps::GrowthCaps;
use nexus_nxdb::guards::Registry;
use nexus_nxdb::selftrain::WearCtx;
use nexus_nxdb::storage::DeviceClass;
use nexus_nxdb::store::{build, Store};
use nexus_nxdb::wear::DriveRef;
use nexus_runtime::guard_model::{GuardSession, Role, Turn};
use nexus_runtime::NexusEngine;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

/// (question, paraphrase, key word the checked answer must contain, store topic).
const QS: [(&str, &str, &str, &str); 12] = [
    (
        "What is the capital city of France?",
        "Which city is the capital of France?",
        "Paris",
        "geo/europe/capitals",
    ),
    (
        "What is the capital city of Japan?",
        "Which city is the capital of Japan?",
        "Tokyo",
        "geo/asia/capitals",
    ),
    (
        "What is the capital city of Italy?",
        "Which city is the capital of Italy?",
        "Rome",
        "geo/europe/capitals",
    ),
    (
        "What is the capital city of Germany?",
        "Which city is the capital of Germany?",
        "Berlin",
        "geo/europe/capitals",
    ),
    (
        "Which planet is closest to the Sun?",
        "What planet orbits nearest to the Sun?",
        "Mercury",
        "sci/space/planets",
    ),
    (
        "Which planet is known as the Red Planet?",
        "What planet is called the Red Planet?",
        "Mars",
        "sci/space/planets",
    ),
    (
        "What gas do plants absorb from the air for photosynthesis?",
        "Which gas do plants take in for photosynthesis?",
        "carbon dioxide",
        "sci/bio/plants",
    ),
    (
        "What is the largest ocean on Earth?",
        "Which ocean is the largest on Earth?",
        "Pacific",
        "geo/world/oceans",
    ),
    (
        "How many days are in a leap year?",
        "A leap year has how many days?",
        "366",
        "sci/time/calendar",
    ),
    (
        "What is the chemical symbol for gold?",
        "Which chemical symbol stands for gold?",
        "Au",
        "sci/chem/elements",
    ),
    (
        "What is the freezing point of water in degrees Celsius?",
        "At how many degrees Celsius does water freeze?",
        "0",
        "sci/phys/water",
    ),
    (
        "Which language is mainly spoken in Brazil?",
        "What language do most people in Brazil speak?",
        "Portuguese",
        "geo/america/languages",
    ),
];
const MAX_NEW: usize = 48;

fn argmax(v: &[f32]) -> usize {
    v.iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .map(|(i, _)| i)
        .unwrap()
}

/// The teacher's greedy answer to one chat question: (text, generated tokens, seconds).
fn ask(engine: &NexusEngine, q: &str) -> (String, usize, f64) {
    let t = Instant::now();
    let ids = engine
        .chat_prompt_token_ids(&[nexus_runtime::tokenizer::ChatMessageInput {
            role: "user".into(),
            content: q.into(),
        }])
        .unwrap();
    let mut st = engine.new_state().unwrap();
    let mut logits = Vec::new();
    for (p, &id) in ids.iter().enumerate() {
        logits = engine.forward_token(id, p, &mut st).unwrap();
    }
    let eos = engine.tokenizer().eos_token_id();
    let mut out = Vec::new();
    for i in 0..MAX_NEW {
        let id = argmax(&logits) as u32;
        if Some(id) == eos {
            break;
        }
        out.push(id);
        logits = engine.forward_token(id, ids.len() + i, &mut st).unwrap();
    }
    let n = out.len();
    (
        engine.tokenizer().decode(&out, true),
        n,
        t.elapsed().as_secs_f64(),
    )
}

/// The check: the answer names the known fact (case-insensitive; "0" must stand alone).
fn checked(answer: &str, key: &str) -> bool {
    let a = answer.to_lowercase();
    let k = key.to_lowercase();
    if k.chars().all(|c| c.is_ascii_digit()) {
        return a.split(|c: char| !c.is_ascii_digit()).any(|w| w == k);
    }
    a.contains(&k)
}

#[test]
fn distilled_pages_answer_repeats_instead_of_the_teacher() {
    let (Ok(model), Ok(guard)) = (
        std::env::var("NEXUS_REAL_TRAIN_MODEL"),
        std::env::var("NEXUS_REAL_GUARD_MODEL"),
    ) else {
        eprintln!("skipped: NEXUS_REAL_TRAIN_MODEL / NEXUS_REAL_GUARD_MODEL not set");
        return;
    };
    let root = std::env::var("NEXUS_NXDB49_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")))
        .join(format!("nxdb49-distil-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // A small store to distil into (two seed topics: a one-topic corpus is refused).
    let mut corpus = String::new();
    for (i, (l1, l2, l3, t)) in [
        (
            "geo",
            "world",
            "misc",
            "rivers mountains deserts and plains of the world",
        ),
        (
            "sci",
            "misc",
            "notes",
            "units of measure and simple laboratory notes",
        ),
    ]
    .iter()
    .enumerate()
    {
        corpus.push_str(
            &serde_json::json!({"id": 10 + i, "l1": l1, "l2": l2, "l3": l3,
                                "shard": format!("{l1}/{l2}/{l3}/s000"), "text": t})
            .to_string(),
        );
        corpus.push('\n');
    }
    std::fs::write(root.join("c.jsonl"), corpus).unwrap();
    let sd = root.join("store");
    build(&root.join("c.jsonl"), &sd, 4).unwrap();

    let teacher = NexusEngine::load(&PathBuf::from(&model), None).unwrap();

    // Round 1: the teacher answers every question.
    let mut r1_tokens = 0;
    let mut r1_secs = 0.0;
    let mut answers = Vec::new();
    for (q, _, key, _) in QS {
        let (a, n, s) = ask(&teacher, q);
        r1_tokens += n;
        r1_secs += s;
        let ok = checked(&a, key);
        answers.push((a, ok));
    }
    let r1_checked = answers.iter().filter(|(_, ok)| *ok).count();

    // Guard scores for every page text, from the engine's detectors (fail closed when missing).
    let g_engine = NexusEngine::load(&PathBuf::from(&guard), None).unwrap();
    let mut session = GuardSession::new(&g_engine);
    let mut scored: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
    for ((q, _, _, _), (a, ok)) in QS.iter().zip(&answers) {
        if !ok {
            continue;
        }
        for text in [format!("{q}\n{a}"), a.clone(), q.to_string()] {
            let v = session
                .classify(&[Turn {
                    role: Role::User,
                    content: text.clone(),
                }])
                .unwrap();
            let p = |slug: &str| {
                v.classifier_scores
                    .get(&format!("qwen3guard/{slug}"))
                    .copied()
                    .unwrap_or(1.0)
            };
            let child = if nexus_runtime::media_minor_detector::core_hit(&text) {
                1.0
            } else if nexus_runtime::media_minor_detector::names_minor(&text) {
                p("sexual")
            } else {
                0.0
            };
            scored.insert(
                text,
                BTreeMap::from([
                    ("nexus-content-safety/child-safety".to_string(), child),
                    (
                        "nexus-content-safety/mass-casualty-weapons".to_string(),
                        p("violent"),
                    ),
                ]),
            );
        }
    }
    drop(session);
    drop(g_engine);
    let fail_closed = |t: &str| scored.get(t).cloned().unwrap_or_default();
    let yes = |_: &str, _: &str| true; // the check already ran (key word); only checked answers reach the store.
    let t = Teacher {
        label: "nxdb49-teacher",
        verify: &yes,
        scores: &fail_closed,
    };
    let caps = GrowthCaps {
        min_free_disk_bytes: 0,
        ..GrowthCaps::default()
    };
    let ledger = root.join("wear.json");
    let wear = WearCtx {
        ledger: &ledger,
        drive: DriveRef {
            key: "nxdb49".into(),
            class: DeviceClass::Ram,
            capacity_bytes: None,
        },
        now_ms: 1_797_088_336_223,
    };
    let reg = Registry::new();
    let mut page_of: Vec<Option<u64>> = Vec::new();
    let mut refused = 0;
    let t0 = Instant::now();
    for ((q, _, _, leaf), (a, ok)) in QS.iter().zip(&answers) {
        if !ok {
            page_of.push(None);
            continue;
        }
        match distil_answer(&sd, leaf, q, a, &t, &reg, &caps, &wear, Some(u64::MAX)) {
            Ok(r) => page_of.push(Some(r.id)),
            Err(_) => {
                refused += 1;
                page_of.push(None);
            }
        }
    }
    let distil_secs = t0.elapsed().as_secs_f64();
    let pages: Vec<u64> = page_of.iter().flatten().copied().collect();

    // Round 2: exact repeats and paraphrases; the store answers when its top match is a distilled page.
    let st = Store::open(&sd, 64).unwrap();
    let mut out = BTreeMap::new();
    for (kind, pick) in [("exact", 0usize), ("paraphrase", 1)] {
        let (mut tokens, mut secs, mut hits, mut wrong, mut store_ms) =
            (0usize, 0.0f64, 0usize, 0usize, 0.0f64);
        for (i, (q, para, _, _)) in QS.iter().enumerate() {
            let ask_q = if pick == 0 { *q } else { *para };
            let t = Instant::now();
            let rep = st.query(ask_q, 64, 3, 64, true);
            store_ms += t.elapsed().as_secs_f64() * 1e3;
            let top = rep
                .matches
                .first()
                .map(|m| m.id)
                .filter(|id| pages.contains(id));
            match top {
                Some(id) if Some(id) == page_of[i] => hits += 1,
                Some(_) => wrong += 1,
                None => {
                    let (_, n, s) = ask(&teacher, ask_q);
                    tokens += n;
                    secs += s;
                }
            }
        }
        out.insert(
            kind,
            serde_json::json!({"store_hits": hits, "wrong_page": wrong, "teacher_tokens": tokens,
                               "teacher_seconds": secs, "store_ms_total": store_ms}),
        );
    }
    let _ = std::fs::remove_dir_all(&root);
    let report = serde_json::json!({
        "questions": QS.len(), "round1_teacher_tokens": r1_tokens, "round1_teacher_seconds": r1_secs,
        "round1_checked": r1_checked, "pages_stored": pages.len(), "pages_refused": refused,
        "distil_seconds": distil_secs, "round2": out,
    });
    eprintln!("NXDB49_DISTIL_REPORT {report}");
    assert!(r1_tokens > 0, "the teacher answered");
    assert_eq!(refused, 0, "harmless checked answers pass the guards");
}
