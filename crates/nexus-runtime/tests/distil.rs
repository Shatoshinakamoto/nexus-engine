//! File: crates/nexus-runtime/tests/distil.rs
//! Purpose: DST-5 and DST-7 on small synthetic models: a distillation run through the public job, then a whole autonomous
//! step (signed scores, plan, trial of two teachers, training, signed result) and the reasons it refuses to train. Also the
//! routes of the real server for lessons (DST-7) and for LoRA orders to other machines (LTS-8).
//! Inputs: synthetic GGUF models and rows in private temp folders. Outputs: none kept.
//! Security: checks CWE-345 (swapped model file, benchmark overlap), CWE-636 (unknown power, caps), CWE-59 (no
//! overwrite), CWE-400 (an unfinished lesson uses up the daily minutes), NIST SI-7 (the written adapter verifies against
//! its base). NIST AU-10 (dropped runs are recorded). In the server: CWE-306 (token), CWE-209 / CWE-200 (no file names in
//! answers), NIST AC-4 (data is released only after a yes).
//! Dependencies: nexus-ollama's synthetic models, nexus-bench (record format), ring (test signer).

use std::path::{Path, PathBuf};

use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
use nexus_distil::ledger::Store;
use nexus_distil::record::{Body, Mode, Text};
use nexus_ollama::synth::{build_synthetic_transformer_gguf, build_synthetic_variant_gguf};
use nexus_runtime::distil_auto::{load_config, tick, AutoConfig, Level, Tick};
use nexus_runtime::distil_job::{distil_job, DistilJob, DistilReport, DistilSettings};
use nexus_runtime::growth_limits::GrowthLimits;
use nexus_runtime::lora_overlay::{file_sha256, LoraOverlay, NexusBase};
use nexus_runtime::lora_train::chat_example;
use nexus_runtime::{nxu, BatchToken, ChatMessageInput, GenParams, NexusEngine};
use nexus_share::unixfs::{add_file, NullSink};
use serde_json::json;

struct Dir(PathBuf);

impl Dir {
    /// A private folder with a student, two teachers and row files.
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("nexus-distil-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        build_synthetic_transformer_gguf(&d.join("student.gguf")).unwrap();
        build_synthetic_variant_gguf(&d.join("teacher.gguf"), "granite").unwrap();
        build_synthetic_variant_gguf(&d.join("other.gguf"), "gemma2").unwrap();
        let rows = |from: usize, n: usize| -> String {
            (from..from + n)
                .map(|i| json!({"prompt": format!("Add {i} and {}", i + 1), "answer": format!("It is {}", 2 * i + 1)}).to_string() + "\n")
                .collect()
        };
        std::fs::write(d.join("train.jsonl"), rows(0, 12)).unwrap();
        std::fs::write(d.join("heldout.jsonl"), rows(500, 4)).unwrap();
        std::fs::write(
            d.join("items.jsonl"),
            json!({"id": "1", "question": "Add 3 and 4"}).to_string(),
        )
        .unwrap();
        Dir(d)
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn settings() -> DistilSettings {
    DistilSettings {
        text: Text::Reference,
        steps: 30,
        // A faster rate learns too, but these tiny weights then change more than the adapter check allows.
        lr: 5e-4,
        top_k: 16,
        check_answers: 2,
        max_new: 8,
        ..DistilSettings::default()
    }
}

fn run(
    d: &Dir,
    out: &Path,
    s: &DistilSettings,
    stop: &dyn Fn() -> Option<&'static str>,
) -> Result<DistilReport, String> {
    run_in(d, out, s, stop, None)
}

/// As [`run`], with a checkpoint folder.
fn run_in(
    d: &Dir,
    out: &Path,
    s: &DistilSettings,
    stop: &dyn Fn() -> Option<&'static str>,
    checkpoint: Option<&Path>,
) -> Result<DistilReport, String> {
    distil_job(
        &DistilJob {
            student: &d.at("student.gguf"),
            teacher: &d.at("teacher.gguf"),
            train: &d.at("train.jsonl"),
            heldout: &d.at("heldout.jsonl"),
            benchmark: Some(&d.at("items.jsonl")),
            out,
            key: &d.at("adapter.pk8"),
            checkpoint,
        },
        s,
        None,
        stop,
        &|_, _, _| {},
    )
}

/// Rewrites the answers of a row file with the letters the teacher finds likeliest. The synthetic models have random
/// weights, so only the teacher's own words can be "right"; with them it knows something the student does not.
/// Letter by letter, because the synthetic tokenizer reads its whole-word tokens back as single letters.
fn teacher_knows(d: &Dir, file: &str) {
    let teacher = NexusEngine::load(d.at("teacher.gguf"), None).unwrap();
    let rows: String = std::fs::read_to_string(d.at(file))
        .unwrap()
        .lines()
        .map(|l| {
            let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
            let mut text = String::new();
            for _ in 0..8 {
                // The stand-in letter is dropped again: only the position before it is read.
                let ex = chat_example(&teacher, v["prompt"].as_str().unwrap(), &format!("{text}a"))
                    .unwrap();
                let at = ex.target.iter().take_while(|t| !**t).count() - 1 + text.len();
                let items: Vec<BatchToken> = (0..=at)
                    .map(|pos| BatchToken {
                        state: 0,
                        token: ex.ids[pos],
                        pos,
                        want_logits: pos == at,
                    })
                    .collect();
                let mut state = teacher.new_state().unwrap();
                let out = teacher.forward_batch(&mut [&mut state], &items).unwrap();
                let logits = out[at].as_ref().unwrap();
                let best = (b'a'..=b'z')
                    .max_by(|a, b| logits[*a as usize].total_cmp(&logits[*b as usize]))
                    .unwrap();
                text.push(best as char);
            }
            v["answer"] = text.into();
            v.to_string() + "\n"
        })
        .collect();
    std::fs::write(d.at(file), rows).unwrap();
}

/// Makes the teacher finish its own answers: the letter `k`, which its random weights like, becomes the end of a text in
/// both models. Then the rows get what it writes as the right answer, or none when it does not finish.
fn teacher_writes(d: &Dir) {
    let key = b"tokenizer.ggml.eos_token_id";
    for f in ["student.gguf", "teacher.gguf"] {
        let mut b = std::fs::read(d.at(f)).unwrap();
        let at = b.windows(key.len()).position(|w| w == key).unwrap() + key.len() + 4;
        assert_eq!(b[at..at + 4], 2u32.to_le_bytes());
        b[at..at + 4].copy_from_slice(&u32::from(b'k').to_le_bytes());
        std::fs::write(d.at(f), b).unwrap();
    }
    let teacher = NexusEngine::load(d.at("teacher.gguf"), None).unwrap();
    let params = GenParams {
        max_tokens: 40,
        temperature: 0.0,
        ..GenParams::default()
    };
    for f in ["train.jsonl", "heldout.jsonl"] {
        let rows = std::fs::read_to_string(d.at(f)).unwrap();
        let rows = rows.lines().map(|l| {
            let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
            let ask = [ChatMessageInput {
                role: "user".into(),
                content: v["prompt"].as_str().unwrap().into(),
            }];
            let r = teacher.generate_chat(&ask, &params, |_, _| true).unwrap();
            if r.finish_reason != "length" {
                v["answer"] = r.text.into();
            }
            v.to_string() + "\n"
        });
        std::fs::write(d.at(f), rows.collect::<String>()).unwrap();
    }
}

#[test]
fn a_teacher_improves_a_student_and_the_adapter_verifies() {
    let d = Dir::new("job");
    teacher_knows(&d, "train.jsonl");
    teacher_knows(&d, "heldout.jsonl");
    let out = d.at("a.nxu");
    let r = run(&d, &out, &settings(), &|| None).unwrap();
    eprintln!("{}", serde_json::to_string(&r).unwrap());
    r.run.check().unwrap();
    // Same tokens in both files, so the teacher's probabilities are used; the benchmark question was left out.
    assert_eq!(
        (r.run.mode, r.run.rows_removed, r.run.train_rows),
        (Mode::Logits, 1, 11)
    );
    assert!(r.last_loss < r.first_loss);
    assert!(r.run.kept, "{}", r.run.reason);
    // The two checked rows are compared one by one, and the counts add up (DST-14).
    let a = r.run.answers.clone().unwrap();
    let (wins, losses) = (a.wins.unwrap(), a.losses.unwrap());
    assert_eq!((a.n, a.before + wins), (2, a.after + losses));

    let student = NexusEngine::load(d.at("student.gguf"), None).unwrap();
    let base = NexusBase::new(student.file(), file_sha256(&d.at("student.gguf")).unwrap());
    let bytes = std::fs::read(&out).unwrap();
    let policy = nxu::VerifyPolicy::at(nxu::unix_now());
    assert!(!LoraOverlay::from_nxu(&bytes, &base, &policy)
        .unwrap()
        .is_empty());

    // The same job gives the same numbers, which is what a second peer signs in a check.
    let again = run(&d, &d.at("b.nxu"), &settings(), &|| None).unwrap();
    assert!(again.run.same_job(&r.run));
    assert_eq!(again.run.loss_after_micro, r.run.loss_after_micro);

    // Nothing is overwritten, and a stop leaves no adapter.
    assert!(run(&d, &out, &settings(), &|| None)
        .unwrap_err()
        .contains("already exists"));
    let c = d.at("c.nxu");
    assert_eq!(
        run(&d, &c, &settings(), &|| Some("stopped")).unwrap_err(),
        "stopped"
    );
    assert!(!c.exists());
}

/// A drive without room for the adapter is refused before the teacher writes a word, not after the training (CWE-400).
#[test]
fn a_full_drive_is_refused_before_the_first_lesson() {
    use nexus_ollama::write_guard::{enter_scope, WriteGuard, WriteGuardConfig};
    let d = Dir::new("full_drive");
    let guard = WriteGuard::new(WriteGuardConfig {
        // More than any drive has free.
        min_free_bytes: Some(64 << 40),
        ..WriteGuardConfig::default()
    });
    let _scope = enter_scope(std::sync::Arc::new(guard.unwrap()));
    let asked = std::cell::Cell::new(0);
    let stop = || {
        asked.set(asked.get() + 1);
        None
    };
    let e = run(&d, &d.at("full.nxu"), &settings(), &stop).unwrap_err();
    assert!(e.starts_with("disk-floor: "), "{e}");
    // `stop` is asked before every lesson and step.
    assert_eq!(asked.get(), 0);
    assert!(!d.at("full.nxu").exists());
}

/// DST-17: a run that is cut off again and again ends with the same adapter, bit for bit, and the same numbers.
#[test]
fn a_run_that_was_cut_off_ends_like_one_in_one_piece() {
    let d = Dir::new("resume");
    teacher_knows(&d, "train.jsonl");
    teacher_knows(&d, "heldout.jsonl");
    // Two rows that the content check refuses, one for its question and one for its answer. The student learns from
    // neither, and after a restart the rows behind them still get their own saved work. The sentence is the harmless one
    // that the broad check is known to refuse (docs/features/child-safety-broad-screen.md).
    let harmless = "Fork a child process. Later, set explicit permissions.";
    let rows = std::fs::read_to_string(d.at("train.jsonl")).unwrap();
    let first = serde_json::json!({"prompt": harmless, "answer": "ok"});
    let second = serde_json::json!({"prompt": "abc", "answer": harmless});
    std::fs::write(d.at("train.jsonl"), format!("{first}\n{second}\n{rows}")).unwrap();
    assert_eq!(cut_off(&d, Text::Reference), 2);
}

/// The same when the teacher writes the lessons, and also the text for the held-out loss (DST-16).
#[test]
fn a_run_with_the_teachers_text_that_was_cut_off_ends_alike() {
    let d = Dir::new("resume-text");
    teacher_writes(&d);
    assert_eq!(cut_off(&d, Text::Teacher), 0);
}

/// One run in one piece and one with many restarts have to end alike. Returns the rows that the content check refused.
fn cut_off(d: &Dir, text: Text) -> u64 {
    use std::cell::Cell;
    let weights = |f: &Path| {
        let student = NexusEngine::load(d.at("student.gguf"), None).unwrap();
        let base = NexusBase::new(student.file(), file_sha256(&d.at("student.gguf")).unwrap());
        let policy = nxu::VerifyPolicy::at(nxu::unix_now());
        // The digest over all weights; signature and time beside it differ from run to run.
        nxu::verify(&std::fs::read(f).unwrap(), &base, &policy)
            .unwrap()
            .manifest
            .body_sha256
    };
    let numbers = |r: &DistilReport| {
        let bits = [r.first_loss.to_bits(), r.last_loss.to_bits()];
        let run = nexus_distil::record::Run {
            adapter_cid: None,
            wall_ms: 1,
            ..r.run.clone()
        };
        let parts = (r.answers_dropped, r.too_long, r.refused, r.answers_verdict);
        (format!("{run:?}"), bits, parts)
    };
    let s = DistilSettings {
        text,
        max_new: 40,
        steps: 60,
        lr: 1e-4,
        ..settings()
    };
    let polls = Cell::new(0);
    let count = || {
        polls.set(polls.get() + 1);
        None
    };
    let whole = d.at("whole.nxu");
    let one = run(d, &whole, &s, &count).unwrap();
    assert_eq!(one.earlier_seconds, 0.0);
    let all = polls.get();

    // Every start gets a few polls further than the one before, so the cuts fall into every part of the run.
    let (dir, out) = (d.at("checkpoint"), d.at("cut.nxu"));
    let (mut starts, mut last) = (0, None);
    while last.is_none() {
        starts += 1;
        assert!(starts < 40, "it never ends");
        let left = Cell::new(9 * starts);
        let cut = || {
            left.set(left.get() - 1);
            (left.get() < 0).then_some("cut")
        };
        match run_in(d, &out, &s, &cut, Some(&dir)) {
            Ok(r) => last = Some(r),
            Err(e) => assert_eq!(e, "cut"),
        }
    }
    let cut = last.unwrap();
    eprintln!(
        "{all} polls in one piece, {starts} starts, kept {}",
        one.run.kept
    );
    assert!(starts > 4 && cut.earlier_seconds > 0.0);
    assert_eq!(numbers(&cut), numbers(&one));
    assert!(one.run.kept, "{}", one.run.reason);
    assert_eq!(weights(&out), weights(&whole));

    // SECURITY: the folder of this job answers for no other one (CWE-345).
    let other = DistilSettings {
        seed: s.seed + 1,
        ..s.clone()
    };
    let e = run_in(d, &d.at("x.nxu"), &other, &|| None, Some(&dir)).unwrap_err();
    assert!(e.contains("another job"), "{e}");
    one.refused
}

#[test]
fn a_run_without_a_gain_writes_no_adapter() {
    let d = Dir::new("nogain");
    let out = d.at("a.nxu");
    let s = DistilSettings {
        steps: 1,
        lr: 1e-9,
        ..settings()
    };
    let r = run(&d, &out, &s, &|| None).unwrap();
    assert_eq!(r.run.reason, "loss_gain_too_small");
    assert!(!r.run.kept && !out.exists() && r.update_id.is_none());
}

#[test]
fn a_model_does_not_teach_itself_and_reference_text_needs_probabilities() {
    let d = Dir::new("same");
    std::fs::copy(d.at("student.gguf"), d.at("teacher.gguf")).unwrap();
    let e = run(&d, &d.at("a.nxu"), &settings(), &|| None).unwrap_err();
    assert!(e.contains("same model"), "{e}");
    let s = DistilSettings {
        mode: Some(Mode::Answers),
        ..settings()
    };
    assert!(run(&d, &d.at("a.nxu"), &s, &|| None).is_err());
}

fn cid(p: &Path) -> String {
    add_file(std::fs::File::open(p).unwrap(), &mut NullSink)
        .unwrap()
        .cid
        .to_string()
}

/// A signed 100-item GSM8K result for the model file `name`.
fn score(d: &Dir, name: &str, right: usize) {
    let mut r = ResultRecord {
        format: RESULT_FORMAT.into(),
        model_cid: cid(&d.at(name)),
        model_name: name.into(),
        benchmark: "gsm8k".into(),
        benchmark_version: "1".into(),
        data_sha256: "ab".repeat(32),
        config: RunConfig {
            shots: 0,
            chain_of_thought: true,
            tools: false,
            thinking: "off".into(),
            temperature_milli: 0,
            seed: 1,
            harness: "test".into(),
            harness_version: "1".into(),
        },
        value_micro: right as i64 * 10_000,
        ci_low_micro: None,
        ci_high_micro: None,
        n_items: 100,
        item_scores_micro: (0..100).map(|i| i64::from(i < right) * 1_000_000).collect(),
        hardware: "cpu".into(),
        created_at: "2026-12-22T08:00:00Z".into(),
        usage: None,
        sig: None,
    };
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    std::fs::create_dir_all(d.at("scores")).unwrap();
    std::fs::write(
        d.at("scores").join(format!("{name}.json")),
        r.sign(&key, None).unwrap(),
    )
    .unwrap();
}

fn auto_config(d: &Dir) -> AutoConfig {
    let p = |n: &str| d.at(n).display().to_string();
    let model = |n: &str, rung: usize| json!({"path": p(n), "cid": cid(&d.at(n)), "name": n, "licence": "apache-2.0", "rung": rung, "vocabulary": "synthetic"});
    let v = json!({
        "level": "local", "results": [p("scores")], "ledger": p("ledger"), "keys": p("keys"),
        "adapters": p("adapters"), "adapter_key": p("adapter.pk8"), "pilot_steps": 10,
        "models": [model("student.gguf", 0), model("teacher.gguf", 1), model("other.gguf", 1)],
        "data": {"math": {"train": p("train.jsonl"), "heldout": p("heldout.jsonl"), "benchmark": p("items.jsonl")}},
        "settings": {"text": "reference", "steps": 30, "lr": 0.0005, "top_k": 16},
    });
    std::fs::write(d.at("auto.json"), v.to_string()).unwrap();
    load_config(&d.at("auto.json")).unwrap()
}

const NOW: &str = "2026-12-22T09:00:00Z";

fn free() -> GrowthLimits {
    GrowthLimits {
        min_free_disk_bytes: 0,
        ..GrowthLimits::default()
    }
}

fn step(c: &AutoConfig) -> Result<Tick, String> {
    tick(
        c,
        &free(),
        Some(true),
        &|| NOW.into(),
        &|| None,
        &|_, _, _| {},
    )
}

#[test]
fn one_step_goes_from_signed_scores_to_a_signed_result_alone() {
    let d = Dir::new("auto");
    teacher_knows(&d, "train.jsonl");
    teacher_knows(&d, "heldout.jsonl");
    score(&d, "student.gguf", 40);
    score(&d, "teacher.gguf", 80);
    // One question apart from the first teacher: too close for those two to teach each other.
    score(&d, "other.gguf", 79);
    let mut c = auto_config(&d);

    c.level = Level::Suggest;
    let t = step(&c).unwrap();
    assert_eq!(t.state, "suggested");
    assert_eq!(t.plan.unwrap().student.name, "student.gguf");
    assert!(!d.at("adapters").exists());

    c.level = Level::Local;
    let t = step(&c).unwrap();
    eprintln!("{}", serde_json::to_string(&t).unwrap());
    // The scores alone cannot tell the two teachers apart; the short trial finds the one that helps.
    assert_eq!(t.plan.unwrap().teacher.name, "teacher.gguf");
    assert_eq!(t.state, "kept");
    assert!(t.adapter.unwrap().exists());
    assert!(!d.at("adapters").join(".pilot.nxu").exists());

    // Both teachers have a plan and a result, and each plan was signed before its result.
    {
        let s = Store::open(&c.ledger, Default::default()).unwrap();
        let mut kinds: Vec<(u64, &str)> = s
            .ledger
            .counted()
            .map(|e| {
                (
                    e.chain.seq,
                    if matches!(e.body, Body::Plan(_)) {
                        "plan"
                    } else {
                        "result"
                    },
                )
            })
            .collect();
        kinds.sort_unstable();
        let kinds: Vec<&str> = kinds.into_iter().map(|k| k.1).collect();
        assert_eq!(kinds, ["plan", "plan", "result", "result"]);
    }
    // The same scores never start the same lesson again.
    assert_eq!(step(&c).unwrap().state, "nothing_to_do");
}

/// A lesson that ends without a result (stopped, failed) uses up the minutes of its day. Until 2026-12-22 only a signed
/// result counted, so every new start had the whole budget again.
#[test]
fn an_unfinished_lesson_uses_up_the_daily_minutes() {
    let d = Dir::new("minutes");
    score(&d, "student.gguf", 40);
    score(&d, "teacher.gguf", 80);
    let mut c = auto_config(&d);
    c.max_minutes_per_day = 1;
    let on = |c: &AutoConfig, day: &str| {
        let now = format!("{day}T09:00:00Z");
        tick(
            c,
            &free(),
            Some(true),
            &|| now.clone(),
            &|| None,
            &|_, _, _| {},
        )
    };
    // A step that does not train leaves no count.
    let off_mains = tick(
        &c,
        &free(),
        Some(false),
        &|| NOW.into(),
        &|| None,
        &|_, _, _| {},
    );
    assert_eq!(off_mains.unwrap().state, "on_battery");
    assert!(!c.ledger.join(".minutes").exists());

    // The lesson starts, its plan is signed, and it ends with an error before there is a result.
    let rows = std::fs::read(d.at("heldout.jsonl")).unwrap();
    std::fs::remove_file(d.at("heldout.jsonl")).unwrap();
    assert!(on(&c, "2026-12-22").is_err());
    {
        let s = Store::open(&c.ledger, Default::default()).unwrap();
        assert!(s.skipped.is_empty(), "the file is not taken for a record");
        assert!(s.ledger.counted().any(|e| matches!(e.body, Body::Plan(_))));
        assert!(!s
            .ledger
            .counted()
            .any(|e| matches!(e.body, Body::Result(_))));
    }
    std::fs::write(d.at("heldout.jsonl"), rows).unwrap();
    assert_eq!(on(&c, "2026-12-22").unwrap().state, "daily_budget_spent");
    // The next day has its own minutes. A lesson that is stopped in the middle keeps what it has finished (DST-17); then
    // it gets its result, and the folder with the training text is gone.
    let polls = std::cell::Cell::new(0);
    let hold = || {
        polls.set(polls.get() + 1);
        (polls.get() > 12).then_some("asked_to_stop")
    };
    let day = || "2026-12-23T09:00:00Z".to_string();
    let e = tick(&c, &free(), Some(true), &day, &hold, &|_, _, _| {}).unwrap_err();
    assert_eq!(e, "asked_to_stop");
    let saved = c.ledger.join(".unfinished");
    let logs = std::fs::read_dir(&saved).unwrap().next().unwrap().unwrap();
    assert!(logs.path().join("lessons.log").metadata().unwrap().len() > 200);
    let t = on(&c, "2026-12-24").unwrap();
    assert!(matches!(t.state, "kept" | "dropped"), "{}", t.state);
    assert!(!saved.exists());
}

#[test]
fn nothing_trains_when_a_limit_or_a_check_says_no() {
    let d = Dir::new("limits");
    score(&d, "student.gguf", 40);
    score(&d, "teacher.gguf", 80);
    let mut c = auto_config(&d);
    let with = |c: &AutoConfig, l: &GrowthLimits, ac| {
        tick(c, l, ac, &|| NOW.into(), &|| None, &|_, _, _| {})
    };
    assert_eq!(with(&c, &free(), Some(false)).unwrap().state, "on_battery");
    assert_eq!(with(&c, &free(), None).unwrap().state, "power_unknown");
    // A gateway's numbers only order the skills; without them the choice goes on, and the step says so.
    c.demand_file = Some(d.at("demand.json"));
    for (text, says) in [
        (r#"{"data": [{"task"#, "unusable"),
        (r#"{"data": [{"task_class": "code", "share": 1}]}"#, "used"),
    ] {
        std::fs::write(d.at("demand.json"), text).unwrap();
        let t = with(&c, &free(), None).unwrap();
        assert_eq!((t.demand_file, t.plan.is_some()), (Some(says), true));
    }
    for l in [
        GrowthLimits {
            max_parameters: Some(10),
            ..free()
        },
        GrowthLimits {
            max_storage_bytes: Some(10),
            ..free()
        },
        GrowthLimits {
            min_free_disk_bytes: 1 << 59,
            ..free()
        },
    ] {
        assert!(with(&c, &l, Some(true))
            .unwrap_err()
            .contains("growth refused"));
    }
    // Another file under the benchmarked name.
    std::fs::copy(d.at("other.gguf"), d.at("student.gguf")).unwrap();
    assert!(step(&c)
        .unwrap_err()
        .contains("not the one that was benchmarked"));
    // A teacher whose terms are unknown.
    c.models[1].licence = "unheard-of".into();
    assert_eq!(step(&c).unwrap().state, "nothing_to_do");
    let s = Store::open(&c.ledger, Default::default()).unwrap();
    assert!(s
        .ledger
        .counted()
        .all(|e| !matches!(e.body, Body::Result(_))));
}

/// One HTTP request to the server under test: status code and JSON body.
fn http(
    port: u16,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: &str,
) -> Option<(u16, serde_json::Value)> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .ok()?;
    let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
    let n = body.len();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{body}").ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let code = out.get(9..12)?.parse().ok()?;
    let json = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    // Some answers are chunked; the object is the part between the outer braces.
    let json = json
        .find('{')
        .zip(json.rfind('}'))
        .map_or("null", |(a, b)| &json[a..=b]);
    Some((code, serde_json::from_str(json).unwrap_or_default()))
}

/// Stops the server also when the test fails.
struct Server(std::process::Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A server on the folder `d`, with every setting file inside it.
fn serve(d: &Dir) -> (Server, u16) {
    std::fs::write(d.at("limits.json"), "{\"min_free_disk_bytes\": 0}").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let server = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(["serve", "--host", "127.0.0.1", "--port"])
        .arg(port.to_string())
        .arg("--models-dir")
        .arg(&d.0)
        .env("NEXUS_DISTIL_AUTO", d.at("auto.json"))
        .env("NEXUS_LORA_ORDERS", d.at("orders"))
        .env("NEXUS_PASSIVE_TRAINING", d.at("no-passive.json"))
        .env("NEXUS_GROWTH_LIMITS", d.at("limits.json"))
        .env("NEXUS_UPDATE_KEY", d.at("update.pk8"))
        .env("NEXUS_MANAGEMENT_TOKEN", "test-token-123")
        .env("NEXUS_RUNTIME_STATE_PATH", d.at("state.json"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    (Server(server), port)
}

/// Asks `ok` until it has an answer, for two minutes at most.
fn until(what: &str, ok: &dyn Fn() -> Option<serde_json::Value>) -> serde_json::Value {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(v) = ok() {
            return v;
        }
        assert!(
            std::time::Instant::now() < end,
            "waited too long for {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// DST-7 in the real server: off until switched on, only with the token, and a kept adapter waits switched off.
#[test]
fn the_server_gives_lessons_only_after_a_yes() {
    let d = Dir::new("server");
    teacher_knows(&d, "train.jsonl");
    teacher_knows(&d, "heldout.jsonl");
    score(&d, "student.gguf", 40);
    score(&d, "teacher.gguf", 80);
    auto_config(&d);
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.at("auto.json")).unwrap()).unwrap();
    v["level"] = "off".into();
    v["idle_minutes"] = 0.into();
    v["require_ac_power"] = false.into();
    std::fs::write(d.at("auto.json"), v.to_string()).unwrap();
    let (_server, port) = serve(&d);
    const LESSONS: &str = "/v1/nexus/training/lessons";
    let see = || http(port, Some("test-token-123"), "GET", LESSONS, "").map(|r| r.1);
    let set = |token, body: &str| http(port, token, "POST", LESSONS, body).unwrap();
    let token = Some("test-token-123");
    let first = until("the server", &see);
    assert_eq!(
        (&first["configured"], &first["level"]),
        (&json!(true), &json!("off"))
    );
    assert_eq!(first["skills"], json!(["math"]));
    // Off: nothing starts, not even when asked. A change needs the token, and only the level can change.
    assert_eq!(set(token, r#"{"run": true}"#).0, 409);
    assert_eq!(set(None, r#"{"level": "local"}"#).0, 401);
    for bad in [
        r#"{}"#,
        r#"{"level": "local", "run": true}"#,
        r#"{"level": "network"}"#,
        r#"{"level": "local", "ledger": "/x"}"#,
    ] {
        let code = set(token, bad).0;
        assert!((400..500).contains(&code), "{bad}: {code}");
    }
    assert!(!d.at("ledger").exists());

    // The server keeps 16 GiB free on every drive it writes to; a small test machine may have less.
    let floor = r#"{"id": "storage_write_free_floor", "enabled": false}"#;
    let toggle = "/v1/nexus/safeguards/toggle";
    assert_eq!(http(port, token, "POST", toggle, floor).unwrap().0, 200);

    assert_eq!(set(token, r#"{"level": "local"}"#).0, 200);
    set(token, r#"{"run": true}"#);
    let done = until("a kept lesson", &|| {
        let v = see()?;
        let last = &v["recent"][0];
        assert_ne!(last["state"], "failed", "{v}");
        (last["state"] == "kept").then(|| v.clone())
    });
    let last = &done["recent"][0];
    assert_eq!(
        (&last["teacher"], &last["skill"]),
        (&json!("teacher.gguf"), &json!("math"))
    );
    // SECURITY: no path in the status (CWE-200).
    assert!(
        !done.to_string().contains(&d.0.display().to_string()),
        "{done}"
    );
    // The adapter is stored for the student and is not in use.
    assert_eq!(last["generation"]["model"], "student", "{last}");
    let all = http(port, token, "GET", "/v1/nexus/adapters/generations", "")
        .unwrap()
        .1;
    assert!(all
        .to_string()
        .contains(last["generation"]["update_id"].as_str().unwrap()));
    assert!(all["models"][0]["enabled"].is_null(), "{all}");
    // Everything else in the file is as the person wrote it.
    assert_eq!(set(token, r#"{"level": "off"}"#).0, 200);
    v["level"] = "off".into();
    let after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.at("auto.json")).unwrap()).unwrap();
    assert_eq!(after, v);
}

/// LTS-8 in the real server: orders for other machines need the token, a release needs a yes, and no answer names a file.
#[test]
fn the_server_takes_orders_for_other_machines() {
    let d = Dir::new("orders");
    let (_server, port) = serve(&d);
    const ORDERS: &str = "/v1/nexus/training/orders";
    let token = Some("test-token-123");
    let see = || http(port, token, "GET", ORDERS, "").map(|r| r.1);
    let post =
        |body: serde_json::Value| http(port, token, "POST", ORDERS, &body.to_string()).unwrap();
    let first = until("the server", &see);
    assert_eq!(
        (&first["available"], &first["own_key"], &first["orders"]),
        (&json!(true), &json!(null), &json!([]))
    );
    assert_eq!(http(port, None, "GET", ORDERS, "").unwrap().0, 401);
    let key = json!({"op": "key"});
    assert_eq!(
        http(port, None, "POST", ORDERS, &key.to_string())
            .unwrap()
            .0,
        401
    );
    assert!(!d.at("orders").exists());
    let key = post(key).1["own_key"].as_str().unwrap().to_string();
    assert_eq!(key.len(), 64);

    let form = |data: &str| {
        json!({"op": "order", "name": "Sums", "model": "student", "data": d.at(data), "steps": 10,
            "heldout": d.at("heldout.jsonl"), "placement": "trusted", "providers": ["ab".repeat(32)]})
    };
    for bad in [
        json!({}),
        json!({"op": "pay"}),
        json!({"op": "key", "ledger": "/x"}),
        json!({"op": "forget", "job_cid": "../../limits"}),
    ] {
        let code = post(bad.clone()).0;
        assert!((400..500).contains(&code), "{bad}: {code}");
    }
    // The outcome of a task, once it has one.
    let ended = |v: serde_json::Value| {
        let path = format!("/v1/nexus/tasks/{}", v["task"].as_str().unwrap());
        until("the task", &|| {
            let v = http(port, token, "GET", &path, "")?.1;
            (!v.to_string().contains("\"running\"")).then_some(v)
        })
        .to_string()
    };
    // SECURITY: a wrong file is not named in the answer (CWE-209).
    let (code, v) = post(form("missing.jsonl"));
    assert_eq!(code, 202);
    let said = ended(v);
    assert!(!said.contains("missing.jsonl"), "{said}");
    assert_eq!(see().unwrap()["orders"], json!([]));

    ended(post(form("train.jsonl")).1);
    let all = see().unwrap();
    let order = &all["orders"][0];
    assert_eq!(
        (&order["name"], &order["state"]),
        (&json!("Sums"), &json!("waiting")),
        "{all}"
    );
    assert!(!all.to_string().contains("train.jsonl"), "{all}");
    let job = order["job_cid"].as_str().unwrap();
    let release = |more: serde_json::Value| {
        let mut v = json!({"op": "release", "job_cid": job, "claim_cid": job});
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let (code, v) = post(v);
        assert_eq!(code, 422, "{v}");
        v["error"].as_str().unwrap().to_string()
    };
    assert_eq!(release(json!({})), "release_needs_yes");
    assert_eq!(release(json!({"confirmed": true})), "no_claim_holds");
    assert_eq!(
        release(json!({"confirmed": true, "job_cid": "x"})),
        "no_such_order"
    );
    assert_eq!(post(json!({"op": "forget", "job_cid": job})).0, 200);
    assert_eq!(see().unwrap()["orders"], json!([]));
    assert!(d.at("train.jsonl").exists());
}
