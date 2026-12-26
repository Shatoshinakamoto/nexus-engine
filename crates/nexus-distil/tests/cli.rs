//! File: crates/nexus-distil/tests/cli.rs
//! Purpose: runs the real `nexus-distil` program through the life of one pair on two machines (choose, plan, train
//! report, result, second measurement, exchange of records), through the encrypted hand-over of a LoRA job's training
//! data to one provider (LTS-2), through the choice among providers that claimed a job (LTS-4), and through hostile input.
//! Inputs: synthetic signed benchmark results in a private temp folder. Outputs: none kept.
//! Security: checks CWE-347 (changed records refused), CWE-345 (numbers that fail the gate cannot be signed as kept),
//! CWE-59 (links), CWE-209 (errors never quote file contents), CWE-200 / CWE-311 (training data leaves only sealed, to
//! a named provider, on the person's yes). NIST SI-10, AU-10, AC-4, SC-8.
//! Dependencies: ring (test signer), nexus-bench (record format), the program under test.

use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
use nexus_share::cid::{Cid, CODEC_RAW};
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("nexus-distil-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
    fn write(&self, name: &str, v: &Value) -> String {
        std::fs::write(self.0.join(name), v.to_string()).unwrap();
        self.path(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the program; returns exit code, stdout as JSON (null when empty) and stderr.
fn cli(args: &[&str]) -> (i32, Value, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_nexus-distil"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn ok(args: &[&str]) -> Value {
    let (code, v, err) = cli(args);
    assert_eq!(code, 0, "{args:?}: {err}");
    v
}

fn refused(args: &[&str], code: &str) {
    let (exit, _, err) = cli(args);
    assert_eq!(
        (exit, err.trim()),
        (1, format!("error: {code}").as_str()),
        "{args:?}"
    );
}

fn cid(tag: &str) -> String {
    Cid::of(CODEC_RAW, tag.as_bytes()).to_string()
}

/// A signed 100-item GSM8K result with `right` right answers.
fn bench(dir: &Path, model: &str, right: usize) {
    bench_of(dir, model, &cid(model), "gsm8k", right);
}

/// The same for any benchmark, and for a model whose content id is known.
fn bench_of(dir: &Path, model: &str, model_cid: &str, benchmark: &str, right: usize) {
    let items: Vec<i64> = (0..100).map(|i| i64::from(i < right) * 1_000_000).collect();
    let mut r = ResultRecord {
        format: RESULT_FORMAT.into(),
        model_cid: model_cid.into(),
        model_name: model.into(),
        benchmark: benchmark.into(),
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
        item_scores_micro: items,
        hardware: "cpu".into(),
        created_at: "2026-12-22T08:00:00Z".into(),
        usage: None,
        sig: None,
    };
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join(format!("{model}-{benchmark}.json")),
        r.sign(&key, None).unwrap(),
    )
    .unwrap();
}

fn models(d: &Dir, teacher_licence: &str) -> String {
    d.write(
        "models.json",
        &json!([
            {"cid": cid("big"), "name": "Big", "licence": teacher_licence, "rung": 1, "vocabulary": "v1"},
            {"cid": cid("small"), "name": "Small", "licence": "apache-2.0", "rung": 0, "vocabulary": "v1"},
        ]),
    )
}

/// A report as `nexus-runtime distil` writes it.
fn report(after: i64, kept: bool) -> Value {
    let mut v = json!({
        "mode": "logits", "teacher_base": "11".repeat(32), "student_base": "22".repeat(32),
        "train_sha256": "33".repeat(32), "heldout_sha256": "44".repeat(32), "train_rows": 80, "heldout_rows": 40,
        "settings": {"steps": 80, "batch": 1, "rank": 8, "alpha_milli": 16000, "lr_nano": 200000, "max_seq": 512,
                     "seed": 1, "top_k": 64, "text": "reference"},
        "loss_before_micro": 600000, "loss_after_micro": after, "kept": kept,
        "reason": if kept { "kept" } else { "loss_gain_too_small" },
        "overlap_checked": true, "rows_removed": 0, "hardware": "x86_64 cpu, 4 threads", "wall_ms": 1000,
    });
    if kept {
        v["adapter_cid"] = json!(cid("adapter"));
    }
    v
}

#[test]
fn a_pair_goes_from_scores_to_a_confirmed_result_on_two_machines() {
    let d = Dir::new("life");
    let scores = d.0.join("scores");
    bench(&scores, "big", 70);
    bench(&scores, "small", 40);
    let scores = scores.display().to_string();
    let models = models(&d, "apache-2.0");
    let (led_a, key_a) = (d.path("ledger-a"), d.path("key-a"));
    let (led_b, key_b) = (d.path("ledger-b"), d.path("key-b"));

    let v = ok(&["pairs", &scores, "--models", &models]);
    assert_eq!(v["order"][0]["plan"]["teacher"]["name"], "Big", "{v}");
    assert_eq!(v["pilot"][0]["teacher_cid"], cid("big"));

    let v = ok(&[
        "plan",
        &scores,
        "--models",
        &models,
        "--ledger",
        &led_a,
        "--key-dir",
        &key_a,
    ]);
    let plan = v["plan_cid"].as_str().unwrap().to_string();
    assert_eq!(v["plan"]["mode"], "logits");
    ok(&["audit", &scores, "--plan", &plan, "--ledger", &led_a]);

    // Numbers that fail the gate cannot be signed as kept.
    let bad = d.write("bad.json", &report(599_000, true));
    refused(
        &[
            "result",
            "--plan",
            &plan,
            "--run",
            &bad,
            "--ledger",
            &led_a,
            "--key-dir",
            &key_a,
        ],
        "gate_not_passed",
    );
    let good = d.write("good.json", &report(500_000, true));
    let v = ok(&[
        "result",
        "--plan",
        &plan,
        "--run",
        &good,
        "--ledger",
        &led_a,
        "--key-dir",
        &key_a,
    ]);
    let result = v["result_cid"].as_str().unwrap().to_string();

    // The finished pair is not planned again.
    refused(
        &[
            "plan",
            &scores,
            "--models",
            &models,
            "--ledger",
            &led_a,
            "--key-dir",
            &key_a,
        ],
        "already_tried",
    );

    // Machine B takes A's records from files, measures the same job itself and signs what it saw.
    let out = d.path("out");
    ok(&["export", "--ledger", &led_a, "--out-dir", &out]);
    let files: Vec<String> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().path().display().to_string())
        .collect();
    let mut import: Vec<&str> = vec!["import", "--ledger", &led_b];
    import.extend(files.iter().map(String::as_str));
    assert_eq!(ok(&import)["new"], 2);
    let mine = d.write("mine.json", &report(505_000, true));
    let v = ok(&[
        "check",
        "--result",
        &result,
        "--run",
        &mine,
        "--ledger",
        &led_b,
        "--key-dir",
        &key_b,
    ]);
    assert_eq!(v["same_outcome"], true);
    let mut other = report(505_000, true);
    other["settings"]["seed"] = json!(2);
    let other = d.write("other.json", &other);
    refused(
        &[
            "check",
            "--result",
            &result,
            "--run",
            &other,
            "--ledger",
            &led_b,
            "--key-dir",
            &key_b,
        ],
        "different_job",
    );

    let v = ok(&["show", "--ledger", &led_b]);
    assert_eq!(v["records"].as_array().unwrap().len(), 3, "{v}");
    assert_eq!(
        v["signers"]
            .as_object()
            .map_or(v["signers"].as_array().map_or(0, Vec::len), |o| o.len()),
        2,
        "{v}"
    );

    // One changed digit and the record is refused.
    let f = files.iter().find(|f| f.contains(&result)).unwrap();
    let text = std::fs::read_to_string(f)
        .unwrap()
        .replace("500000", "400000");
    let changed = d.path("changed.json");
    std::fs::write(&changed, text).unwrap();
    let v = ok(&["import", &changed, "--ledger", &led_b]);
    assert_eq!(
        (v["new"].clone(), v["refused"].as_array().unwrap().len()),
        (json!(0), 1),
        "{v}"
    );
}

#[test]
fn a_teacher_whose_terms_forbid_it_never_teaches() {
    let d = Dir::new("licence");
    let scores = d.0.join("scores");
    bench(&scores, "big", 70);
    bench(&scores, "small", 40);
    let scores = scores.display().to_string();
    for licence in ["proprietary", "made-up-licence"] {
        let models = models(&d, licence);
        let (code, _, err) = cli(&[
            "plan",
            &scores,
            "--models",
            &models,
            "--ledger",
            &d.path("l"),
            "--key-dir",
            &d.path("k"),
        ]);
        assert_eq!(code, 1, "{licence}: {err}");
    }
}

#[test]
fn too_few_wins_plan_nothing() {
    let d = Dir::new("close");
    let scores = d.0.join("scores");
    bench(&scores, "big", 42);
    bench(&scores, "small", 40);
    let (scores, models) = (scores.display().to_string(), models(&d, "apache-2.0"));
    let v = ok(&["pairs", &scores, "--models", &models]);
    assert_eq!(v["order"].as_array().unwrap().len(), 0, "{v}");
    refused(
        &[
            "plan",
            &scores,
            "--models",
            &models,
            "--ledger",
            &d.path("l"),
            "--key-dir",
            &d.path("k"),
        ],
        "nobody_is_proven_better",
    );
}

#[test]
fn hostile_input_and_wrong_usage_are_refused() {
    let d = Dir::new("hostile");
    for args in [
        &[] as &[&str],
        &["train"],
        &["pairs"],
        &["show"],
        &["show", "--ledger"],
        &["show", "--ledger", "x", "--reqire-pq"],
    ] {
        assert_eq!(cli(args).0, 2, "{args:?}");
    }
    let secret = d.path("secret.json");
    std::fs::write(&secret, "hunter2").unwrap();
    let l = d.path("l");
    let (code, _, err) = cli(&[
        "result",
        "--plan",
        "x",
        "--run",
        &secret,
        "--ledger",
        &l,
        "--key-dir",
        &l,
    ]);
    assert_eq!(code, 1);
    assert!(!err.contains("hunter2"), "{err}");
    let v = ok(&["import", &secret, "--ledger", &l]);
    assert!(!v.to_string().contains("hunter2"));
    assert_eq!(v["refused"].as_array().unwrap().len(), 1);
    refused(&["show", "--ledger", &l, "--admitted", "xyz"], "bad_key");
    #[cfg(unix)]
    {
        let link = d.path("link.json");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let v = ok(&["import", &link, "--ledger", &l]);
        assert_eq!(v["refused"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn training_text_that_repeats_the_benchmark_is_found() {
    let d = Dir::new("overlap");
    let q =
        "A baker sells forty loaves on Monday and half as many again on Tuesday, how many in all?";
    let items = d.write("items.jsonl", &json!({"id": "1", "question": q}));
    let bad = d.write(
        "bad.jsonl",
        &json!({"prompt": format!("Hello! {q}"), "answer": "100"}),
    );
    let good = d.write(
        "good.jsonl",
        &json!({"prompt": "What is two plus two?", "answer": "4"}),
    );
    refused(
        &["overlap", "--items", &items, "--prompts", &bad],
        "training_repeats_benchmark",
    );
    assert_eq!(
        ok(&["overlap", "--items", &items, "--prompts", &good])["clean"],
        true
    );
}

#[test]
fn the_rows_for_a_gain_are_named_before_the_lesson() {
    // Without the share of changed answers the usual range is shown.
    let v = ok(&["answer-rows", "--gain-percent", "5"]);
    assert_eq!(
        v["rows_by_differ_percent"],
        json!({"15": 469, "25": 783, "35": 1097})
    );
    let v = ok(&[
        "answer-rows",
        "--gain-percent",
        "5",
        "--differ-percent",
        "25",
        "--power",
        "90",
    ]);
    assert_eq!(
        (&v["rows"], &v["power_percent"]),
        (&json!(1047), &json!(90))
    );
    // A gain the rule never calls better, a share below the gain, an unknown power, and a number that would wrap.
    refused(&["answer-rows", "--gain-percent", "1"], "bad_gain");
    refused(
        &[
            "answer-rows",
            "--gain-percent",
            "5",
            "--differ-percent",
            "3",
        ],
        "bad_differ",
    );
    refused(
        &["answer-rows", "--gain-percent", "5", "--power", "85"],
        "bad_power",
    );
    refused(&["answer-rows", "--gain-percent", "4294967295"], "bad_gain");
    assert_eq!(cli(&["answer-rows"]).0, 2);
    assert_eq!(cli(&["answer-rows", "--gain-percent", "five"]).0, 2);
}

#[test]
fn training_data_reaches_one_named_provider_sealed_and_is_wiped_after() {
    use sha2::{Digest, Sha256};
    let d = Dir::new("handover");
    let (req, prov, other) = (d.path("requester"), d.path("provider"), d.path("other"));
    let ledger = d.path("ledger");
    // The provider and a second machine each make a data key and show the statement to hand out.
    let key = ok(&["data-key", "--key-dir", &prov]);
    assert_eq!(
        (&key["created"], &key["valid_now"]),
        (&json!(true), &json!(true))
    );
    let statement = key["statement"].as_str().unwrap().to_string();
    assert_eq!(
        ok(&["data-key", "--key-dir", &prov])["data_key"],
        key["data_key"]
    );
    let stranger = ok(&["data-key", "--key-dir", &other, "--days", "7"]);
    assert_eq!(
        cli(&["data-key", "--key-dir", &other, "--new", "--days", "0"]).0,
        2
    );
    assert_eq!(
        cli(&["data-key", "--key-dir", &other, "--new", "--days", "367"]).0,
        2
    );
    // SECURITY: nothing secret in what the command prints.
    let private = std::fs::read(Path::new(&prov).join("distil-data-key.bin")).unwrap();
    assert!(!key.to_string().contains(&hex::encode(&private[7..39])));

    // The requester signs a job for data that only the provider may read.
    let rows = "{\"prompt\":\"2+2\",\"answer\":\"4, said the SECRET-ROW\"}\n".repeat(3000);
    let data = d.path("train.jsonl");
    std::fs::write(&data, &rows).unwrap();
    let spec = |providers: Value, class: &str, placement: &str| {
        json!({
            "base_cid": cid("base"),
            "data": {"sha256": hex::encode(Sha256::digest(rows.as_bytes())), "bytes": rows.len(), "rows": 3000,
                     "class": class},
            "placement": placement,
            "providers": providers,
            "settings": {"steps": 100, "batch": 4, "rank": 8, "alpha_milli": 16000, "lr_nano": 100000,
                         "max_seq": 512, "seed": 1, "top_k": 0},
            "needs": {"ram_mb": 8192, "vram_mb": 0, "disk_mb": 4096, "max_hours": 2},
            "price_cap": 0,
            "expires_at": "2099-01-01T00:00:00Z",
        })
    };
    let sign = |name: &str, v: &Value| {
        let f = d.write(name, v);
        let c = ok(&["job", &f, "--ledger", &ledger, "--key-dir", &req])["job_cid"]
            .as_str()
            .unwrap()
            .to_string();
        Path::new(&ledger)
            .join(format!("{c}.json"))
            .display()
            .to_string()
    };
    let job = sign(
        "job.json",
        &spec(json!([key["signer"]]), "trusted", "trusted"),
    );
    let package = d.path("train.nxl");
    let seal = |job: &str, to: &str, out: &str, yes: bool| {
        let mut a = vec![
            "data-seal",
            job,
            "--data",
            &data,
            "--to",
            to,
            "--out",
            out,
            "--key-dir",
            &req,
        ];
        if yes {
            a.push("--release-yes");
        }
        cli(&a)
    };
    // SECURITY: no release without the person's yes; no release to a machine the job does not name; private data
    // and local jobs never leave.
    let (code, _, err) = seal(&job, &statement, &package, false);
    assert_eq!((code, err.trim()), (1, "error: release_needs_yes"));
    let (code, _, err) = seal(
        &job,
        stranger["statement"].as_str().unwrap(),
        &package,
        true,
    );
    assert_eq!((code, err.trim()), (1, "error: not_named"));
    let private_job = sign("private.json", &spec(json!([]), "private", "local"));
    let (code, _, err) = seal(&private_job, &statement, &package, true);
    assert_eq!((code, err.trim()), (1, "error: data_may_not_leave"));
    assert!(!Path::new(&package).exists());
    let (code, sealed, err) = seal(&job, &statement, &package, true);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sealed["to"], key["signer"]);
    assert!(sealed["warning"]
        .as_str()
        .unwrap()
        .contains("can read the data"));
    let bytes = std::fs::read(&package).unwrap();
    assert!(!bytes.windows(10).any(|w| w == b"SECRET-ROW"));

    // The provider opens it; the other machine and a machine without a data key cannot.
    let plain = d.path("plain.jsonl");
    let open = |key_dir: &str, pkg: &str, extra: &[&str]| {
        let mut a = vec![
            "data-open",
            &job,
            "--package",
            pkg,
            "--out",
            &plain,
            "--key-dir",
            key_dir,
        ];
        a.extend_from_slice(extra);
        cli(&a)
    };
    for (dir, code) in [(&other, "not_for_this_key"), (&req, "no_data_key")] {
        let (exit, _, err) = open(dir, &package, &[]);
        assert_eq!((exit, err.trim()), (1, format!("error: {code}").as_str()));
    }
    assert_eq!(open(&prov, &package, &["--max-mb", "0"]).0, 2);
    assert_eq!(open(&prov, &package, &["--max-mb", "many"]).0, 2);
    // A changed package is refused and leaves no plain file.
    let mut bad = bytes.clone();
    let last = bad.len() - 20;
    bad[last] ^= 1;
    let bad_package = d.path("bad.nxl");
    std::fs::write(&bad_package, &bad).unwrap();
    let (exit, _, err) = open(&prov, &bad_package, &[]);
    assert_eq!((exit, err.trim()), (1, "error: bad_package"));
    assert!(!err.contains("SECRET-ROW") && !Path::new(&plain).exists());
    assert!(!Path::new(&format!("{plain}.part")).exists());
    let (exit, opened, err) = open(&prov, &package, &[]);
    assert_eq!(exit, 0, "{err}");
    assert_eq!(opened["sha256"], sealed["sha256"]);
    assert_eq!(std::fs::read_to_string(&plain).unwrap(), rows);

    // After the job the provider removes its copy; a file that is not this job's data is left alone.
    let keep = d.path("keep.txt");
    std::fs::write(&keep, "not the data").unwrap();
    refused(&["data-wipe", &job, "--file", &keep], "not_this_jobs_data");
    assert!(Path::new(&keep).exists());
    assert_eq!(
        ok(&["data-wipe", &job, "--file", &plain])["removed_bytes"],
        json!(rows.len())
    );
    assert!(!Path::new(&plain).exists());
    assert_eq!(cli(&["data-wipe", &job]).0, 2);
}

#[test]
fn claims_decide_which_provider_gets_the_data() {
    use nexus_distil::claim::LoraClaim;
    use nexus_distil::record::{seal, Body, Link};
    use sha2::{Digest, Sha256};
    let d = Dir::new("claims");
    let (me, ledger, data) = (d.path("me"), d.path("ledger"), d.path("train.jsonl"));
    let rows = "{\"prompt\":\"2+2\",\"answer\":\"SECRET-ROW\"}\n".repeat(20);
    std::fs::write(&data, &rows).unwrap();
    let spec = d.write(
        "job.json",
        &json!({
            "base_cid": cid("base"),
            "data": {"sha256": hex::encode(Sha256::digest(rows.as_bytes())), "bytes": rows.len(), "rows": 20,
                     "class": "public", "heldout_rows": 4},
            "placement": "open",
            "providers": [],
            "settings": {"steps": 10, "batch": 4, "rank": 8, "alpha_milli": 16000, "lr_nano": 100000,
                         "max_seq": 512, "seed": 1, "top_k": 0},
            "needs": {"ram_mb": 64, "vram_mb": 0, "disk_mb": 1, "max_hours": 1},
            "price_cap": 0,
            "expires_at": "2099-01-01T00:00:00Z",
        }),
    );
    let job = ok(&["job", &spec, "--ledger", &ledger, "--key-dir", &me])["job_cid"]
        .as_str()
        .unwrap()
        .to_string();
    let record = d.path(&format!("ledger/{job}.json"));

    // Two providers claim the job; the third hands over the data key of the second as its own.
    let now = nexus_share::publish::now_utc();
    let until = {
        let t = nexus_bench::decentral::unix_secs(&now).unwrap() + 3600;
        nexus_bench::decentral::utc_text(t).unwrap()
    };
    let key_of = |p: &str| ok(&["data-key", "--key-dir", &d.path(&format!("{p}/keys"))]);
    let claim = |p: &str, k: &Value| {
        key_of(p);
        let (ed, _) =
            nexus_distil::keys::load(Path::new(&d.path(&format!("{p}/keys"))), false).unwrap();
        let body = Body::Claim(LoraClaim {
            job_cid: job.clone(),
            data_key: k["data_key"].as_str().unwrap().into(),
            valid_until: until.clone(),
            host_card: None,
        });
        let link = Link {
            seq: 0,
            prev: None,
            created_at: now.clone(),
        };
        let offer = d.path(&format!("{p}/offer"));
        std::fs::create_dir_all(&offer).unwrap();
        std::fs::write(
            format!("{offer}/claim.json"),
            seal(&body, link, &ed, None).unwrap(),
        )
        .unwrap();
        std::fs::copy(
            k["statement"].as_str().unwrap(),
            format!("{offer}/data-key.json"),
        )
        .unwrap();
        offer
    };
    let (ka, kb) = (key_of("a"), key_of("b"));
    let (a, b, c) = (claim("a", &ka), claim("b", &kb), claim("c", &kb));
    let ask = |more: &[&str]| {
        let mut args = vec![
            "claims",
            &record,
            &a,
            &b,
            &c,
            "--ledger",
            &ledger,
            "--key-dir",
            &me,
        ];
        args.extend_from_slice(more);
        ok(&args)
    };
    let got = ask(&[]);
    assert_eq!(got["pick"]["others"], 1);
    assert_eq!(got["refused"][0]["reason"], "other_data_key");
    // A copy of a provider's whole outbox works like the job's folder in it, and a folder that is missing is named.
    let outbox = d.path("a/outbox");
    std::fs::create_dir_all(format!("{outbox}/{job}")).unwrap();
    for f in ["claim.json", "data-key.json"] {
        std::fs::copy(format!("{a}/{f}"), format!("{outbox}/{job}/{f}")).unwrap();
    }
    let got_all = ok(&[
        "claims",
        &record,
        &outbox,
        "--ledger",
        &ledger,
        "--key-dir",
        &me,
    ]);
    assert_eq!(got_all["pick"]["provider"], ka["signer"]);
    // One folder per claim inside one folder, as `p2pai train fetch` writes them.
    let all = d.path("offers");
    for (name, from) in [("one", &a), ("two", &b)] {
        std::fs::create_dir_all(format!("{all}/{name}")).unwrap();
        for f in ["claim.json", "data-key.json"] {
            std::fs::copy(format!("{from}/{f}"), format!("{all}/{name}/{f}")).unwrap();
        }
    }
    assert_eq!(
        ok(&[
            "claims",
            &record,
            &all,
            "--ledger",
            &ledger,
            "--key-dir",
            &me
        ])["pick"]["others"],
        1
    );
    let (code, _, err) = cli(&[
        "claims",
        &record,
        &d.path("gone"),
        "--ledger",
        &ledger,
        "--key-dir",
        &me,
    ]);
    assert!(
        code == 1 && err.contains("unreadable") && err.contains("gone"),
        "{err}"
    );
    // The person's own list of providers beats the rank.
    for k in [&ka, &kb] {
        let signer = k["signer"].as_str().unwrap();
        let got = ask(&["--providers", signer]);
        assert_eq!(got["pick"]["provider"], signer);
        assert_eq!(got["refused"].as_array().unwrap().len(), 2);
    }
    let nobody = ask(&["--providers", &"ab".repeat(32)]);
    assert_eq!(
        (&nobody["pick"], &nobody["none_because"]),
        (&Value::Null, &json!("no_claim_holds"))
    );

    // SECURITY: nothing is sealed without the yes, and nothing for a provider the rules leave out (CWE-200, CWE-862).
    let out = d.path("job.nxl");
    let release = |more: &[&str]| {
        let mut args = vec![
            "release",
            &record,
            &a,
            &b,
            &c,
            "--data",
            &data,
            "--out",
            &out,
            "--ledger",
            &ledger,
            "--key-dir",
            &me,
        ];
        args.extend_from_slice(more);
        cli(&args)
    };
    let (code, _, err) = release(&[]);
    assert_eq!((code, err.trim()), (1, "error: release_needs_yes"));
    let (code, _, err) = release(&["--release-yes", "--providers", &"ab".repeat(32)]);
    assert_eq!((code, err.trim()), (1, "error: no_claim_holds"));
    assert!(!Path::new(&out).exists());
    let (code, sealed, err) = release(&["--release-yes"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(sealed["to"], got["pick"]["provider"]);
    assert!(sealed["warning"]
        .as_str()
        .unwrap()
        .contains("can read the data"));
    let bytes = std::fs::read(&out).unwrap();
    assert!(!bytes.windows(10).any(|w| w == b"SECRET-ROW"));

    // The chosen claim is in the ledger now, where the check of the finished adapter looks for it.
    let kept = sealed["pick"]["claim_cid"].as_str().unwrap();
    let shown = ok(&["show", "--ledger", &ledger]);
    let records = shown["records"].as_array().unwrap();
    assert!(records.iter().any(|r| r["cid"] == kept), "{shown}");
    // The chosen machine opens the package, the other one cannot.
    let (ours, theirs) = if sealed["to"] == ka["signer"] {
        ("a", "b")
    } else {
        ("b", "a")
    };
    for (p, want) in [(theirs, 1), (ours, 0)] {
        let plain = d.path(&format!("{p}.jsonl"));
        let keys = d.path(&format!("{p}/keys"));
        let (code, _, err) = cli(&[
            "data-open",
            &record,
            "--package",
            &out,
            "--out",
            &plain,
            "--key-dir",
            &keys,
        ]);
        assert_eq!(code, want, "{p}: {err}");
    }
}

/// LTS-5: the requester turns an accepted adapter into a folder for the community hub; nobody gets there by accident.
#[test]
fn an_accepted_adapter_is_repeated_measured_and_shared_only_on_a_second_yes() {
    use nexus_distil::claim::{LoraClaim, LoraResult, LoraVerdict, Loss};
    use nexus_distil::ledger::Store;
    use nexus_distil::record::Body;
    use nexus_pq_sign::hybrid::Policy;
    let d = Dir::new("share");
    let (me, ledger, out) = (d.path("me"), d.path("ledger"), d.path("out"));
    // An adapter header in the real file format.
    let header = {
        let nxu = json!({"kind": "lora_delta", "alpha_milli": 16000, "base": {"arch": "qwen2", "sha256": "bb".repeat(32)}});
        let t = |shape: [u32; 2]| json!({"dtype": "F32", "shape": shape, "data_offsets": [0, 0]});
        json!({"__metadata__": {"nxu": nxu.to_string()},
               "model.layers.0.self_attn.v_proj.lora_A.weight": t([8, 64]),
               "model.layers.0.self_attn.v_proj.lora_B.weight": t([16, 8])})
        .to_string()
    };
    let mut adapter = (header.len() as u64).to_le_bytes().to_vec();
    adapter.extend_from_slice(header.as_bytes());
    let file = d.path("adapter.nxu");
    std::fs::write(&file, &adapter).unwrap();
    let licence = d.path("licence.txt");
    std::fs::write(&licence, "Licence text\n").unwrap();

    let provider = nexus_distil::keys::load(Path::new(&d.path("provider")), false)
        .unwrap()
        .0;
    let provider_key = nexus_distil::handover::key_hex(&provider);
    let other = nexus_distil::keys::load(Path::new(&d.path("other")), false);
    let other_key = nexus_distil::handover::key_hex(&other.unwrap().0);
    let mut both = [provider_key, other_key.clone()];
    both.sort();
    let spec = d.write(
        "job.json",
        &json!({
            "base_cid": cid("base"),
            "data": {"sha256": "ab".repeat(32), "bytes": 1000, "rows": 20, "class": "trusted", "heldout_rows": 4},
            "placement": "trusted", "providers": both,
            "settings": {"steps": 10, "batch": 4, "rank": 8, "alpha_milli": 16000, "lr_nano": 100000,
                         "max_seq": 512, "seed": 1, "top_k": 0},
            "needs": {"ram_mb": 64, "vram_mb": 0, "disk_mb": 1, "max_hours": 1},
            "price_cap": 0, "expires_at": "2099-01-01T00:00:00Z",
        }),
    );
    let job = ok(&["job", &spec, "--ledger", &ledger, "--key-dir", &me])["job_cid"]
        .as_str()
        .unwrap()
        .to_string();
    // What the provider and `nexus-runtime lora-accept` add to the ledger.
    let result = {
        let mine = nexus_distil::keys::load(Path::new(&me), false).unwrap().0;
        let now = nexus_share::publish::now_utc();
        let loss = |after_micro| {
            Some(Loss {
                before_micro: 900_000,
                after_micro,
            })
        };
        let mut s = Store::open(Path::new(&ledger), Policy::default()).unwrap();
        let claim = Body::Claim(LoraClaim {
            job_cid: job.clone(),
            data_key: cid("data key"),
            valid_until: "2099-01-01T00:00:00Z".into(),
            host_card: None,
        });
        let claim_cid = s.append(&claim, &now, &provider, None).unwrap();
        let trained = Body::Trained(LoraResult {
            job_cid: job.clone(),
            claim_cid,
            loss: loss(500_000),
            kept: true,
            reason: "kept".into(),
            adapter_cid: Some(Cid::of(CODEC_RAW, &adapter).to_string()),
            receipt_cid: Some(cid("receipt")),
            data_wiped: true,
            hardware: "cpu".into(),
            wall_ms: 1000,
        });
        let result = s.append(&trained, &now, &provider, None).unwrap();
        let verdict = Body::Verdict(LoraVerdict {
            result_cid: result.clone(),
            heldout_rows: 24,
            loss: loss(600_000),
            answers: None,
            accepted: true,
            reason: "accepted".into(),
        });
        s.append(&verdict, &now, &mine, None).unwrap();
        result
    };

    let share = |key: &str, more: &[&str]| {
        let mut args = vec![
            "share",
            &result,
            "--adapter",
            &file,
            "--title",
            "Maths helper",
            "--base-name",
            "Qwen/Qwen2.5-0.5B-Instruct",
            "--base-licence",
            "apache-2.0",
            "--licence-file",
            &licence,
            "--ledger",
            &ledger,
            "--out",
            &out,
            "--key-dir",
            key,
        ];
        args.extend_from_slice(more);
        cli(&args)
    };
    // SECURITY: the reason is said in words, and nothing is written without the yes (CWE-200, AC-4).
    let (code, _, err) = share(&me, &[]);
    assert_eq!(code, 1);
    assert!(err.contains("can sometimes be read back") && err.contains("error: leak_needs_yes"));
    // SECURITY: the machine that trained cannot publish somebody else's adapter (CWE-862).
    let (code, _, err) = share(&d.path("provider"), &["--leak-yes"]);
    assert_eq!((code, err.trim()), (1, "error: not_your_job"));
    // A mistyped flag is a usage error, never a silent no.
    assert_eq!(share(&me, &["--leak-ok"]).0, 2);
    assert!(!Path::new(&out).exists());

    let (code, v, err) = share(&me, &["--leak-yes"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        (&v["training_data"], &v["licence"]),
        (&json!("trusted"), &json!("apache-2.0"))
    );
    assert_eq!(v["pack_command"][0], "nexus-share");
    for f in v["files"].as_array().unwrap() {
        assert!(Path::new(&out).join(f.as_str().unwrap()).is_file());
    }
    assert_eq!(
        std::fs::read(Path::new(&out).join("adapter.nxu")).unwrap(),
        adapter
    );

    // LTS-7: the first job of a new provider is always repeated, by the machine that is left; one repeat at a time.
    let repeat = |more: &[&str]| {
        let mut args = vec!["repeat", &result, "--ledger", &ledger, "--key-dir", &me];
        args.extend_from_slice(more);
        cli(&args)
    };
    assert_eq!(repeat(&["--share-permille", "1001"]).0, 2);
    let (_, v, _) = repeat(&["--share-permille", "0"]);
    assert_eq!((&v["drawn"], &v["job_cid"]), (&json!(false), &Value::Null));
    let (code, v, err) = repeat(&[]);
    assert_eq!((code, &v["drawn"]), (0, &json!(true)), "{err}");
    let file = Path::new(&ledger).join(format!("{}.json", v["job_cid"].as_str().unwrap()));
    let second: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(second["body"]["providers"], json!([other_key]));
    assert_eq!(repeat(&[]).2.trim(), "error: repeat_is_open");

    // DST-8: the same questions without and with the adapter, on two skills.
    let (runs, made) = (d.0.join("runs"), Cid::of(CODEC_RAW, &adapter).to_string());
    for (benchmark, before, after) in [("gsm8k", 40, 60), ("bbh", 50, 50)] {
        bench_of(&runs, "before", &cid("base"), benchmark, before);
        bench_of(&runs, "after", &made, benchmark, after);
    }
    let (runs, own) = (d.path("runs"), ["--ledger", &ledger, "--key-dir", &me]);
    let effect = |more: &[&str]| {
        let mut args = vec!["effect", &runs, "--result", &result];
        args.extend(own);
        args.extend_from_slice(more);
        cli(&args)
    };
    // A job without a teacher does not say what was taught.
    assert_eq!(effect(&[]).2.trim(), "error: axis_needed");
    assert_eq!(effect(&["--axis", "magic"]).2.trim(), "error: bad_axis");
    let (code, v, err) = effect(&["--axis", "math"]);
    assert_eq!((code, &v["effect"]["improved"]), (0, &json!(true)), "{err}");
    let id = v["effect_cid"].as_str().unwrap();
    ok(&["audit", &runs, "--effect", id, "--ledger", &ledger]);
    let one = d.path("runs/after-bbh.json");
    refused(
        &["audit", &one, "--effect", id, "--ledger", &ledger],
        "evidence_missing",
    );
    std::fs::remove_dir_all(&out).unwrap();
    assert_eq!(share(&me, &["--leak-yes"]).0, 0);
    let readme = std::fs::read_to_string(Path::new(&out).join("README.md")).unwrap();
    assert!(
        readme.contains("| math (taught) | gsm8k | 100 | 20 | 0 | better |"),
        "{readme}"
    );
}
