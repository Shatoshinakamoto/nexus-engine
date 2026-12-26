// =============================================================================
// File: crates/nexus-bench/tests/job_parts.rs
// Purpose: jobs in several shards without a server (plan row NBS-36), tested from outside:
//          - the real `nexus-bench` program reads a folder of signed job, part and result records and puts the shards
//            together (`queue parts`), judges single shards (`queue tally`) and scores the job as one run (`score`,
//            `export`, `hf-eval-results`);
//          - shared test vectors: which part records are refused and why, which draws win, when two runs agree, what
//            the shards add up to, and what re-runs say about a result. The Go reader in nexus-p2p-network (`sharepkg/benchpart.go`) must give the
//            same answers for the same bytes. Run with NBS_WRITE_PART_VECTORS=1 to write the file again.
// Security: CWE-347 / CWE-345 (changed and foreign records), CWE-20 (every field rule once). Keys are fixed test
//          seeds, never real ones. No network, no GPU; files only in a new temporary folder.
// Inputs: none. Output: compares with, or writes, tests/data/part-vectors.json.
// Dependencies: this crate and what it already uses (ring, serde_json, nexus-pq-sign).
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_bench::decentral::{
    agree, claim_rank, draw, draw_wins, unix_secs, verify_job, verify_part, JobRecord, Needs,
    PartRecord, JOB_FORMAT, PART_FORMAT,
};
use nexus_bench::host::HostResult;
use nexus_bench::parts::{combine, Index};
use nexus_bench::record::{ResultRecord, RunConfig, UsageFacts, RESULT_FORMAT};
use nexus_bench::tally::{tally, TallyRules, DEFAULT_TOLERANCE};
use nexus_pq_sign::hybrid::Policy;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

const MODEL: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const OTHER: &str = "bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy";
const ONE: i64 = 1_000_000;

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}
fn hexkey(seed: u8) -> String {
    let k = key(seed);
    let bytes = k.public_key().as_ref();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}
fn cid(result: &str) -> String {
    HostResult::verify(result.as_bytes(), Policy::default())
        .unwrap()
        .cid
}

/// A job posted by key 1 in which every result may be checked.
fn job(benchmark: &str, shards: u32, posted_at: &str) -> String {
    job_with(benchmark, shards, posted_at, 1000)
}

/// A job posted by key 1; `verify_permille` is the share of results that are checked.
fn job_with(benchmark: &str, shards: u32, posted_at: &str, verify_permille: u32) -> String {
    let mut j = JobRecord {
        format: JOB_FORMAT.into(),
        model_cid: MODEL.into(),
        pack_cid: OTHER.into(),
        benchmark: benchmark.into(),
        tier: "standard".into(),
        shards,
        needs: Needs {
            disk_mb: 1,
            ram_mb: 1,
            vram_mb: 0,
            modality: "text".into(),
        },
        verify_permille,
        posted_at: posted_at.into(),
        listing_cid: None,
        sig: None,
    };
    text(j.sign(&key(1), None).unwrap())
}

/// A result by key `seed` with these right (1) and wrong (0) answers.
fn result(seed: u8, benchmark: &str, items: &[u8], created_at: &str) -> String {
    let scores: Vec<i64> = items.iter().map(|i| i64::from(*i) * ONE).collect();
    let n = scores.len() as i64;
    let mut r = ResultRecord {
        format: RESULT_FORMAT.into(),
        model_cid: MODEL.into(),
        model_name: "vector model".into(),
        benchmark: benchmark.into(),
        benchmark_version: "1".into(),
        data_sha256: "a".repeat(64),
        config: RunConfig {
            shots: 0,
            chain_of_thought: true,
            tools: false,
            thinking: "off".into(),
            temperature_milli: 0,
            seed: 0,
            harness: "vector".into(),
            harness_version: "1".into(),
        },
        value_micro: (2 * scores.iter().sum::<i64>() + n) / (2 * n),
        ci_low_micro: None,
        ci_high_micro: None,
        n_items: items.len() as u32,
        item_scores_micro: scores,
        hardware: "cpu".into(),
        created_at: created_at.into(),
        usage: Some(UsageFacts {
            wall_ms: 1000,
            prompt_tokens: 50,
            completion_tokens: 200,
            first_token_ms_p50: None,
            peak_memory_mib: None,
        }),
        sig: None,
    };
    text(r.sign(&key(seed), None).unwrap())
}

/// Key `seed` says what `result` is; `checks` = (role, the result it checks).
fn part(seed: u8, job: &str, shard: u32, result: &str, checks: Option<(&str, &str)>) -> String {
    let checked = checks.map(|c| cid(c.1));
    let mut p = PartRecord {
        format: PART_FORMAT.into(),
        job_cid: verify_job(job.as_bytes(), Policy::default()).unwrap().cid,
        shard,
        role: checks.map_or("primary", |c| c.0).into(),
        result_cid: cid(result),
        created_at: "2026-12-26T10:00:00Z".into(),
        ticket: checks
            .filter(|c| c.0 == "verify")
            .and(checked.as_deref())
            .map(|c| draw(&key(seed), c)),
        checks: checked,
        sig: None,
    };
    text(p.sign(&key(seed), None).unwrap())
}

/// The records of the shared scenario.
struct Queue {
    jobs: Vec<String>,
    parts: Vec<String>,
    results: Vec<String>,
}

/// Job A: ten items in three shards by keys 2, 3 and 4. Key 5 runs shard 0 again and agrees. Key 3 lied about shard
/// 1: keys 6 and 7 run it again and agree with each other. Key 9 made a run of shard 2 that is too short, and a
/// stranger, whose key was made to rank before key 4, claims that shard 2 is all wrong. A second stranger filed two
/// shards with other settings. Job B: another benchmark in two shards. Each is there once, but with different
/// settings, so only one of them counts: the one whose settings come first as text.
fn queue() -> Queue {
    let a = job("mmlu-pro", 3, "2026-12-26T08:00:00Z");
    let b = job("gsm8k", 2, "2026-12-26T08:01:00Z");
    let (t, later) = ("2026-12-26T09:00:00Z", "2026-12-26T09:30:00Z");
    // The whole list of job A is 1 0 1 1 1 0 0 1 1 1: seven right answers of ten.
    let s0 = result(2, "mmlu-pro", &[1, 1, 0, 1], t);
    let lie = result(3, "mmlu-pro", &[1, 1, 1], t);
    let s2 = result(4, "mmlu-pro", &[1, 0, 1], t);
    let short = result(9, "mmlu-pro", &[0], t);
    let job_a = verify_job(a.as_bytes(), Policy::default()).unwrap().cid;
    let rank = |seed: u8| claim_rank(&job_a, 2, "primary", &hexkey(seed));
    let stranger = (20..=255).find(|s| rank(*s) < rank(4)).unwrap();
    let false2 = result(stranger, "mmlu-pro", &[0, 0, 0], t);
    // The same record with other settings, signed again.
    let set = |seed: u8, record: &str, f: &dyn Fn(&mut RunConfig)| -> String {
        let mut r: ResultRecord = serde_json::from_str(record).unwrap();
        r.sig = None;
        f(&mut r.config);
        text(r.sign(&key(seed), None).unwrap())
    };
    let hot = |items: &[u8]| {
        let r = result(19, "mmlu-pro", items, t);
        set(19, &r, &|c| c.temperature_milli = 700)
    };
    let b0 = set(5, &result(5, "gsm8k", &[1, 1, 1, 1, 0], t), &|c| {
        c.shots = 5;
        c.chain_of_thought = false;
    });
    let (hot0, hot1) = (hot(&[0, 0, 0, 0]), hot(&[0, 0, 0]));
    let check0 = result(5, "mmlu-pro", &[1, 1, 0, 1], later);
    let check1 = result(6, "mmlu-pro", &[0, 1, 1], later);
    let tie1 = result(7, "mmlu-pro", &[0, 1, 1], later);
    let b1 = result(8, "gsm8k", &[1, 0, 1, 1, 0], t);
    let parts = vec![
        part(2, &a, 0, &s0, None),
        part(3, &a, 1, &lie, None),
        part(4, &a, 2, &s2, None),
        part(9, &a, 2, &short, None),
        part(5, &a, 0, &check0, Some(("verify", &s0))),
        part(6, &a, 1, &check1, Some(("verify", &lie))),
        part(7, &a, 1, &tie1, Some(("tiebreak", &lie))),
        part(8, &b, 1, &b1, None),
        // Key 9 claims the work of key 4 for itself.
        part(9, &a, 2, &s2, None),
        part(stranger, &a, 2, &false2, None),
        part(19, &a, 0, &hot0, None),
        part(19, &a, 1, &hot1, None),
        part(5, &b, 0, &b0, None),
    ];
    Queue {
        jobs: vec![a, b],
        parts,
        results: vec![
            s0, lie, s2, short, check0, check1, tie1, b1, false2, hot0, hot1, b0,
        ],
    }
}

/// `combine` as the program prints it, with these admitted keys.
fn combined(q: &Queue, admitted: Option<&[String]>) -> Value {
    let p = Policy::default();
    let jobs: Vec<_> = q
        .jobs
        .iter()
        .map(|x| verify_job(x.as_bytes(), p).unwrap())
        .collect();
    let parts: Vec<_> = q
        .parts
        .iter()
        .map(|x| verify_part(x.as_bytes(), p).unwrap())
        .collect();
    let results: Vec<_> = q
        .results
        .iter()
        .map(|x| HostResult::verify(x.as_bytes(), p).unwrap())
        .collect();
    let t = admitted.map(|a| {
        let rules = TallyRules {
            admitted: Some(a),
            tol_permille: DEFAULT_TOLERANCE,
        };
        tally(&jobs, &[], &parts, &results, &rules).unwrap()
    });
    let index = Index::build(&jobs, &parts, &results).unwrap();
    let c = combine(&index, t.as_ref(), admitted, DEFAULT_TOLERANCE);
    json!({"jobs": c.scores, "members": c.members, "unused_parts": index.unused})
}

/// What re-runs say about one result, `p`: shard 0 of a job in two shards, made by key 2. Keys 2 to 6 are trusted
/// unless a case says otherwise. The records are listed once, by CID; the cases name them.
fn verdicts() -> Value {
    let policy = Policy::default();
    let a = job("mmlu-pro", 2, "2026-12-26T08:00:00Z");
    let (t, later) = ("2026-12-26T09:00:00Z", "2026-12-26T09:30:00Z");
    let p = result(2, "mmlu-pro", &[1, 1, 0, 1], t);
    let same = |seed: u8| result(seed, "mmlu-pro", &[1, 1, 0, 1], later);
    let other = |seed: u8| result(seed, "mmlu-pro", &[0, 1, 1, 1], later);
    let third = |seed: u8| result(seed, "mmlu-pro", &[0, 0, 0, 0], later);
    // A re-run by `seed` with its result, filed for shard 0 of `job`.
    let rerun = |job: &str, seed: u8, role: &str, r: String| -> (String, String) {
        (part(seed, job, 0, &r, Some((role, &p))), r)
    };
    let verify = |seed: u8, r: String| rerun(&a, seed, "verify", r);
    let tiebreak = |seed: u8, r: String| rerun(&a, seed, "tiebreak", r);
    // A checking rate at which the draw of one trusted key wins and the draw of another one loses.
    let wins =
        |seed: u8, rate: u32| draw_wins(&hexkey(seed), &cid(&p), &draw(&key(seed), &cid(&p)), rate);
    let (rate, winner, loser) = (1..10)
        .find_map(|r| {
            let r = r * 100;
            Some((
                r,
                (3..=6).find(|s| wins(*s, r))?,
                (3..=6).find(|s| !wins(*s, r))?,
            ))
        })
        .expect("a rate that splits the keys");
    let some = job_with("mmlu-pro", 2, "2026-12-26T08:02:00Z", rate);
    let trusted: Vec<String> = (2..=6).map(hexkey).collect();
    let without = |seed: u8| -> Vec<String> {
        trusted
            .iter()
            .filter(|k| **k != hexkey(seed))
            .cloned()
            .collect()
    };
    let early = result(3, "mmlu-pro", &[1, 1, 0, 1], "2026-12-26T08:50:00Z");
    let short = result(3, "mmlu-pro", &[1, 1, 0], later);
    let settings = |f: &dyn Fn(&mut RunConfig)| -> String {
        let mut r: ResultRecord = serde_json::from_str(&other(3)).unwrap();
        r.sig = None;
        f(&mut r.config);
        text(r.sign(&key(3), None).unwrap())
    };
    let (other_seed, five_shots) = (settings(&|c| c.seed = 7), settings(&|c| c.shots = 5));
    let (again, again2) = (other(3), same(3));
    // name, job, trusted keys, re-runs
    type Case<'c> = (&'c str, &'c str, Vec<String>, Vec<(String, String)>);
    let list: Vec<Case<'_>> = vec![
        ("nobody ran it again", &a, trusted.clone(), vec![]),
        (
            "one check agrees",
            &a,
            trusted.clone(),
            vec![verify(3, same(3))],
        ),
        (
            "one check disagrees",
            &a,
            trusted.clone(),
            vec![verify(3, other(3))],
        ),
        (
            "the tiebreak agrees with the check",
            &a,
            trusted.clone(),
            vec![verify(3, other(3)), tiebreak(4, other(4))],
        ),
        (
            "the tiebreak agrees with the result",
            &a,
            trusted.clone(),
            vec![verify(3, other(3)), tiebreak(4, same(4))],
        ),
        (
            "all three disagree",
            &a,
            trusted.clone(),
            vec![verify(3, other(3)), tiebreak(4, third(4))],
        ),
        (
            "one against a producer nobody trusts",
            &a,
            without(2),
            vec![verify(3, other(3))],
        ),
        (
            "one for and one against a producer nobody trusts",
            &a,
            without(2),
            vec![verify(3, other(3)), verify(4, same(4))],
        ),
        (
            "two against two",
            &a,
            trusted.clone(),
            vec![
                verify(3, other(3)),
                verify(4, same(4)),
                tiebreak(5, other(5)),
            ],
        ),
        (
            "three against two",
            &a,
            trusted.clone(),
            vec![
                verify(3, other(3)),
                verify(4, same(4)),
                tiebreak(5, other(5)),
                tiebreak(6, other(6)),
            ],
        ),
        (
            "a check that two agreeing runs contradict",
            &a,
            trusted.clone(),
            vec![verify(3, same(3)), verify(4, other(4))],
        ),
        (
            "a false check against a result that two confirm",
            &a,
            without(2),
            vec![
                verify(3, same(3)),
                verify(4, other(4)),
                tiebreak(5, same(5)),
            ],
        ),
        (
            "a tiebreak without a dispute",
            &a,
            trusted.clone(),
            vec![tiebreak(4, other(4))],
        ),
        (
            "a check by a key nobody trusts",
            &a,
            without(3),
            vec![verify(3, other(3))],
        ),
        (
            "a check by the submitter",
            &a,
            [trusted.clone(), vec![hexkey(1)]].concat(),
            vec![verify(1, other(1))],
        ),
        (
            "a check of another shard",
            &a,
            trusted.clone(),
            vec![(part(3, &a, 1, &other(3), Some(("verify", &p))), other(3))],
        ),
        (
            "a check that is older than the result",
            &a,
            trusted.clone(),
            vec![verify(3, early)],
        ),
        (
            "a check of other items",
            &a,
            trusted.clone(),
            vec![verify(3, short)],
        ),
        (
            "a check of items that another seed chose",
            &a,
            trusted.clone(),
            vec![verify(3, other_seed)],
        ),
        (
            "a check with other settings",
            &a,
            trusted.clone(),
            vec![verify(3, five_shots)],
        ),
        (
            "one key votes twice",
            &a,
            trusted.clone(),
            vec![verify(3, again), verify(3, again2)],
        ),
        (
            "a draw that wins",
            &some,
            trusted.clone(),
            vec![rerun(&some, winner, "verify", same(winner))],
        ),
        (
            "a draw that loses",
            &some,
            trusted.clone(),
            vec![rerun(&some, loser, "verify", other(loser))],
        ),
    ];
    let mut records = std::collections::BTreeMap::new();
    let mut cases = Vec::new();
    for (name, job, admitted, reruns) in list {
        let first = part(2, job, 0, &p, None);
        let jobs = [verify_job(job.as_bytes(), policy).unwrap()];
        let mut texts = vec![(first, p.clone())];
        texts.extend(reruns);
        let parts: Vec<_> = texts
            .iter()
            .map(|x| verify_part(x.0.as_bytes(), policy).unwrap())
            .collect();
        let results: Vec<_> = texts
            .iter()
            .map(|x| HostResult::verify(x.1.as_bytes(), policy).unwrap())
            .collect();
        let rules = TallyRules {
            admitted: Some(&admitted),
            tol_permille: DEFAULT_TOLERANCE,
        };
        let t = tally(&jobs, &[], &parts, &results, &rules).unwrap();
        let of_p = t.findings.iter().find(|f| f.result_cid == cid(&p)).unwrap();
        cases.push(json!({
            "name": name,
            "job": jobs[0].cid,
            "parts": parts.iter().map(|x| &x.cid).collect::<Vec<_>>(),
            "results": results.iter().map(|x| &x.cid).collect::<Vec<_>>(),
            "trusted": admitted,
            "said": {"verdict": of_p.verdict, "votes_for": of_p.votes_for,
                "votes_against": of_p.votes_against, "replaced_by": of_p.replaced_by,
                "strikes": of_p.strikes, "unused_parts": t.unused_parts},
        }));
        records.insert(jobs[0].cid.clone(), job.to_string());
        for ((a, b), (x, y)) in texts.into_iter().zip(parts.iter().zip(&results)) {
            records.insert(x.cid.clone(), a);
            records.insert(y.cid.clone(), b);
        }
    }
    json!({"result": cid(&p), "tolerance_permille": DEFAULT_TOLERANCE, "records": records, "cases": cases})
}

/// A new empty folder, removed at the end of its scope.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let p =
            std::env::temp_dir().join(format!("nexus-bench-parts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).expect("temporary folder");
        Folder(p)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the real program, which must succeed, and returns its JSON answer.
fn run(dir: &Path, words: &[&str]) -> Value {
    let o = Command::new(env!("CARGO_BIN_EXE_nexus-bench"))
        .args(words)
        .current_dir(dir)
        .env_remove("NEXUS_REQUIRE_PQ")
        .output()
        .expect("nexus-bench runs");
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{words:?}: {err}");
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn the_program_puts_a_job_together_and_scores_it_as_one_run() {
    let q = queue();
    let d = Folder::new("score");
    std::fs::create_dir(d.0.join("records")).unwrap();
    for (kind, list) in [("job", &q.jobs), ("part", &q.parts), ("result", &q.results)] {
        for (i, r) in list.iter().enumerate() {
            std::fs::write(d.0.join(format!("records/{kind}-{i}.json")), r).unwrap();
        }
    }
    let trusted: Vec<String> = (2..=8).map(hexkey).collect();
    let list = trusted.join(",");

    // Without a list of trusted keys nobody's re-run counts against the lie, and the stranger's run of shard 2
    // comes first: 6 of 10.
    let v = run(&d.0, &["queue", "parts", "records"]);
    let want = combined(&q, None);
    assert_eq!((&v["jobs"], &v["unused_parts"]), (&want["jobs"], &json!(1)));
    let job_a = |v: &Value| -> Value {
        let jobs = v["jobs"].as_array().unwrap();
        jobs.iter().find(|j| j["shards"] == 3).unwrap().clone()
    };
    assert_eq!(job_a(&v)["value_micro"], 600_000);

    // With it, the re-runs replace the lie: 7 of 10, every item back in its place.
    let v = run(&d.0, &["queue", "parts", "records", "--admitted", &list]);
    assert_eq!(v["jobs"], combined(&q, Some(&trusted))["jobs"]);
    let a = job_a(&v);
    assert_eq!(
        (&a["value_micro"], &a["n_items"]),
        (&json!(700_000), &json!(10))
    );
    assert_eq!(
        (&a["complete"], &a["have"]),
        (&json!(true), &json!([0, 1, 2]))
    );
    assert_eq!(a["usage"]["wall_ms"], 3000);
    // Shard 2 has no re-run, so the job as a whole is not reproduced.
    assert_eq!(a["reproduced"], false);
    let id = a["job_cid"].as_str().unwrap();
    let only = run(&d.0, &["queue", "parts", "records", "--job", id]);
    assert_eq!(only["jobs"].as_array().unwrap().len(), 1);

    // The verdicts on single shards.
    let t = run(&d.0, &["queue", "tally", "records", "--admitted", &list]);
    assert_eq!(t["keys"][&trusted[1]]["strikes"], 1, "{t}");
    assert_eq!(
        (&t["unused_parts"], &t["unused_claims"]),
        (&json!(1), &json!(0))
    );

    // The score counts each job once; the incomplete one says so.
    let s = run(
        &d.0,
        &["score", "records", "--admitted", &list, "--rounds", "0"],
    );
    assert_eq!(s["refused"], json!([]));
    let b = s["reports"][0]["benchmarks"].as_array().unwrap();
    let of = |id: &str| b.iter().find(|x| x["benchmark"] == id).unwrap();
    let source = format!("job:{id}");
    assert_eq!(
        (&of("mmlu-pro")["source"], &of("mmlu-pro")["value"]),
        (&json!(source), &json!(0.7))
    );
    assert_eq!(
        of("mmlu-pro")["not_counted"],
        0,
        "no shard counts on its own"
    );
    let codes: Vec<&Value> = s["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| &n["code"])
        .collect();
    assert_eq!(codes, [&json!("job_incomplete")]);

    // The exports take whole jobs only.
    let x = run(
        &d.0,
        &[
            "export",
            "records",
            "--out",
            "scores.json",
            "--admitted",
            &list,
        ],
    );
    assert_eq!((&x["models"], &x["refused"]), (&json!(1), &json!(0)));
    let url = "https://example.org/run";
    let words = [
        "hf-eval-results",
        "records",
        "--model",
        MODEL,
        "--source-url",
        url,
        "--out",
        "hf.yaml",
        "--admitted",
        &list,
    ];
    let h = run(&d.0, &words);
    assert_eq!(
        (&h["entries"], &h["skipped"]),
        (&json!(1), &json!({"job_incomplete": 1}))
    );
    let yaml = std::fs::read_to_string(d.0.join("hf.yaml")).unwrap();
    assert!(
        yaml.contains("  value: 0.7\n") && yaml.contains("run in 3 parts, job "),
        "{yaml}"
    );
}

#[test]
fn the_program_signs_a_part_record() {
    let d = Folder::new("sign");
    let unsigned = json!({"format": PART_FORMAT, "job_cid": OTHER, "shard": 4, "role": "primary",
        "result_cid": MODEL, "created_at": ""});
    std::fs::write(d.0.join("in.json"), unsigned.to_string()).unwrap();
    let words = [
        "queue",
        "sign-part",
        "in.json",
        "--key-dir",
        "keys",
        "--out",
        "part.json",
    ];
    let v = run(&d.0, &words);
    assert_eq!(v["kind"], "part");
    let rows = run(&d.0, &["queue", "verify", "part.json"]);
    assert_eq!(
        (&rows[0]["ok"], &rows[0]["shard"]),
        (&json!(true), &json!(4))
    );
    assert_eq!((&rows[0]["key"], &rows[0]["cid"]), (&v["key"], &v["cid"]));
}

/// One case: the bytes and what the reader says about them.
///
/// Public keys are called `signer` in the file: secret scanners take a long hex value called `key` for a secret.
fn case(name: &str, record: &str) -> Value {
    let said = match verify_part(record.as_bytes(), Policy::default()) {
        Ok(v) => {
            let r = v.record;
            json!({"cid": v.cid, "signer": v.key, "job_cid": r.job_cid, "shard": r.shard, "role": r.role,
                "result_cid": r.result_cid, "created_at": unix_secs(&r.created_at), "checks": r.checks,
                "ticket": r.ticket})
        }
        Err(e) => json!({ "error": e }),
    };
    json!({"name": name, "record": record, "said": said})
}

#[test]
fn part_vectors() {
    let q = queue();
    let (primary, verify, tiebreak) = (&q.parts[0], &q.parts[4], &q.parts[6]);
    let job_a = verify_job(q.jobs[0].as_bytes(), Policy::default()).unwrap();
    let ticket = verify.split("\"ticket\":\"").nth(1).unwrap()[..128].to_string();
    let swap = |r: &str, old: &str, new: &str| {
        assert!(r.contains(old), "{old}");
        r.replacen(old, new, 1)
    };
    let edits = [
        (
            "format",
            swap(primary, "nexus-bench-part-v1", "nexus-bench-part-v2"),
        ),
        ("job id", swap(primary, &job_a.cid, "bafk")),
        (
            "shard too high",
            swap(primary, "\"shard\":0", "\"shard\":256"),
        ),
        ("role", swap(primary, "\"primary\"", "\"owner\"")),
        ("result id", swap(primary, &cid(&q.results[0]), "Qm")),
        ("time", swap(primary, "2026-12-26T10", "2026-02-30T10")),
        (
            "a first run that checks",
            swap(verify, "\"verify\"", "\"primary\""),
        ),
        (
            "a check of nothing",
            swap(primary, "\"primary\"", "\"tiebreak\""),
        ),
        (
            "a check of itself",
            swap(tiebreak, &cid(&q.results[1]), &cid(&q.results[6])),
        ),
        (
            "a tiebreak with a draw",
            swap(verify, "\"verify\"", "\"tiebreak\""),
        ),
        (
            "a draw in capitals",
            swap(verify, &ticket, &ticket.to_uppercase()),
        ),
        ("another shard", swap(primary, "\"shard\":0", "\"shard\":1")),
        ("not canonical", swap(primary, "{\"", "{ \"")),
    ];
    let mut cases = vec![
        case("first run", primary),
        case("check", verify),
        case("tiebreak", tiebreak),
    ];
    for (name, record) in &edits {
        let c = case(name, record);
        assert!(c["said"]["error"].is_string(), "{name}: {c}");
        cases.push(c);
    }
    // Draws of five keys at three rates, and one for another result.
    let target = cid(&q.results[0]);
    let mut draws = Vec::new();
    for seed in 2..=6u8 {
        let t = draw(&key(seed), &target);
        for permille in [0u32, 500, 1000] {
            draws.push(
                json!({"signer": hexkey(seed), "result_cid": target, "ticket": t, "permille": permille,
                "wins": draw_wins(&hexkey(seed), &target, &t, permille)}),
            );
        }
    }
    let t = draw(&key(2), MODEL);
    draws.push(
        json!({"signer": hexkey(2), "result_cid": target, "ticket": t, "permille": 1000,
        "wins": draw_wins(&hexkey(2), &target, &t, 1000)}),
    );
    let same = |a: &[i64], b: &[i64], tol: u32| json!({"a": a, "b": b, "tolerance_permille": tol, "agree": agree(a, b, tol)});
    let trusted: Vec<String> = (2..=8).map(hexkey).collect();
    let doc = json!({
        "about": "Written by crates/nexus-bench/tests/job_parts.rs in nexus-engine. Test keys, never real ones.",
        "cases": cases,
        "draws": draws,
        "agreement": [
            same(&[ONE, 0, ONE], &[ONE, 0, ONE], 1000),
            same(&[ONE, 0, ONE], &[ONE, ONE, ONE], 950),
            same(&[ONE, 0, ONE], &[ONE, ONE, ONE], 666),
            same(&[ONE, 0], &[ONE, 0, 0], 0),
            same(&[], &[], 0),
        ],
        "queue": {"jobs": q.jobs, "parts": q.parts, "results": q.results, "trusted": trusted,
            "without_trust": combined(&q, None), "with_trust": combined(&q, Some(&trusted))},
        "verdicts": verdicts(),
    });
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/part-vectors.json");
    let mut want = serde_json::to_string_pretty(&doc).unwrap();
    want.push('\n');
    if std::env::var_os("NBS_WRITE_PART_VECTORS").is_some() {
        std::fs::write(&path, &want).unwrap();
    }
    let have = std::fs::read_to_string(&path).expect("tests/data/part-vectors.json");
    // Compared as JSON, so a checkout with other line ends still passes.
    let have: Value = serde_json::from_str(&have).unwrap();
    assert!(have == doc, "the vectors changed: see the file header");
}
