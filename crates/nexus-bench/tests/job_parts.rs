// =============================================================================
// File: crates/nexus-bench/tests/job_parts.rs
// Purpose: jobs in several shards without a server (plan row NBS-36), tested from outside:
//          - the real `nexus-bench` program reads a folder of signed job, part and result records and puts the shards
//            together (`queue parts`), judges single shards (`queue tally`) and scores the job as one run (`score`,
//            `export`, `hf-eval-results`);
//          - shared test vectors: which part records are refused and why, which draws win, when two runs agree, and
//            what the shards add up to. The Go reader in nexus-p2p-network (`sharepkg/benchpart.go`) must give the
//            same answers for the same bytes. Run with NBS_WRITE_PART_VECTORS=1 to write the file again.
// Security: CWE-347 / CWE-345 (changed and foreign records), CWE-20 (every field rule once). Keys are fixed test
//          seeds, never real ones. No network, no GPU; files only in a new temporary folder.
// Inputs: none. Output: compares with, or writes, tests/data/part-vectors.json.
// Dependencies: this crate and what it already uses (ring, serde_json, nexus-pq-sign).
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::Command;

use nexus_bench::decentral::{
    agree, draw, draw_wins, unix_secs, verify_job, verify_part, JobRecord, Needs, PartRecord,
    JOB_FORMAT, PART_FORMAT,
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

/// A job posted by key 1.
fn job(benchmark: &str, shards: u32, posted_at: &str) -> String {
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
        verify_permille: 1000,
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
/// 1: keys 6 and 7 run it again and agree with each other. Key 9 made a run of shard 2 that is too short.
/// Job B: another benchmark in two shards, of which only the second is there.
fn queue() -> Queue {
    let a = job("mmlu-pro", 3, "2026-12-26T08:00:00Z");
    let b = job("gsm8k", 2, "2026-12-26T08:01:00Z");
    let (t, later) = ("2026-12-26T09:00:00Z", "2026-12-26T09:30:00Z");
    // The whole list of job A is 1 0 1 1 1 0 0 1 1 1: seven right answers of ten.
    let s0 = result(2, "mmlu-pro", &[1, 1, 0, 1], t);
    let lie = result(3, "mmlu-pro", &[1, 1, 1], t);
    let s2 = result(4, "mmlu-pro", &[1, 0, 1], t);
    let short = result(9, "mmlu-pro", &[0], t);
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
    ];
    Queue {
        jobs: vec![a, b],
        parts,
        results: vec![s0, lie, s2, short, check0, check1, tie1, b1],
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
    let c = combine(&index, t.as_ref(), DEFAULT_TOLERANCE);
    json!({"jobs": c.scores, "members": c.members, "unused_parts": index.unused})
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

    // Without a list of trusted keys nobody's re-run counts against the lie: 8 of 10.
    let v = run(&d.0, &["queue", "parts", "records"]);
    let want = combined(&q, None);
    assert_eq!((&v["jobs"], &v["unused_parts"]), (&want["jobs"], &json!(1)));
    let job_a = |v: &Value| -> Value {
        let jobs = v["jobs"].as_array().unwrap();
        jobs.iter().find(|j| j["shards"] == 3).unwrap().clone()
    };
    assert_eq!(job_a(&v)["value_micro"], 800_000);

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
fn case(name: &str, record: &str) -> Value {
    let said = match verify_part(record.as_bytes(), Policy::default()) {
        Ok(v) => {
            let r = v.record;
            json!({"cid": v.cid, "key": v.key, "job_cid": r.job_cid, "shard": r.shard, "role": r.role,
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
                json!({"key": hexkey(seed), "result_cid": target, "ticket": t, "permille": permille,
                "wins": draw_wins(&hexkey(seed), &target, &t, permille)}),
            );
        }
    }
    let t = draw(&key(2), MODEL);
    draws.push(
        json!({"key": hexkey(2), "result_cid": target, "ticket": t, "permille": 1000,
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
