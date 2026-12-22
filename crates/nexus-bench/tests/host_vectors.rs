// =============================================================================
// File: crates/nexus-bench/tests/host_vectors.rs
// Purpose: shared test vectors for the minimum-score peer filter (plan 8.9, NBS-44/45). They pin what `check_host`
//          answers for signed cards and results, so the Go filter in nexus-p2p-network (`sharepkg/benchhost.go`)
//          must give the same answer for the same bytes. Run with NBS_WRITE_HOST_VECTORS=1 to write the file again.
// Security: CWE-347 / CWE-345 cases included (changed card, card for another node's key, hidden worse run, unlisted
//          confirmers). Keys are fixed test seeds, never real ones.
// Inputs: none. Output: compares with, or writes, tests/data/host-vectors.json. No network, no GPU.
// Dependencies: this crate, ring, serde_json (already used by it).
// =============================================================================

use nexus_bench::host::{
    check_host, verify_host, Confirm, HostCard, HostResult, MinScore, HOST_FORMAT,
};
use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
use nexus_bench::registry::Registry;
use nexus_pq_sign::hybrid::Policy;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const OTHER: &str = "bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy";
const AT: &str = "2026-12-21T00:00:00Z";
/// 2026-12-22T12:00:00Z
const NOW: i64 = 1_797_940_800;
const DAY: i64 = 86_400;

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}
fn hexkey(seed: u8) -> String {
    key(seed)
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A signed 100-item gsm8k result with `ok` right answers, changed by `f` before signing.
fn result(seed: u8, ok: usize, at: &str, f: &dyn Fn(&mut ResultRecord)) -> String {
    let mut r = ResultRecord {
        format: RESULT_FORMAT.into(),
        model_cid: CID.into(),
        model_name: "vector model".into(),
        benchmark: "gsm8k".into(),
        benchmark_version: "1".into(),
        data_sha256: "a".repeat(64),
        config: RunConfig {
            shots: 0,
            chain_of_thought: true,
            tools: false,
            thinking: "off".into(),
            temperature_milli: 0,
            seed: 1,
            harness: "vector".into(),
            harness_version: "1".into(),
        },
        value_micro: ok as i64 * 10_000,
        ci_low_micro: None,
        ci_high_micro: None,
        n_items: 100,
        item_scores_micro: (0..100)
            .map(|i| if i < ok { 1_000_000 } else { 0 })
            .collect(),
        hardware: "gpu-24g".into(),
        created_at: at.into(),
        usage: None,
        sig: None,
    };
    f(&mut r);
    String::from_utf8(r.sign(&key(seed), None).unwrap()).unwrap()
}

fn card(seed: u8, results: &[&String], f: &dyn Fn(&mut HostCard)) -> String {
    let mut list: Vec<String> = results
        .iter()
        .map(|r| {
            HostResult::verify(r.as_bytes(), Policy::default())
                .unwrap()
                .cid
        })
        .collect();
    list.sort();
    let mut c = HostCard {
        format: HOST_FORMAT.into(),
        node_key: hexkey(seed),
        model_cid: CID.into(),
        hardware: "gpu-24g".into(),
        results: list,
        issued_at: "2026-12-22T00:00:00Z".into(),
        expires_at: "2026-12-29T00:00:00Z".into(),
        sig: None,
    };
    f(&mut c);
    String::from_utf8(c.sign(&key(seed), None).unwrap()).unwrap()
}

/// The request part of a case: gsm8k, at least `limit`, 100 items, 7 days, plus changes.
fn req(limit: i64, extra: Value) -> Value {
    let mut v = json!({"benchmark": "gsm8k", "limit_micro": limit, "min_items": 100, "max_age_secs": 7 * DAY,
        "confident": false, "now": NOW, "confirm_peers": 0, "admitted": [], "tolerance_permille": 950});
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// What the Rust rule says: `{"ok": Met}` or `{"error": code}`; card errors are reported the same way.
fn decide(card: &str, results: &[&String], r: &Value) -> Value {
    let c = match verify_host(card.as_bytes(), Policy::default()) {
        Ok(c) => c,
        Err(e) => return json!({ "error": e }),
    };
    let rs: Vec<HostResult> = results
        .iter()
        .map(|x| HostResult::verify(x.as_bytes(), Policy::default()).unwrap())
        .collect();
    let admitted: Vec<String> = serde_json::from_value(r["admitted"].clone()).unwrap();
    let peers = r["confirm_peers"].as_u64().unwrap() as usize;
    let q = MinScore {
        benchmark: r["benchmark"].as_str().unwrap(),
        limit_micro: r["limit_micro"].as_i64().unwrap(),
        min_items: r["min_items"].as_u64().unwrap() as u32,
        max_age_secs: r["max_age_secs"].as_i64().unwrap(),
        confident: r["confident"].as_bool().unwrap(),
        confirm: (peers > 0).then_some(Confirm {
            peers,
            admitted: &admitted,
            tolerance_permille: r["tolerance_permille"].as_u64().unwrap() as u32,
        }),
    };
    match check_host(
        &Registry::builtin(),
        &c,
        &rs,
        &q,
        r["now"].as_i64().unwrap(),
    ) {
        Ok(m) => json!({ "ok": m }),
        Err(e) => json!({ "error": e }),
    }
}

#[test]
fn vectors_are_current() {
    let id: &dyn Fn(&mut ResultRecord) = &|_| {};
    let same: &dyn Fn(&mut HostCard) = &|_| {};
    let good = result(1, 80, AT, id);
    let mine = card(1, &[&good], same);
    let worse = result(1, 30, "2026-12-22T01:00:00Z", id);
    let tied = result(1, 70, AT, id);
    let other_hw = result(1, 95, "2026-12-22T02:00:00Z", &|r| {
        r.hardware = "cpu-avx2".into()
    });
    let bad_day = result(1, 95, "2026-02-30T00:00:00Z", id);
    let future = result(1, 80, "2026-12-25T00:00:00Z", id);
    // An error metric: 5 % word error rate, no 0/1 items.
    let wer = result(1, 0, AT, &|r| {
        r.benchmark = "librispeech-clean-wer".into();
        r.value_micro = 50_000;
        r.item_scores_micro = vec![50_000; 100];
    });
    let c2 = result(2, 80, AT, id);
    let c3 = result(3, 78, AT, id);
    let c4 = result(4, 40, AT, id);
    let c2_no = result(2, 20, "2026-12-21T05:00:00Z", id);
    let c5_cfg = result(5, 80, AT, &|r| r.config.seed = 2);
    let c5_data = result(5, 80, AT, &|r| r.data_sha256 = "b".repeat(64));
    let k = |s: &[u8]| s.iter().map(|x| hexkey(*x)).collect::<Vec<_>>();

    let mut cases: Vec<Value> = Vec::new();
    let mut add = |name: &str, card: &str, rs: &[&String], r: Value| {
        cases.push(json!({"name": name, "card": card, "results": rs, "request": r, "answer": decide(card, rs, &r)}));
    };
    add(
        "meets the minimum exactly",
        &mine,
        &[&good],
        req(800_000, json!({})),
    );
    add("one step below", &mine, &[&good], req(800_001, json!({})));
    add(
        "lower bound passes",
        &mine,
        &[&good],
        req(711_000, json!({"confident": true})),
    );
    add(
        "lower bound fails",
        &mine,
        &[&good],
        req(712_000, json!({"confident": true})),
    );
    add(
        "unknown benchmark",
        &mine,
        &[&good],
        req(1, json!({"benchmark": "no-such-bench"})),
    );
    add("no result", &mine, &[&c2], req(1, json!({})));
    add(
        "hidden worse run",
        &mine,
        &[&worse, &good],
        req(1, json!({})),
    );
    add(
        "same second, worse one counts",
        &card(1, &[&good, &tied], same),
        &[&good, &tied],
        req(750_000, json!({})),
    );
    add(
        "other hardware is ignored",
        &mine,
        &[&good, &other_hw],
        req(800_000, json!({})),
    );
    add(
        "impossible date is ignored",
        &mine,
        &[&good, &bad_day],
        req(800_000, json!({})),
    );
    add(
        "too old",
        &mine,
        &[&good],
        req(1, json!({"max_age_secs": DAY})),
    );
    add(
        "result from the future",
        &card(1, &[&future], same),
        &[&future],
        req(1, json!({})),
    );
    add(
        "too few items",
        &mine,
        &[&good],
        req(1, json!({"min_items": 101})),
    );
    add(
        "card expired",
        &mine,
        &[&good],
        req(1, json!({"now": NOW + 7 * DAY, "max_age_secs": 30 * DAY})),
    );
    add(
        "card not started",
        &mine,
        &[&good],
        req(1, json!({"now": NOW - 2 * DAY})),
    );
    let wer_card = card(1, &[&wer], same);
    let wr = |limit: i64, conf: bool| {
        req(
            limit,
            json!({"benchmark": "librispeech-clean-wer", "confident": conf}),
        )
    };
    add(
        "error metric, low enough",
        &wer_card,
        &[&wer],
        wr(50_000, false),
    );
    add(
        "error metric, too high",
        &wer_card,
        &[&wer],
        wr(49_999, false),
    );
    add(
        "error metric has no interval",
        &wer_card,
        &[&wer],
        wr(50_000, true),
    );
    let all = [&good, &c2, &c3, &c4, &c5_cfg, &c5_data];
    let conf = |peers: u32, admitted: Vec<String>| {
        req(
            800_000,
            json!({"confirm_peers": peers, "admitted": admitted}),
        )
    };
    add("two peers confirm", &mine, &all, conf(2, k(&[2, 3])));
    add(
        "another run set or config does not count",
        &mine,
        &all,
        conf(3, k(&[2, 3, 5])),
    );
    add("own key does not count", &mine, &all, conf(1, k(&[1])));
    add("nobody admitted", &mine, &all, conf(1, vec![]));
    add(
        "tie is not a confirmation",
        &mine,
        &all,
        conf(1, k(&[2, 4])),
    );
    add(
        "a peer that says both counts against",
        &mine,
        &[&good, &c2, &c2_no],
        conf(1, k(&[2])),
    );
    add(
        "stricter tolerance",
        &mine,
        &all,
        req(
            800_000,
            json!({"confirm_peers": 2, "admitted": k(&[2, 3]), "tolerance_permille": 990}),
        ),
    );
    add(
        "changed card",
        &mine.replace("gpu-24g", "gpu-48g"),
        &[&good],
        req(1, json!({})),
    );
    add(
        "card for another node's key",
        &card(2, &[&good], &|c| c.node_key = hexkey(1)),
        &[&good],
        req(1, json!({})),
    );
    add(
        "card for another model",
        &card(1, &[&good], &|c| c.model_cid = OTHER.into()),
        &[&good],
        req(1, json!({})),
    );

    let doc = json!({"format": "nexus-bench-host-vectors-v1", "cases": cases});
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/host-vectors.json");
    if std::env::var_os("NBS_WRITE_HOST_VECTORS").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    // The file must hold exactly what this code decides today, so a rule change can't slip past the Go side.
    assert_eq!(
        std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"),
        text
    );
    // Every reason of check_host appears at least once.
    for want in [
        "unknown_benchmark",
        "card_not_live",
        "no_result",
        "newest_result_not_listed",
        "result_too_old",
        "too_few_items",
        "no_interval",
        "below_minimum",
        "not_confirmed",
        "wrong_signer",
        "bad_signature",
    ] {
        assert!(cases_have(&doc, want), "no vector gives {want}");
    }
}

fn cases_have(doc: &Value, code: &str) -> bool {
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["answer"]["error"] == code)
}
