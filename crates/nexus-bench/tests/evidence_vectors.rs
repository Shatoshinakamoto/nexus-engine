// =============================================================================
// File: crates/nexus-bench/tests/evidence_vectors.rs
// Purpose: shared test vectors for `nexus-bench-evidence-v1` lines (plan row NBS-48, nexus-database row NXDB-73).
//          They pin, for fixed signed results, the exact line this crate prints, and for changed lines the code
//          the reference reader gives. A store with its own reader (nexus-database keeps one, because it cannot
//          depend on this crate) copies tests/data/evidence-vectors.json and must read every good line to the
//          same values and refuse every refused line. Run with NBS_WRITE_EVIDENCE_VECTORS=1 to write the file
//          again; scripts/real/nbs_evidence_check.sh runs the built binary over the same records.
// Security: CWE-347 / CWE-345 (a line only for a verified record; the model hash only for the record's own
//          model), CWE-20 (reader refusals: other format, fractions, unknown kind, out-of-range values, a record
//          id that does not carry the stated hash, a known field twice, a line over 4 KiB). Keys are fixed test
//          seeds, never real ones.
// Inputs: none. Output: compares with, or writes, tests/data/evidence-vectors.json. No network, no GPU.
// Dependencies: this crate, ring, serde_json (already used by it).
// =============================================================================

use nexus_bench::evidence::{EvidenceLine, ModelFile, EVIDENCE_FORMAT, MAX_LINE};
use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
use nexus_bench::registry::{MetricKind, Registry};
use nexus_pq_sign::hybrid::Policy;
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};

const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
/// The bytes of the small model file of the `with_model_file` case.
const MODEL_TEXT: &str = "nexus-bench evidence vector model\n";

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

/// A signed 100-item gsm8k result with `ok` right answers, changed by `f` before signing.
fn result(seed: u8, ok: usize, f: &dyn Fn(&mut ResultRecord)) -> String {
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
        created_at: "2026-12-21T00:00:00Z".into(),
        usage: None,
        sig: None,
    };
    f(&mut r);
    String::from_utf8(r.sign(&key(seed), None).unwrap()).unwrap()
}

/// The line the crate prints for `record`, with the model file when one is given.
fn line(record: &str, model: Option<&ModelFile>) -> String {
    EvidenceLine::from_signed(
        &Registry::builtin(),
        record.as_bytes(),
        Policy::default(),
        model,
    )
    .unwrap()
    .to_line()
    .unwrap()
}

/// `good` with one field replaced.
fn with(good: &str, field: &str, value: Value) -> String {
    let mut v: Value = serde_json::from_str(good).unwrap();
    v[field] = value;
    serde_json::to_string(&v).unwrap()
}

#[test]
fn evidence_vectors_match_the_committed_file() {
    let reg = Registry::builtin();
    let model = ModelFile::read(MODEL_TEXT.as_bytes()).unwrap();
    let model_cid = model.cid.clone();
    let err = reg
        .iter()
        .find(|b| b.metric == MetricKind::Error)
        .expect("the registry has an error metric");
    let (err_id, err_version) = (err.id.clone(), err.version.clone());

    // Good lines: the record, what the caller passed, and the exact line.
    let mut cases = Vec::new();
    let mut add = |name: &str, record: String, m: Option<&ModelFile>| {
        let l = line(&record, m);
        cases.push(json!({
            "name": name,
            "record": record,
            "model_file_text": m.map(|_| MODEL_TEXT),
            "line": l,
        }));
        l
    };
    let plain = add("plain_result", result(1, 51, &|_| {}), None);
    add(
        "with_model_file",
        result(1, 51, &|r| r.model_cid = model_cid.clone()),
        Some(&model),
    );
    add(
        "error_metric_is_lower",
        result(2, 8, &|r| {
            r.benchmark = err_id.clone();
            r.benchmark_version = err_version.clone();
        }),
        None,
    );
    add(
        "other_signer_hardware_and_time",
        result(3, 80, &|r| {
            r.hardware = "cpu-avx2-32g".into();
            r.created_at = "2026-12-22T09:30:15Z".into();
        }),
        None,
    );
    add(
        "other_items_and_settings",
        result(1, 51, &|r| {
            r.data_sha256 = "b".repeat(64);
            r.config.shots = 5;
        }),
        None,
    );

    // The first and the fourth case were measured the same way on the same items; the fifth was not.
    let settings = |i: usize| {
        let l = cases[i]["line"].as_str().unwrap();
        EvidenceLine::parse(l.as_bytes()).unwrap().settings_sha256
    };
    assert_eq!(settings(0), settings(3));
    assert_ne!(settings(0), settings(4));
    assert_eq!(
        EvidenceLine::parse(cases[2]["line"].as_str().unwrap().as_bytes())
            .unwrap()
            .direction,
        "lower"
    );

    // Lines a reader must refuse, each made from the plain line by one change.
    let long = with(&plain, "pad", "p".repeat(MAX_LINE).into());
    let refused: Vec<(&str, String)> = vec![
        (
            "another_format_value",
            with(&plain, "format", "nexus-bench-evidence-v2".into()),
        ),
        ("no_format", {
            let mut v: Value = serde_json::from_str(&plain).unwrap();
            v.as_object_mut().unwrap().remove("format");
            serde_json::to_string(&v).unwrap()
        }),
        ("not_an_object", format!("[{plain}]")),
        (
            "a_fraction_for_the_value",
            plain.replace("\"value_micro\":510000", "\"value_micro\":510000.0"),
        ),
        (
            "the_value_as_text",
            with(&plain, "value_micro", "510000".into()),
        ),
        ("a_field_missing", {
            let mut v: Value = serde_json::from_str(&plain).unwrap();
            v.as_object_mut().unwrap().remove("signer");
            serde_json::to_string(&v).unwrap()
        }),
        (
            "a_known_field_twice",
            plain.replacen('{', "{\"items\":5,", 1),
        ),
        ("an_unknown_kind", with(&plain, "kind", "import".into())),
        (
            "a_direction_outside_the_list",
            with(&plain, "direction", "up".into()),
        ),
        ("no_items", with(&plain, "items", 0.into())),
        ("a_time_before_1970", with(&plain, "time_ms", (-1).into())),
        ("an_upper_case_hash", {
            let e = EvidenceLine::parse(plain.as_bytes()).unwrap();
            with(
                &plain,
                "record_sha256",
                e.record_sha256.to_ascii_uppercase().into(),
            )
        }),
        (
            "a_record_id_of_other_bytes",
            with(&plain, "record_id", CID.into()),
        ),
        (
            "a_record_hash_of_other_bytes",
            with(&plain, "record_sha256", "a".repeat(64).into()),
        ),
        (
            "a_model_hash_that_is_no_hash",
            with(&plain, "model_sha256", "none".into()),
        ),
        ("over_4_kib", long),
    ];
    let refused_json: Vec<Value> = refused
        .iter()
        .map(|(name, l)| {
            let code = EvidenceLine::parse(l.as_bytes()).expect_err(name);
            json!({"name": name, "line": l, "error": code})
        })
        .collect();

    // A reader ignores a field it does not know: this line reads to the same values as the plain one.
    let extra = with(&plain, "added_in_a_later_version", "x".into());
    assert_eq!(
        EvidenceLine::parse(extra.as_bytes()).unwrap(),
        EvidenceLine::parse(plain.as_bytes()).unwrap()
    );

    let doc = json!({
        "format": "nexus-bench-evidence-vectors-v1",
        "line_format": EVIDENCE_FORMAT,
        "max_line_bytes": MAX_LINE,
        "cases": cases,
        "line_with_an_unknown_field": {"line": extra, "reads_like_case": "plain_result"},
        "refused_lines": refused_json,
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/evidence-vectors.json"
    );
    if std::env::var_os("NBS_WRITE_EVIDENCE_VECTORS").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    // The file must hold exactly what this code prints today, so a change can't slip past the other reader.
    assert_eq!(
        std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"),
        text
    );

    // Every refusal code of the reader appears at least once, and nothing else does.
    let codes: std::collections::BTreeSet<&str> = refused_json
        .iter()
        .map(|c| c["error"].as_str().unwrap())
        .collect();
    assert_eq!(
        codes.into_iter().collect::<Vec<_>>(),
        [
            "bad_evidence_entry",
            "bad_evidence_format",
            "bad_evidence_line",
            "evidence_line_too_long",
            "unknown_evidence_kind",
        ]
    );
}

#[test]
fn the_writer_refuses_what_the_vectors_must_never_contain() {
    let reg = Registry::builtin();
    let refuse = |record: &str, m: Option<&ModelFile>| {
        EvidenceLine::from_signed(&reg, record.as_bytes(), Policy::default(), m).unwrap_err()
    };
    let good = result(1, 51, &|_| {});
    // SECURITY: a changed record has no line (CWE-347), and another file is never bound to a record (CWE-345).
    let changed = good.replace("\"n_items\":100", "\"n_items\":101");
    assert_ne!(changed, good);
    assert!(!refuse(&changed, None).is_empty());
    let other = ModelFile::read(MODEL_TEXT.as_bytes()).unwrap();
    assert_eq!(refuse(&good, Some(&other)), "model_mismatch");
    assert_eq!(
        refuse(
            &result(1, 51, &|r| r.benchmark = "no-such-bench".into()),
            None
        ),
        "unknown_benchmark"
    );
    assert_eq!(
        refuse(&result(1, 51, &|r| r.benchmark_version = "0".into()), None),
        "other_version"
    );
}
