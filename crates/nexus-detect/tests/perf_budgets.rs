// =============================================================================
// File: crates/nexus-detect/tests/perf_budgets.rs
// Security: NIST SP 800-53 SI-10, CWE-400 (verifies bounded header/scan budgets on synthetic inputs).
// Purpose: The measurement harness of `UNX-QA-07`: it reads the recorded
//          budgets from `registry/unx-perf-budgets.json`, measures each scan
//          and inspect operation on synthetic inputs of the recorded size,
//          and fails when a budget is exceeded.
//
//          The measurement tests are `#[ignore]`-gated: timing assertions
//          are only meaningful on a measurement machine, not on a loaded
//          shared runner. Run them with
//          `cargo test --test perf_budgets -- --ignored`. On the first run,
//          record the measured values in the budget file (3x headroom) and
//          set each entry's `measured_at`. The always-on companion test
//          keeps the budget file and this harness in sync: every operation
//          id the file lists must be measured here.
//
// Inputs:  Synthetic safetensors and GGUF headers built at the sizes the
//          budget file names (1000 tensors / 64 metadata entries / 1000 KV
//          pairs / 16 MiB / 1000 overlay entries).
// Outputs: Test results; measured values are printed to the test log.
// Security controls exercised: none new - the harness only measures the
//          budgeted operations and reads its own budget file.
// Dependencies: nexus-detect, serde_json (dev, already pinned).
// =============================================================================

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_detect::acquire::Limits;
use nexus_detect::capability_status::StatusLedger;
use nexus_detect::folders::classify_names;
use nexus_detect::gguf::read_gguf_header;
use nexus_detect::license_aggregate::{aggregate_components, aggregate_expression};
use nexus_detect::record::{
    build_record, content_digest, facts_from_safetensors, Integrity, LocalOverlay, LocalState,
    Provenance, RecordInput, SubjectKind, Vocabulary,
};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::rules::{apply, RulePack};
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::sniff_reader;

const BUDGETS_JSON: &str = include_str!("../../../registry/unx-perf-budgets.json");

fn when() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_000_000)
}

/// A synthetic safetensors file: `n` tensor descriptors and `meta` metadata
/// entries, 128 bytes of payload.
fn safetensors_file(n: usize, meta: usize) -> Vec<u8> {
    let mut header = String::from("{\"__metadata__\":{");
    for i in 0..meta {
        if i > 0 {
            header.push(',');
        }
        header.push_str(&format!("\"modelspec.key{i}\":\"value{i}\""));
    }
    header.push('}');
    for i in 0..n {
        header.push_str(&format!(
            ",\"tensor.block_{i}.weight\":{{\"dtype\":\"F16\",\"shape\":[4,8],\"data_offsets\":[{},{}]}}",
            i * 64,
            i * 64 + 64
        ));
    }
    header.push('}');
    let mut h = header.into_bytes();
    while h.len() % 8 != 0 {
        h.push(b' ');
    }
    let mut f = (h.len() as u64).to_le_bytes().to_vec();
    f.extend_from_slice(&h);
    let payload_len = n.max(1) * 64;
    f.extend(std::iter::repeat_n(0u8, payload_len));
    f
}

/// A synthetic GGUF file with `n` string key-value pairs and no tensors.
fn gguf_file(n: usize) -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    let mut f = b"GGUF".to_vec();
    f.extend_from_slice(&3u32.to_le_bytes());
    f.extend_from_slice(&0u64.to_le_bytes()); // tensors
    f.extend_from_slice(&(n as u64).to_le_bytes()); // kv
    for i in 0..n {
        s(&mut f, &format!("model.key_{i}"));
        f.extend_from_slice(&8u32.to_le_bytes()); // string
        s(&mut f, &format!("value-{i}"));
    }
    f.resize(f.len().div_ceil(32) * 32, 0);
    f
}

/// A 16 MiB buffer whose head is a real safetensors file.
fn sixteen_mib(head: &[u8]) -> Vec<u8> {
    let mut v = head.to_vec();
    v.resize(16 * 1024 * 1024, 0);
    v
}

fn budget_of(id: &str) -> (u64, Option<String>) {
    let v: serde_json::Value = serde_json::from_str(BUDGETS_JSON).expect("budget file parses");
    let ops = v
        .get("operations")
        .and_then(|o| o.as_array())
        .expect("operations");
    for o in ops {
        if o.get("id").and_then(|x| x.as_str()) == Some(id) {
            let ms = o
                .get("budget_ms")
                .and_then(|x| x.as_u64())
                .expect("budget_ms");
            let at = o
                .get("measured_at")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            return (ms, at);
        }
    }
    panic!("budget file has no entry for '{id}'");
}

fn check(id: &str, elapsed: Duration) {
    let (budget_ms, measured_at) = budget_of(id);
    let ms = elapsed.as_millis() as u64;
    println!("perf {id}: {ms} ms (budget {budget_ms} ms, measured_at {measured_at:?})");
    assert!(
        ms <= budget_ms,
        "{id} took {ms} ms, over the recorded budget of {budget_ms} ms; \
         if this machine is the new measurement baseline, update \
         registry/unx-perf-budgets.json (3x headroom) and set measured_at"
    );
}

fn overlay_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nexus_detect_perf_{name}_{}", std::process::id()))
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn sniff_16mb_is_within_budget() {
    let bytes = sixteen_mib(&safetensors_file(64, 8));
    let reg = FormatRegistry::builtin();
    let limits = Limits::default();
    let mut cur = Cursor::new(&bytes);
    let start = Instant::now();
    let report = sniff_reader(
        &mut cur,
        bytes.len() as u64,
        std::path::Path::new("perf.safetensors"),
        reg,
        &limits,
    )
    .expect("sniff");
    let elapsed = start.elapsed();
    assert!(
        report.format.is_some(),
        "the safetensors magic is recognised"
    );
    check("sniff_16mb", elapsed);
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn safetensors_header_1k_tensors_is_within_budget() {
    let bytes = safetensors_file(1_000, 64);
    let limits = Limits::default();
    let start = Instant::now();
    let header = read_safetensors_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits)
        .expect("header");
    let elapsed = start.elapsed();
    assert_eq!(header.tensors.len(), 1_000);
    check("safetensors_header_1k_tensors", elapsed);
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn gguf_header_1k_kv_is_within_budget() {
    let bytes = gguf_file(1_000);
    let limits = Limits::default();
    let start = Instant::now();
    let header =
        read_gguf_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits).expect("header");
    let elapsed = start.elapsed();
    check("gguf_header_1k_kv", elapsed);
    let _ = header;
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn rule_pack_over_1k_tensors_is_within_budget() {
    let bytes = safetensors_file(1_000, 64);
    let limits = Limits::default();
    let header =
        read_safetensors_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits).unwrap();
    let facts = facts_from_safetensors(&header, Some("safetensors"));
    let pack = RulePack::builtin();
    let start = Instant::now();
    let outcome = apply(pack, &facts);
    let elapsed = start.elapsed();
    check("rule_pack_10k_facts", elapsed);
    let _ = outcome;
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn build_record_1k_tensors_is_within_budget() {
    let bytes = safetensors_file(1_000, 64);
    let limits = Limits::default();
    let reg = FormatRegistry::builtin();
    let vocab = Vocabulary::builtin();
    let mut cur = Cursor::new(&bytes);
    let report = sniff_reader(
        &mut cur,
        bytes.len() as u64,
        std::path::Path::new("perf.safetensors"),
        reg,
        &limits,
    )
    .unwrap();
    let header =
        read_safetensors_header(&mut Cursor::new(&bytes), bytes.len() as u64, &limits).unwrap();
    let facts = facts_from_safetensors(&header, report.format.as_deref());
    let pack = RulePack::builtin();
    let outcome = apply(pack, &facts);
    let id = content_digest(&mut Cursor::new(&bytes)).unwrap();
    let input = RecordInput {
        kind: SubjectKind::Component,
        subject_id: &id,
        display_name: None,
        sniff: &report,
        gguf: None,
        gguf_tensors: &[],
        safetensors: Some(&header),
        rules: Some(&outcome),
        integrity: Integrity::NotCovered,
        provenance: Provenance::Imported,
        total_bytes: Some(bytes.len() as u64),
        location: None,
        generated_at: when(),
    };
    let start = Instant::now();
    let (record, _dropped) = build_record(&input, vocab).expect("record");
    let elapsed = start.elapsed();
    check("build_record_1k_tensors", elapsed);
    // validate_record is part of every write; budget it on its own too.
    let start = Instant::now();
    nexus_detect::record::validate_record(&record, vocab).expect("valid");
    check("validate_record", start.elapsed());
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn classify_names_10k_is_within_budget() {
    let names: Vec<(PathBuf, u64)> = (0..10_000)
        .map(|i| {
            let kind = i % 5;
            let name = match kind {
                0 => format!("model_{i}.safetensors"),
                1 => format!("tokenizer_{i}.json"),
                2 => format!("config_{i}.json"),
                3 => format!("modeling_{i}.py"),
                _ => format!("README_{i}.md"),
            };
            (PathBuf::from(&name), 1024)
        })
        .collect();
    let start = Instant::now();
    let files = classify_names(&names);
    let elapsed = start.elapsed();
    assert_eq!(files.len(), 10_000);
    check("classify_names_10k", elapsed);
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn overlay_roundtrip_1k_is_within_budget() {
    let mut overlay = LocalOverlay {
        overlay_version: 1,
        entries: BTreeMap::new(),
    };
    for i in 0..1_000 {
        let id = format!("sha256:{:064x}", i);
        overlay.set_state(&id, LocalState::Available).unwrap();
    }
    let path = overlay_path("roundtrip");
    let start = Instant::now();
    overlay.save(&path).expect("save");
    let reloaded = LocalOverlay::load(&path).expect("load");
    let elapsed = start.elapsed();
    assert_eq!(reloaded.entries.len(), 1_000);
    let _ = std::fs::remove_file(&path);
    check("overlay_roundtrip_1k", elapsed);
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn licence_aggregate_1k_is_within_budget() {
    let vocab = Vocabulary::builtin();
    let start = Instant::now();
    for _i in 0..1_000 {
        let _ = aggregate_expression(vocab, "MIT OR Apache-2.0");
        let _ = aggregate_components(
            vocab,
            &[("mit", "a"), ("apache-2.0", "b"), ("gpl-3.0", "c")],
        );
    }
    let elapsed = start.elapsed();
    check("license_aggregate_1k", elapsed);
}

#[test]
#[ignore = "timing-only; run on the measurement machine: cargo test --test perf_budgets -- --ignored"]
fn capability_ledger_1k_is_within_budget() {
    let mut ledger = StatusLedger::default();
    let start = Instant::now();
    for i in 0..1_000 {
        let task = format!("nx:probe-{i}");
        ledger.declare(&task, "derived", "rule pack v1").unwrap();
        ledger
            .record_probe_success(&task, "nexus-runtime", "1.4.0", "2026-11-26T00:00:00Z")
            .unwrap();
    }
    let elapsed = start.elapsed();
    check("capability_ledger_1k", elapsed);
}

/// Always-on companion: the budget file and this harness stay in sync. Every
/// operation id the file lists must be measured by a test here, every test
/// here must have a budget entry.
#[test]
fn budget_file_and_harness_stay_in_sync() {
    let v: serde_json::Value = serde_json::from_str(BUDGETS_JSON).expect("budget file parses");
    let ops: Vec<String> = v["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .map(|o| o["id"].as_str().expect("id").to_string())
        .collect();
    let measured = [
        "sniff_16mb",
        "safetensors_header_1k_tensors",
        "gguf_header_1k_kv",
        "rule_pack_10k_facts",
        "build_record_1k_tensors",
        "validate_record",
        "classify_names_10k",
        "overlay_roundtrip_1k",
        "license_aggregate_1k",
        "capability_ledger_1k",
    ];
    for id in &ops {
        assert!(
            measured.contains(&id.as_str()),
            "budget '{id}' has no measurement in perf_budgets.rs"
        );
    }
    for id in measured {
        assert!(
            ops.iter().any(|o| o == id),
            "measurement '{id}' has no budget entry"
        );
    }
    let _ = std::io::stdout().flush();
}
