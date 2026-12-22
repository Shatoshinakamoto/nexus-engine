// =============================================================================
// File: crates/nexus-bench/tests/hardware_export.rs
// Purpose: pins the `nexus-bench-hardware-v1` example file (plan 8.9, NBS-55) to this crate's reader. The file
//          tests/data/hardware-export-v1.json is what the real binary writes in scripts/real/
//          nbs_hardware_export_check.sh, and it is the shared example for other readers of the format (the
//          community catalog keeps its own reader, because nexus-share can't depend on this crate).
// Security: CWE-20 (the committed example must pass the strict reader and come back byte for byte, so a field
//          can't be added, renamed or reordered without this test and the gate both noticing).
// Inputs: none. Output: assertions only. No network, no GPU.
// Dependencies: this crate, serde_json (already used by it).
// =============================================================================

use nexus_bench::hardware::{HardwareFile, HARDWARE_FORMAT};

const EXAMPLE: &[u8] = include_bytes!("data/hardware-export-v1.json");

#[test]
fn the_committed_example_passes_the_reader_and_comes_back_byte_for_byte() {
    let f = HardwareFile::parse(EXAMPLE).expect("the example is a valid export");
    // SECURITY: field names and their order are part of what other readers copy; a silent change fails here.
    assert_eq!(serde_json::to_vec_pretty(&f).unwrap(), EXAMPLE);
    assert_eq!(f.format, HARDWARE_FORMAT);
    assert!(!f.admitted_only && !f.cards_only);
    assert_eq!((f.max_age_days, f.models.len()), (30, 2));

    // The numbers a page would show for "hardware like mine".
    let gpu = &f.models[0].hardware[0];
    assert_eq!(
        (gpu.class.as_str(), gpu.hosts, gpu.hosts_with_card),
        ("gpu-24g", 3, 1)
    );
    assert_eq!((gpu.peak_memory_mib, gpu.memory_hosts), (Some(9_500), 1));
    let row = &gpu.benchmarks[0];
    assert_eq!(
        (row.benchmark.as_str(), row.hosts, row.value_micro),
        ("gsm8k", 3, 780_000)
    );
    assert_eq!((row.tokens_per_second, row.speed_hosts), (Some(25.0), 2));
    assert_eq!(row.gap_milli, 780);
    // An error metric: the worse value is the larger one.
    let wer = &f.models[0].hardware[1].benchmarks[1];
    assert!(wer.lower_is_better && wer.tokens_per_second.is_none());
    assert_eq!(
        (wer.value_micro, wer.worst_micro, wer.best_micro),
        (80_000, 80_000, 50_000)
    );
}

#[test]
fn a_reader_must_refuse_an_example_with_one_more_field() {
    let mut v: serde_json::Value = serde_json::from_slice(EXAMPLE).unwrap();
    v["models"][0]["hardware"][0]["benchmarks"][0]["first_token_ms"] = 120.into();
    let err = HardwareFile::parse(&serde_json::to_vec(&v).unwrap()).unwrap_err();
    assert_eq!(err, "bad_hardware_file");
}
