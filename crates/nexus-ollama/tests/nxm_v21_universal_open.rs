// =============================================================================
// File: crates/nexus-ollama/tests/nxm_v21_universal_open.rs
// Purpose: Regression test (2026-12-08, found by the PC pass on a 671B linked composite): `.nxm` v2.1 composites
//          write only legacy SEG 0 and leave segments 1-7 as offset 0 / length 0. The unified loader
//          (`UniversalContainer::open`, used by `nexus-ollama inspect`) and the in-memory parser
//          (`NxmV2Container::from_page_aligned_bytes`) refused them with "Invalid or unaligned .nxm v2 segment #1
//          bounds". (0, 0) now means "absent"; every other bad extent is still refused.
// Inputs/Outputs: temp files only.
// Security controls: the negative cases prove the bounds checks still fail closed (CWE-125, CWE-20).
// Dependencies: nexus_ollama only.
// =============================================================================

use nexus_ollama::composite_v21::{
    create_composite, ComponentAddInput, ComponentSource, ComponentStore,
};
use nexus_ollama::safetensors_nx::NxmV2Container;
use nexus_ollama::universal::UniversalContainer;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_v21_uopen_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Builds a one-component packed composite and returns its path.
fn composite(tag: &str) -> PathBuf {
    let root = temp_dir(tag);
    let store = ComponentStore::open(root.join("store")).unwrap();
    let blob = root.join("w.bin");
    fs::write(&blob, vec![0x5au8; 10_000]).unwrap();
    let out = root.join("m.nxm");
    create_composite(
        &out,
        "01234567-89ab-4cde-8f01-23456789abcd",
        vec![ComponentAddInput {
            id: "backbone".into(),
            name: "Backbone".into(),
            role: "backbone".into(),
            format: "raw".into(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(blob),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    out
}

fn set_segment(bytes: &mut [u8], i: usize, off: u64, len: u64) {
    let base = 48 + i * 16;
    bytes[base..base + 8].copy_from_slice(&off.to_le_bytes());
    bytes[base + 8..base + 16].copy_from_slice(&len.to_le_bytes());
}

#[test]
fn v21_composite_with_absent_legacy_segments_opens() {
    let p = composite("ok");
    let bytes = fs::read(&p).unwrap();
    // The writer's layout this test protects: SEG 0 present, SEG 1-7 written as (0, 0).
    for i in 1..8 {
        let base = 48 + i * 16;
        assert!(
            bytes[base..base + 16].iter().all(|b| *b == 0),
            "segment {i} not (0,0)"
        );
    }
    match UniversalContainer::open(&p).expect("unified loader opens a v2.1 composite") {
        UniversalContainer::NxmV2(n) => {
            assert!(n.seg0_superblock_json.contains("2.1-composite"));
            assert_eq!(n.segment_extents[1].1, 0);
        }
        _ => panic!("expected .nxm v2"),
    }
    let c = NxmV2Container::from_page_aligned_bytes(&bytes).expect("in-memory parser opens it");
    assert!(c.seg0_superblock_json.contains("2.1-composite"));
}

#[test]
fn bad_extents_are_still_refused() {
    let p = composite("bad");
    let good = fs::read(&p).unwrap();
    let len = good.len() as u64;
    // (offset 0, non-zero length) overlaps Page 0; unaligned; past the end of the file.
    for (off, l) in [
        (0u64, 16u64),
        (4097, 0),
        (4097, 16),
        (len, 4096),
        (u64::MAX - 1, 8),
    ] {
        let mut b = good.clone();
        set_segment(&mut b, 1, off, l);
        let q = p.with_extension(format!("bad{off}-{l}.nxm"));
        fs::write(&q, &b).unwrap();
        assert!(
            UniversalContainer::open(&q).is_err(),
            "loader accepted ({off}, {l})"
        );
        assert!(
            NxmV2Container::from_page_aligned_bytes(&b).is_err(),
            "parser accepted ({off}, {l})"
        );
    }
}
