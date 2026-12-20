// =============================================================================
// File: crates/nexus-ollama/tests/golden_container_corpus.rs
// Purpose: Golden container corpus test (`UNX-CON-15`) enforcing byte-level
//          backward-compatibility invariants (`UNX-INV-01`, `UNX-INV-02`,
//          `UNX-INV-08`) for `.nexus` v1, `.nxm` v2, and `SafeTensors-NX`
//          before and across any future container or loader change.
// Inputs:  `registry/unx-golden-containers.json` (pinned byte lengths, header
//          fields, segment offsets, and full-file SHA-256 digests).
// Outputs: Fails CI immediately if any byte of the emitted containers or
//          reader round-trips diverges from the pinned golden expectations.
// Trust boundary: Deterministic synthetic fixtures compiled in a private temp
//          directory; no untrusted network or external filesystem inputs.
// Security controls:
//   - NIST SP 800-53 SI-7 (Software & Information Integrity): verifies exact
//     FIPS 180-4 SHA-256 digests over headers, manifests, and full container
//     images (`CWE-345`, `UNX-SR-06`).
//   - NIST SP 800-53 SA-11 (Developer Testing): locks container wire layout
//     against silent compatibility regressions (`UNX-INV-01`, `UNX-INV-02`).
// Dependencies: `nexus_ollama`, `serde`, `serde_json`, `sha2`, `hex`.
// =============================================================================

use nexus_ollama::{
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_transformer_gguf, compile_auto,
    is_safetensors_nx_page_aligned, write_safetensors_nx_page_aligned, CompileOptions, NexusFile,
    NexusHeader, NxmV2Container, QuantPolicy, SafetensorsModel, SafetensorsNxEntry, NEXUS_MAGIC,
    NXM_V2_MAGIC, SAFETENSORS_NX_PAGE_ALIGNMENT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoldenNexusEntry {
    id: String,
    source_filename: String,
    quant_policy: String,
    total_bytes: usize,
    flags: u16,
    alignment: u16,
    manifest_offset: u32,
    manifest_len: u32,
    payload_offset: u32,
    payload_len: u64,
    manifest_sha256: String,
    file_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoldenNxmV2Segment {
    index: usize,
    offset: u64,
    length: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoldenNxmV2Entry {
    id: String,
    total_bytes: usize,
    encrypted_segments_mask: u8,
    global_merkle_root_hex: String,
    segments: Vec<GoldenNxmV2Segment>,
    file_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoldenSafetensorsNxEntry {
    id: String,
    total_bytes: usize,
    header_json_len: u64,
    file_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GoldenContainerCorpus {
    schema_version: u32,
    task_id: String,
    invariants: Vec<String>,
    nexus_v1: Vec<GoldenNexusEntry>,
    nxm_v2: Vec<GoldenNxmV2Entry>,
    safetensors_nx: Vec<GoldenSafetensorsNxEntry>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn build_actual_corpus(work_dir: &Path) -> GoldenContainerCorpus {
    let opts = CompileOptions {
        policy: QuantPolicy::TernaryHybrid,
        group_size: 64,
        verify_digest: false,
    };

    let sources: Vec<(&str, &str, PathBuf)> = vec![
        (
            "golden-nexus-v1-dense-transformer",
            "golden_dense.gguf",
            build_synthetic_transformer_gguf(&work_dir.join("golden_dense.gguf"))
                .expect("synth dense gguf"),
        ),
        (
            "golden-nexus-v1-sparse-moe",
            "golden_moe",
            build_synthetic_moe_safetensors(&work_dir.join("golden_moe"))
                .expect("synth moe safetensors"),
        ),
        (
            "golden-nexus-v1-mamba-ssm",
            "golden_mamba",
            build_synthetic_mamba_safetensors(&work_dir.join("golden_mamba"))
                .expect("synth mamba safetensors"),
        ),
        (
            "golden-nexus-v1-hybrid-attn-ssm",
            "golden_hybrid",
            build_synthetic_hybrid_safetensors(&work_dir.join("golden_hybrid"))
                .expect("synth hybrid safetensors"),
        ),
    ];

    let mut nexus_v1 = Vec::with_capacity(sources.len());
    for (id, src_name, src_path) in sources {
        let out_path = work_dir.join(format!("{id}.nexus"));
        compile_auto(
            src_path.to_str().expect("utf-8 path"),
            None,
            &out_path,
            &opts,
        )
        .expect("compile_auto golden .nexus v1");

        let raw = fs::read(&out_path).expect("read compiled .nexus");
        assert_eq!(&raw[0..8], &NEXUS_MAGIC, "UNX-INV-01 magic");
        let header = NexusHeader::from_bytes(&raw[0..64]).expect("parse NexusHeader");

        // Verify reader opens cleanly and tensor slices match declared payload bounds.
        let opened = NexusFile::open(&out_path).expect("NexusFile::open golden v1");
        assert_eq!(opened.header(), &header);
        for td in &opened.manifest().tensors {
            let slice = opened.tensor_bytes(td).expect("tensor slice in bounds");
            assert_eq!(slice.len() as u64, td.byte_len);
        }

        nexus_v1.push(GoldenNexusEntry {
            id: id.to_string(),
            source_filename: src_name.to_string(),
            quant_policy: opts.policy.to_string(),
            total_bytes: raw.len(),
            flags: header.flags,
            alignment: header.alignment,
            manifest_offset: header.manifest_offset,
            manifest_len: header.manifest_len,
            payload_offset: header.payload_offset,
            payload_len: header.payload_len,
            manifest_sha256: hex::encode(header.manifest_sha256),
            file_sha256: sha256_hex(&raw),
        });
    }

    // Deterministic SafeTensors-NX polyglot container (`UNX-INV-08`).
    let st_entries = vec![
        SafetensorsNxEntry {
            name: "layers.0.mlp.gate_proj.weight".to_string(),
            dtype: "F32".to_string(),
            shape: vec![4, 4],
            data: (0u8..64u8).collect(),
        },
        SafetensorsNxEntry {
            name: "layers.0.input_layernorm.weight".to_string(),
            dtype: "F32".to_string(),
            shape: vec![4],
            data: vec![0, 0, 128, 63, 0, 0, 128, 63, 0, 0, 128, 63, 0, 0, 128, 63],
        },
    ];
    let mut st_meta = BTreeMap::new();
    st_meta.insert("architecture".to_string(), "golden-transformer".to_string());
    let st_nx_bytes =
        write_safetensors_nx_page_aligned(&st_entries, &st_meta).expect("write SafeTensors-NX");
    assert!(
        is_safetensors_nx_page_aligned(&st_nx_bytes).expect("check page alignment"),
        "SafeTensors-NX header+8 must be 4096-byte page aligned"
    );
    let st_nx_path = work_dir.join("golden_polyglot.safetensors");
    fs::write(&st_nx_path, &st_nx_bytes).expect("write SafeTensors-NX file");
    let polyglot_opened =
        SafetensorsModel::open(&st_nx_path).expect("UNX-INV-08 polyglot SafetensorsModel::open");
    // The writer fills the gap before each later tensor with a zero `U8` tensor named `__nx_pad_<n>__`
    // so every real tensor starts on a 4096-byte page (FM-V fix 2026-12-07); only the real ones count here.
    let mut real: Vec<&str> = polyglot_opened
        .tensors
        .iter()
        .map(|t| t.name.as_str())
        .filter(|n| !n.starts_with("__nx_pad_"))
        .collect();
    real.sort_unstable();
    assert_eq!(
        real,
        [
            "layers.0.input_layernorm.weight",
            "layers.0.mlp.gate_proj.weight"
        ]
    );
    let header_json_len = u64::from_le_bytes(st_nx_bytes[0..8].try_into().unwrap());
    let safetensors_nx = vec![GoldenSafetensorsNxEntry {
        id: "golden-safetensors-nx-polyglot-v1".to_string(),
        total_bytes: st_nx_bytes.len(),
        header_json_len,
        file_sha256: sha256_hex(&st_nx_bytes),
    }];

    // Deterministic 8-segment `.nxm` v2 container (`UNX-INV-02`).
    let merkle_root: [u8; 32] = Sha256::digest(&st_nx_bytes).into();
    let nxm = NxmV2Container {
        seg0_superblock_json:
            r#"{"format":"nxm-v2","family":"golden-transformer","num_layers":2,"vocab_size":64,"hidden_size":32}"#
                .to_string(),
        seg1_execution_dag_json:
            r#"{"profiles":["native_nexus","sliced_execution"],"version":2}"#.to_string(),
        seg2_tiled_weights: st_nx_bytes.clone(),
        seg3_ssm_state_templates: vec![0x11; 64],
        seg4_spatial_engram_index: vec![0x22; 128],
        seg5_verifier_grammar_contracts: br#"{"safeguard_preset":"balanced"}"#.to_vec(),
        seg6_multimodal_codecs: Vec::new(),
        seg7_cow_episodic_adapter_ring: vec![0x77; 32],
        encrypted_segments_mask: 0,
        global_merkle_root: merkle_root,
    };
    let nxm_bytes = nxm.to_page_aligned_bytes().expect("serialize .nxm v2");
    assert_eq!(&nxm_bytes[0..8], &NXM_V2_MAGIC, "UNX-INV-02 magic");
    assert_eq!(nxm_bytes.len() % SAFETENSORS_NX_PAGE_ALIGNMENT, 0);
    let roundtrip =
        NxmV2Container::from_page_aligned_bytes(&nxm_bytes).expect("parse .nxm v2 golden");
    assert_eq!(
        roundtrip, nxm,
        "UNX-INV-02 all 8 segments round-trip byte-for-byte"
    );

    let seg_slices: [&[u8]; 8] = [
        nxm.seg0_superblock_json.as_bytes(),
        nxm.seg1_execution_dag_json.as_bytes(),
        &nxm.seg2_tiled_weights,
        &nxm.seg3_ssm_state_templates,
        &nxm.seg4_spatial_engram_index,
        &nxm.seg5_verifier_grammar_contracts,
        &nxm.seg6_multimodal_codecs,
        &nxm.seg7_cow_episodic_adapter_ring,
    ];
    let mut segments = Vec::with_capacity(8);
    for (i, seg_data) in seg_slices.iter().enumerate() {
        let base = 48 + i * 16;
        let off = u64::from_le_bytes(nxm_bytes[base..base + 8].try_into().unwrap());
        let len = u64::from_le_bytes(nxm_bytes[base + 8..base + 16].try_into().unwrap());
        assert_eq!(len as usize, seg_data.len());
        segments.push(GoldenNxmV2Segment {
            index: i,
            offset: off,
            length: len,
            sha256: sha256_hex(seg_data),
        });
    }

    let nxm_v2 = vec![GoldenNxmV2Entry {
        id: "golden-nxm-v2-8-segment".to_string(),
        total_bytes: nxm_bytes.len(),
        encrypted_segments_mask: nxm.encrypted_segments_mask,
        global_merkle_root_hex: hex::encode(nxm.global_merkle_root),
        segments,
        file_sha256: sha256_hex(&nxm_bytes),
    }];

    GoldenContainerCorpus {
        schema_version: 1,
        task_id: "UNX-CON-15".to_string(),
        invariants: vec![
            "UNX-INV-01".to_string(),
            "UNX-INV-02".to_string(),
            "UNX-INV-08".to_string(),
        ],
        nexus_v1,
        nxm_v2,
        safetensors_nx,
    }
}

#[test]
fn golden_container_corpus_matches_byte_for_byte() {
    let work_dir = std::env::temp_dir().join(format!("nexus_golden_corpus_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("create temp work_dir");

    let actual = build_actual_corpus(&work_dir);
    let _ = fs::remove_dir_all(&work_dir);

    let golden_path = repo_root()
        .join("registry")
        .join("unx-golden-containers.json");

    if std::env::var_os("NEXUS_WRITE_GOLDEN_CORPUS").is_some() {
        let json = serde_json::to_string_pretty(&actual).expect("serialize golden corpus");
        fs::write(&golden_path, format!("{json}\n")).expect("write golden corpus");
    }

    let expected_raw = fs::read_to_string(&golden_path)
        .expect("registry/unx-golden-containers.json must exist (UNX-CON-15)");
    let expected: GoldenContainerCorpus =
        serde_json::from_str(&expected_raw).expect("parse unx-golden-containers.json");

    assert_eq!(
        actual, expected,
        "Golden container byte-level expectations diverged from registry/unx-golden-containers.json (UNX-CON-15)"
    );
}
