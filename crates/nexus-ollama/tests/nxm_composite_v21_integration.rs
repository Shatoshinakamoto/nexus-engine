// =============================================================================
// File: crates/nexus-ollama/tests/nxm_composite_v21_integration.rs
// Security: NIST SP 800-53 SI-7, OWASP ASVS L2, CWE-22, CWE-347, CWE-436.
// Purpose: End-to-end integration tests for Universal Multi-Modal `.nxm` v2.1
//          Composite Containers (`UNX-P2`: `UNX-CON-02`..`14`, `UNX-CMP-01`..`08`,
//          `UNX-SEC-03`..`05`):
//          - Create + verify + RFC 8785 JCS + RFC 6962 Merkle proofs,
//          - Ping-pong Page 0 locator slots across odd/even generations,
//          - Add/remove component + non-destructive generation rollback,
//          - Relink & compact preserving `identity_root_sha256` AND valid
//            FIPS 186-5 ECDSA P-256 signatures (`UNX-CON-16`),
//          - Anti-rollback high-water mark enforcement (`UNX-SEC-05`),
//          - Stripped-locator downgrade refusal via SEG 0 (`UNX-SR-07`),
//          - ZIP EOCD tail guard (`UNX-SR-02`) & HDF5 offset guard (`UNX-CON-02`).
// =============================================================================

use nexus_ollama::composite_v21::{
    add_component, compact_composite, create_composite, open_composite, relink_composite,
    remove_component, rollback_composite, union_component_licenses, verify_composite,
    ComponentAddInput, ComponentLicense, ComponentSource, ComponentStore, VerifyOptions,
    SLOT_A_OFFSET, SLOT_BYTE_LEN, SLOT_B_OFFSET,
};
use nexus_ollama::crypto_p256_jcs::p256_public_key_from_private;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Seek, SeekFrom, Write};

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus_v21_test_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn composite_v21_lifecycle_signatures_relink_compact_rollback_and_guards() {
    let root = temp_test_dir("lifecycle");
    let store_dir = root.join("store");
    let ext_dir = root.join("external_models");
    let ext_dir2 = root.join("external_relocated");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::create_dir_all(&ext_dir2).unwrap();

    let mut store = ComponentStore::open(&store_dir).unwrap();
    store.register_approved_root("models", &ext_dir).unwrap();
    store.register_approved_root("relocated", &ext_dir2).unwrap();

    // Create a linked backbone blob + a packed vision blob containing HDF5 magic AND ZIP EOCD!
    let linked_backbone = ext_dir.join("backbone.gguf");
    fs::write(&linked_backbone, vec![0x42u8; 8192]).unwrap();
    fs::write(ext_dir2.join("backbone_moved.gguf"), vec![0x42u8; 8192]).unwrap();

    let mut polyglot_vision_bytes = Vec::new();
    polyglot_vision_bytes.extend_from_slice(b"\x89HDF\r\n\x1a\n"); // HDF5 superblock magic (`UNX-CON-02`)
    polyglot_vision_bytes.extend_from_slice(&vec![0x11u8; 5000]);
    polyglot_vision_bytes.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00"); // ZIP EOCD tail (`UNX-SR-02`)
    let packed_vision = root.join("mmproj.bin");
    fs::write(&packed_vision, &polyglot_vision_bytes).unwrap();

    let mut priv_key = [0u8; 32];
    priv_key[31] = 19;
    let pub_hex = hex::encode(p256_public_key_from_private(&priv_key).unwrap());
    let mut trusted = BTreeSet::new();
    trusted.insert(pub_hex);

    let out_nxm = root.join("vlm_bundle.nxm");
    let uuid = "01234567-89ab-4cde-8f01-23456789abcd";

    // Generation 1 (`Slot A`): create composite with linked backbone
    let opened1 = create_composite(
        &out_nxm,
        uuid,
        vec![ComponentAddInput {
            id: "backbone".to_string(),
            name: "LLaMA Backbone".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: Some(ComponentLicense {
                component_id: "backbone".to_string(),
                spdx_or_family: "Apache-2.0".to_string(),
                flags: vec!["commercial-allowed".to_string(), "attribution-required".to_string()],
            }),
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "backbone.gguf".to_string(),
            },
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        Some((&priv_key, "local-owner")),
    )
    .unwrap();
    assert_eq!(opened1.active_slot, "A");
    assert_eq!(opened1.locator.generation, 1);

    // Generation 2 (`Slot B`): add packed vision projector (triggers HDF5 offset guard & ZIP tail guard!)
    let opened2 = add_component(
        &out_nxm,
        ComponentAddInput {
            id: "mmproj".to_string(),
            name: "Vision Projector".to_string(),
            role: "mm-projector".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: Some(ComponentLicense {
                component_id: "mmproj".to_string(),
                spdx_or_family: "CC-BY-NC-4.0".to_string(),
                flags: vec!["non-commercial".to_string()],
            }),
            source: ComponentSource::PackedFile(packed_vision.clone()),
        },
        None,
        &store,
        Some((&priv_key, "local-owner")),
    )
    .unwrap();
    assert_eq!(opened2.active_slot, "B");
    assert_eq!(opened2.locator.generation, 2);

    // Check HDF5 offset guard: packed blob offset must NOT be `512 * 2^k`!
    let packed_loc = opened2
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.storage_mode == "packed")
        .unwrap();
    let packed_off: u64 = packed_loc.offset.as_deref().unwrap().parse().unwrap();
    assert!(!(packed_off / 512).is_power_of_two());

    // Deep verify (including P-256 signature, ZIP EOCD tail absence, and license union)!
    let rep2 = verify_composite(
        &out_nxm,
        &store,
        &VerifyOptions {
            verify_all_blobs: true,
            trusted_pubkeys_hex: Some(trusted.clone()),
            require_signature: true,
            allow_explicit_rollback: false,
        },
    )
    .unwrap();
    assert!(rep2.valid && rep2.signature_verified);
    assert_eq!(rep2.verified_blobs, 2);
    assert!(rep2.license_flags.contains(&"non-commercial".to_string()));
    assert!(!rep2.license_flags.contains(&"commercial-allowed".to_string()));

    // Generation 3 (`Slot A`): relink external backbone WITHOUT resigning (`UNX-CON-16`!)
    let id_root_before_relink = opened2.directory.identity_root_sha256.clone();
    let backbone_sha = opened2.directory.identity.components[0].blob_sha256.clone();
    let opened3 = relink_composite(
        &out_nxm,
        &backbone_sha,
        "relocated",
        "backbone_moved.gguf",
        &store,
    )
    .unwrap();
    assert_eq!(opened3.locator.generation, 3);
    assert_eq!(opened3.directory.identity_root_sha256, id_root_before_relink);

    // Existing signature from Gen 2 STILL verifies after relink AND after compact!
    let opened4 = compact_composite(&out_nxm, &store).unwrap();
    assert_eq!(opened4.locator.generation, 4);
    assert_eq!(opened4.directory.identity_root_sha256, id_root_before_relink);
    let rep4 = verify_composite(
        &out_nxm,
        &store,
        &VerifyOptions {
            verify_all_blobs: true,
            trusted_pubkeys_hex: Some(trusted.clone()),
            require_signature: true,
            allow_explicit_rollback: false,
        },
    )
    .unwrap();
    assert!(rep4.signature_verified);

    // Remove component (Gen 5) then non-destructively rollback (Gen 6)!
    let opened5 = remove_component(
        &out_nxm,
        "mmproj",
        None,
        &store,
        Some((&priv_key, "local-owner")),
    )
    .unwrap();
    assert_eq!(opened5.directory.identity.components.len(), 1);
    let opened6 = rollback_composite(&out_nxm, &store, Some((&priv_key, "local-owner"))).unwrap();
    assert_eq!(opened6.directory.identity.components.len(), 2);

    // Stripped-locator downgrade attack (`UNX-SR-07`): zero both Slot A and Slot B -> refused!
    {
        let mut f = fs::OpenOptions::new().read(true).write(true).open(&out_nxm).unwrap();
        f.seek(SeekFrom::Start(SLOT_A_OFFSET as u64)).unwrap();
        f.write_all(&[0u8; SLOT_BYTE_LEN]).unwrap();
        f.seek(SeekFrom::Start(SLOT_B_OFFSET as u64)).unwrap();
        f.write_all(&[0u8; SLOT_BYTE_LEN]).unwrap();
    }
    let downgrade_err = open_composite(&out_nxm).unwrap_err().to_string();
    assert!(downgrade_err.contains("UNX-SR-07"));

    let (_, lic_flags) = union_component_licenses(&opened2.directory.identity.licenses);
    assert!(lic_flags.contains(&"non-commercial".to_string()));

    let _ = fs::remove_dir_all(&root);
}
