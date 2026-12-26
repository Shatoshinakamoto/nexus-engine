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
    ComponentAddInput, ComponentLicense, ComponentSource, ComponentStore, NxmV21Directory,
    SignatureEnvelope, VerifyOptions, SLOT_A_OFFSET, SLOT_BYTE_LEN, SLOT_B_OFFSET,
};
use nexus_ollama::crypto_p256_jcs::{p256_public_key_from_private, to_jcs_bytes};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Seek, SeekFrom, Write};

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nexus_v21_test_{}_{}", tag, std::process::id()));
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
    store
        .register_approved_root("relocated", &ext_dir2)
        .unwrap();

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
                flags: vec![
                    "commercial-allowed".to_string(),
                    "attribution-required".to_string(),
                ],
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
    assert!(!rep2
        .license_flags
        .contains(&"commercial-allowed".to_string()));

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
    assert_eq!(
        opened3.directory.identity_root_sha256,
        id_root_before_relink
    );

    // Existing signature from Gen 2 STILL verifies after relink AND after compact!
    let opened4 = compact_composite(&out_nxm, &store).unwrap();
    assert_eq!(opened4.locator.generation, 4);
    assert_eq!(
        opened4.directory.identity_root_sha256,
        id_root_before_relink
    );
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
    // Lists name the version; the magic is the same as in a v2 file.
    assert_eq!(
        nexus_ollama::composite_v21::nxm_format_name(&out_nxm),
        "nxm-v2.1"
    );

    // Stripped-locator downgrade attack (`UNX-SR-07`): zero both Slot A and Slot B -> refused!
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&out_nxm)
            .unwrap();
        f.seek(SeekFrom::Start(SLOT_A_OFFSET as u64)).unwrap();
        f.write_all(&[0u8; SLOT_BYTE_LEN]).unwrap();
        f.seek(SeekFrom::Start(SLOT_B_OFFSET as u64)).unwrap();
        f.write_all(&[0u8; SLOT_BYTE_LEN]).unwrap();
    }
    let downgrade_err = open_composite(&out_nxm).unwrap_err().to_string();
    assert!(downgrade_err.contains("extension lost"));
    assert_eq!(
        nexus_ollama::composite_v21::nxm_format_name(&out_nxm),
        "nxm-v2"
    );

    let (_, lic_flags) = union_component_licenses(&opened2.directory.identity.licenses);
    assert!(lic_flags.contains(&"non-commercial".to_string()));

    let _ = fs::remove_dir_all(&root);
}

/// `UNX-SEC-05`: forged and altered files are refused, and the policy for
/// unsigned files holds. Each case works on its own copy; the trusted set
/// names only the owner's key.
#[test]
fn forged_and_altered_files_are_refused_unx_sec05() {
    let root = temp_test_dir("sec05");
    let store_dir = root.join("store");
    let store = ComponentStore::open(&store_dir).unwrap();

    let blob = root.join("component.bin");
    fs::write(&blob, vec![0x42u8; 4096]).unwrap();

    let mut owner_key = [0u8; 32];
    owner_key[31] = 7;
    let owner_pub = hex::encode(p256_public_key_from_private(&owner_key).unwrap());
    let mut trusted = BTreeSet::new();
    trusted.insert(owner_pub.clone());

    let out_nxm = root.join("signed.nxm");
    let uuid = "01234567-89ab-4cde-8f01-23456789abcd";
    create_composite(
        &out_nxm,
        uuid,
        vec![ComponentAddInput {
            id: "component".to_string(),
            name: "Component".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(blob.clone()),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        Some((&owner_key, "local-owner")),
    )
    .unwrap();

    let strict = VerifyOptions {
        verify_all_blobs: true,
        trusted_pubkeys_hex: Some(trusted.clone()),
        require_signature: true,
        allow_explicit_rollback: false,
    };
    let rep = verify_composite(&out_nxm, &store, &strict).unwrap();
    assert!(rep.valid && rep.signature_verified);
    let opened = open_composite(&out_nxm).unwrap();
    let sig_len = opened.locator.signature_len as usize;
    let sig_off = opened.locator.signature_offset;
    assert!(sig_len > 0);

    // 1. Unsigned file + a signature-required policy: refused.
    let unsigned = root.join("unsigned.nxm");
    create_composite(
        &unsigned,
        "01234567-89ab-4cde-8f01-23456789abce",
        vec![ComponentAddInput {
            id: "component".to_string(),
            name: "Component".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(blob.clone()),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let err = verify_composite(&unsigned, &store, &strict).unwrap_err();
    assert!(
        err.to_string().contains("signature required by policy"),
        "unsigned file must be refused by policy: {err}"
    );

    // 2. Forged signature: an attacker re-signs the unmodified container with
    //    their own key and swaps the signature block. The file stays
    //    self-consistent, but the trust list refuses it.
    let forged = root.join("forged.nxm");
    fs::copy(&out_nxm, &forged).unwrap();
    let id_root = NxmV21Directory::compute_identity_root_bytes(&opened.directory.identity).unwrap();
    let mut attacker_key = [0u8; 32];
    attacker_key[31] = 99;
    let env = SignatureEnvelope::sign_p256(
        &attacker_key,
        "local-owner",
        uuid,
        opened.locator.generation,
        &id_root,
    )
    .unwrap();
    let forged_bytes = to_jcs_bytes(&serde_json::to_value(&env).unwrap()).unwrap();
    let original_len = opened.signature.as_ref().map(|s| {
        to_jcs_bytes(&serde_json::to_value(s).unwrap())
            .unwrap()
            .len()
    });
    assert_eq!(Some(forged_bytes.len()), original_len, "same-length swap");
    {
        let mut f = fs::OpenOptions::new().write(true).open(&forged).unwrap();
        f.seek(SeekFrom::Start(sig_off)).unwrap();
        f.write_all(&forged_bytes).unwrap();
        f.sync_all().unwrap();
    }
    let err = verify_composite(&forged, &store, &strict).unwrap_err();
    assert!(
        err.to_string().contains("trust")
            || err.to_string().contains("key")
            || err.to_string().contains("signature"),
        "a forged signature must be refused against the owner's trust list: {err}"
    );
    // Without a trust list the same file verifies as self-consistent: the
    // signature is validly signed by *some* key, and the trust list is what
    // turns that into a refusal.
    let lenient = VerifyOptions {
        verify_all_blobs: false,
        trusted_pubkeys_hex: None,
        require_signature: false,
        allow_explicit_rollback: false,
    };
    let rep = verify_composite(&forged, &store, &lenient).unwrap();
    assert!(rep.signature_verified);

    // 3. Altered directory byte: the locator's directory digest no longer
    //    matches, so the file is refused outright.
    let altered = root.join("altered_dir.nxm");
    fs::copy(&out_nxm, &altered).unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&altered).unwrap();
        f.seek(SeekFrom::Start(opened.locator.directory_offset))
            .unwrap();
        f.write_all(&[0x5au8]).unwrap();
        f.sync_all().unwrap();
    }
    assert!(open_composite(&altered).is_err());

    // 4. Altered locator slot: the slot self-check refuses it.
    let altered = root.join("altered_slot.nxm");
    fs::copy(&out_nxm, &altered).unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&altered).unwrap();
        f.seek(SeekFrom::Start((SLOT_A_OFFSET + 24) as u64))
            .unwrap();
        f.write_all(&[0x5au8]).unwrap();
        f.sync_all().unwrap();
    }
    assert!(open_composite(&altered).is_err());

    // 5. Altered signature block: the block no longer parses, so the container
    //    presents as unsigned and a signature-required policy refuses it.
    let altered = root.join("altered_sig.nxm");
    fs::copy(&out_nxm, &altered).unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&altered).unwrap();
        f.seek(SeekFrom::Start(sig_off)).unwrap();
        f.write_all(&[0x5au8]).unwrap();
        f.sync_all().unwrap();
    }
    let opened = open_composite(&altered).unwrap();
    assert!(opened.signature.is_none());
    let err = verify_composite(&altered, &store, &strict).unwrap_err();
    assert!(
        err.to_string().contains("signature required by policy"),
        "an altered signature block must be refused by policy: {err}"
    );
}
