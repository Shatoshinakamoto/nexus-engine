// =============================================================================
// File: crates/nexus-ollama/tests/nxm_con02_con03_integration.rs
// Security: NIST SP 800-53 SI-7, SC-28; CWE-400, CWE-789, CWE-59.
// Purpose: Bounded inspection and crash safety of `.nxm` v2.1 composites
//          (`UNX-CON-02`, `UNX-CON-03`; page 05 sections 6.5, 9):
//          - Inspection reads page 0 and the directory only, within the fixed
//            memory bound PAGE_SIZE + 2 locator slots + MAX_DIRECTORY_BYTES
//            (blob ranges are read on demand, bounded per chunk): zeroing every
//            packed blob byte on disk leaves `open_composite` working and
//            `verify_composite` failing, and a locator that demands a
//            directory larger than `MAX_DIRECTORY_BYTES` is refused before
//            allocation (CWE-789).
//          - Crash injection at every commit step of the append protocol —
//            corrupted stale slot, corrupted active slot, torn page 0,
//            mid-directory truncation, trailing dead bytes — leaves the file
//            readable at the previous generation or refused with a clear
//            error, never silently wrong. Repair state lives outside the file:
//            the component store records the highest generation and root it
//            has seen per file identifier.
// =============================================================================

use nexus_ollama::composite_v21::{
    add_component, create_composite, open_composite, verify_composite, ComponentAddInput,
    ComponentLicense, ComponentSource, ComponentStore, ExtensionLocatorSlot, VerifyOptions,
    MAX_DIRECTORY_BYTES, PAGE_SIZE, SLOT_A_OFFSET, SLOT_BYTE_LEN, SLOT_B_OFFSET,
};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const PAGE: usize = PAGE_SIZE as usize;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus_v21_con02_con03_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Read page 0, mutate it, write it back.
fn with_page0(path: &Path, f: impl FnOnce(&mut [u8; PAGE])) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut page0 = [0u8; PAGE];
    file.read_exact(&mut page0).unwrap();
    f(&mut page0);
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&page0).unwrap();
    file.sync_all().unwrap();
}

fn decode_slot(page0: &[u8; PAGE], off: usize, file_len: u64) -> ExtensionLocatorSlot {
    let slot_bytes: [u8; SLOT_BYTE_LEN] = page0[off..off + SLOT_BYTE_LEN].try_into().unwrap();
    ExtensionLocatorSlot::decode(&slot_bytes, file_len)
        .unwrap()
        .unwrap()
}

/// A two-generation unsigned composite: gen 1 packs one component, gen 2 adds
/// a second packed component (new directory appended, active slot flipped to B).
fn build_two_generation_composite(tag: &str) -> (PathBuf, PathBuf) {
    let root = temp_test_dir(tag);
    let store_dir = root.join("store");
    let mut store = ComponentStore::open(&store_dir).unwrap();

    let blob_a = root.join("component_a.bin");
    fs::write(&blob_a, vec![0x42u8; 8192]).unwrap();
    let blob_b = root.join("component_b.bin");
    fs::write(&blob_b, vec![0x24u8; 3 * 1024 * 1024]).unwrap();

    let out_nxm = root.join("bundle.nxm");
    let uuid = "01234567-89ab-4cde-8f01-23456789abcd";

    create_composite(
        &out_nxm,
        uuid,
        vec![ComponentAddInput {
            id: "component_a".to_string(),
            name: "Component A".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: Some(ComponentLicense {
                component_id: "component_a".to_string(),
                spdx_or_family: "Apache-2.0".to_string(),
                flags: vec![],
            }),
            source: ComponentSource::PackedFile(blob_a.clone()),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();

    add_component(
        &out_nxm,
        ComponentAddInput {
            id: "component_b".to_string(),
            name: "Component B".to_string(),
            role: "mm-projector".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: Some(ComponentLicense {
                component_id: "component_b".to_string(),
                spdx_or_family: "CC-BY-NC-4.0".to_string(),
                flags: vec![],
            }),
            source: ComponentSource::PackedFile(blob_b.clone()),
        },
        None,
        &store,
        None,
    )
    .unwrap();

    (out_nxm, store_dir)
}

fn packed_blob_extent(opened: &nexus_ollama::composite_v21::OpenedComposite) -> (u64, u64) {
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.storage_mode == "packed")
        .expect("the composite packs one blob");
    (
        loc.offset.as_deref().unwrap().parse().unwrap(),
        loc.byte_len.as_deref().unwrap().parse().unwrap(),
    )
}

// ----------------------------------------------------------------------------
// `UNX-CON-02`: streaming reader — page 0 and directory only, ranged reads,
// a fixed memory bound.
// ----------------------------------------------------------------------------

#[test]
fn inspection_reads_page0_and_directory_only_within_a_fixed_bound() {
    let (path, store_dir) = build_two_generation_composite("inspect");
    let store = ComponentStore::open(&store_dir).unwrap();

    let opened = open_composite(&path).unwrap();
    assert_eq!(opened.locator.generation, 2);
    assert_eq!(opened.directory.identity.components.len(), 2);

    // 1. Destroy every packed blob byte on disk (metadata is untouched):
    //    inspection must still succeed — it never reads blob bytes — while
    //    full verification must fail on the digest.
    let (off, len) = packed_blob_extent(&opened);
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        f.write_all(&vec![0u8; len as usize]).unwrap();
        f.sync_all().unwrap();
    }
    let after_corruption = open_composite(&path).unwrap();
    assert_eq!(after_corruption.locator.generation, 2);
    assert_eq!(after_corruption.directory.identity.components.len(), 2);
    let report = verify_composite(
        &path,
        &store,
        &VerifyOptions {
            verify_all_blobs: true,
            trusted_pubkeys_hex: None,
            require_signature: false,
            allow_explicit_rollback: false,
        },
    )
    .unwrap();
    assert!(
        !report.valid,
        "verification must fail once the blob bytes are destroyed"
    );

    // 2. A locator that demands a directory larger than MAX_DIRECTORY_BYTES is
    //    refused before the buffer is allocated (CWE-789). The forged slot A
    //    must be the only usable slot, so slot B is zeroed.
    let file_len = fs::metadata(&path).unwrap().len();
    let forged_len = MAX_DIRECTORY_BYTES + PAGE_SIZE;
    with_page0(&path, |page0| {
        let mut slot = decode_slot(page0, SLOT_A_OFFSET, file_len);
        slot.directory_len = forged_len;
        let encoded = slot.encode();
        page0[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_BYTE_LEN].copy_from_slice(&encoded);
        page0[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_BYTE_LEN].fill(0);
    });
    let err = open_composite(&path).unwrap_err();
    assert!(
        err.to_string().contains("directory"),
        "the refusal must name the directory: {err}"
    );
}

// ----------------------------------------------------------------------------
// `UNX-CON-03`: writer — atomic create, append commit protocol, crash-safe
// page 0.
// ----------------------------------------------------------------------------

#[test]
fn crash_injection_at_every_commit_step_leaves_readable_or_refused_files() {
    let (path, store_dir) = build_two_generation_composite("crash");
    let store = ComponentStore::open(&store_dir).unwrap();
    let file_len = fs::metadata(&path).unwrap().len();
    let file_len_now = || fs::metadata(&path).unwrap().len();

    let opts = VerifyOptions {
        verify_all_blobs: true,
        trusted_pubkeys_hex: None,
        require_signature: false,
        allow_explicit_rollback: false,
    };

    // Baseline: gen 2 on slot B, two components, fully valid.
    let opened = open_composite(&path).unwrap();
    assert_eq!(opened.active_slot, "B");
    assert_eq!(opened.locator.generation, 2);
    assert_eq!(opened.directory.identity.components.len(), 2);
    assert!(verify_composite(&path, &store, &opts).unwrap().valid);

    // Crash step 1: the stale slot (A) is corrupted mid-write. The active
    // generation must stay readable.
    let copy = temp_test_dir("crash1").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    with_page0(&copy, |page0| {
        page0[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_BYTE_LEN].fill(0);
    });
    let opened = open_composite(&copy).unwrap();
    assert_eq!(opened.active_slot, "B");
    assert_eq!(opened.locator.generation, 2);
    assert_eq!(opened.directory.identity.components.len(), 2);
    assert!(verify_composite(&copy, &store, &opts).unwrap().valid);

    // Crash step 2: the ACTIVE slot (B) is corrupted mid-write — the crash the
    // ping-pong exists for. The previous generation (slot A, gen 1) must be
    // readable with its own components; the half-committed generation is lost,
    // not served.
    let copy = temp_test_dir("crash2").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    with_page0(&copy, |page0| {
        page0[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_BYTE_LEN].fill(0xff); // torn, not empty
    });
    let opened = open_composite(&copy).unwrap();
    assert_eq!(opened.active_slot, "A");
    assert_eq!(opened.locator.generation, 1);
    assert_eq!(opened.directory.identity.components.len(), 1);
    let rollback_opts = VerifyOptions {
        allow_explicit_rollback: true,
        ..opts.clone()
    };
    assert!(
        verify_composite(&copy, &store, &rollback_opts)
            .unwrap()
            .valid
    );

    // Crash step 3: a torn write of the whole of page 0 — both slots zeroed.
    // The reader must refuse (SEG 0 declares 2.1-composite: "extension lost",
    // UNX-SR-07). Nothing is silently served; repair state lives in the store.
    let copy = temp_test_dir("crash3").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    with_page0(&copy, |page0| {
        page0[SLOT_A_OFFSET..SLOT_A_OFFSET + SLOT_BYTE_LEN].fill(0);
        page0[SLOT_B_OFFSET..SLOT_B_OFFSET + SLOT_BYTE_LEN].fill(0);
    });
    let err = open_composite(&copy).unwrap_err();
    assert!(
        err.to_string().contains("extension lost") || err.to_string().contains("locator"),
        "a torn page 0 must be refused with a clear error: {err}"
    );

    // Crash step 3b: page 0 truncated below PAGE_SIZE (torn header write).
    let copy = temp_test_dir("crash3b").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    let truncated: Vec<u8> = fs::read(&path).unwrap().into_iter().take(4000).collect();
    fs::write(&copy, &truncated).unwrap();
    assert!(open_composite(&copy).is_err());

    // Crash step 4: the new directory is half-written when the process dies
    // (truncate mid-directory). Slot B now points past the end of the file, so
    // it must decode to an error and slot A (gen 1) must stay readable.
    let copy = temp_test_dir("crash4").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    let mid_dir = {
        let f = fs::File::open(&path).unwrap();
        let mut page0 = [0u8; PAGE];
        (&f).read_exact(&mut page0).unwrap();
        decode_slot(&page0, SLOT_B_OFFSET, f.metadata().unwrap().len()).directory_offset + 512
        // half of a small directory, page-aligned read cut short
    };
    let cut: Vec<u8> = fs::read(&path)
        .unwrap()
        .into_iter()
        .take(mid_dir as usize)
        .collect();
    fs::write(&copy, &cut).unwrap();
    let opened = open_composite(&copy).unwrap();
    assert_eq!(opened.active_slot, "A");
    assert_eq!(opened.locator.generation, 1);
    assert_eq!(opened.directory.identity.components.len(), 1);
    assert!(
        verify_composite(&copy, &store, &rollback_opts)
            .unwrap()
            .valid
    );

    // Crash step 5: dead bytes appended after the last fsync but before the
    // slot flip (crash between payload sync and Page 0 update). The reader
    // trusts the slot's logical extent and ignores trailing bytes.
    let copy = temp_test_dir("crash5").join("c.nxm");
    fs::copy(&path, &copy).unwrap();
    {
        let mut f = OpenOptions::new().append(true).open(&copy).unwrap();
        f.write_all(&vec![0xdeu8; 1024 * 1024]).unwrap();
        f.sync_all().unwrap();
    }
    assert!(fs::metadata(&copy).unwrap().len() > file_len);
    let _ = file_len_now;
    let opened = open_composite(&copy).unwrap();
    assert_eq!(opened.active_slot, "B");
    assert_eq!(opened.locator.generation, 2);
    assert_eq!(opened.directory.identity.components.len(), 2);
    assert!(verify_composite(&copy, &store, &opts).unwrap().valid);
}
