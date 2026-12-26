// =============================================================================
// File: crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs
// Security: NIST SP 800-53 SI-7, SC-28; CWE-22, CWE-59, CWE-436.
// Purpose: Component-store deduplication and garbage collection (`UNX-CMP-01`),
//          binding and pipeline contracts (`UNX-CMP-03`), changed linked files
//          with a user acceptance step (`UNX-CMP-05`), pipelines moving
//          between composites as data (`UNX-CMP-08`), and compose operations
//          replace and unpack (`UNX-CMP-02`).
// =============================================================================

use nexus_ollama::composite_v21::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus_v21_cmp_batch_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[allow(clippy::ptr_arg)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn blob_file(root: &PathBuf, name: &str, fill: u8, len: usize) -> PathBuf {
    let p = root.join(name);
    fs::write(&p, vec![fill; len]).unwrap();
    p
}

// ----------------------------------------------------------------------------
// `UNX-CMP-01`: identical bytes are stored once; removal never deletes a
// shared blob.
// ----------------------------------------------------------------------------

#[test]
fn store_deduplicates_and_prune_keeps_shared_blobs() {
    let root = temp_test_dir("cmp01");
    let store = ComponentStore::open(root.join("store")).unwrap();

    let a = blob_file(&root, "a.bin", 0x42, 8192);
    let b = blob_file(&root, "b.bin", 0x42, 8192); // identical bytes, other file
    let c = blob_file(&root, "c.bin", 0x24, 4096);

    let id1 = store.ingest_file(&a, 64 * 1024).unwrap();
    let id2 = store.ingest_file(&b, 64 * 1024).unwrap();
    let id3 = store.ingest_file(&c, 64 * 1024).unwrap();
    assert_eq!(id1.sha256, id2.sha256, "identical bytes deduplicate");
    assert_ne!(id1.sha256, id3.sha256);

    // Exactly two blob files on disk for three ingests.
    let blobs_dir = root.join("store").join("blobs").join("sha256");
    let mut on_disk = 0usize;
    for shard in fs::read_dir(&blobs_dir).unwrap() {
        let shard_path = shard.unwrap().path();
        if !shard_path.is_dir() {
            continue;
        }
        for blob in fs::read_dir(shard_path).unwrap() {
            let name = blob.unwrap().file_name().to_string_lossy().to_string();
            if name.len() == 64 {
                on_disk += 1;
            }
        }
    }
    assert_eq!(
        on_disk, 2,
        "three ingests of two distinct contents store two blobs"
    );

    // Two composites share the blob of `a`; removing the component from
    // composite A must never delete the store blob the other composite uses.
    let comp_a = root.join("comp_a.nxm");
    let comp_b = root.join("comp_b.nxm");
    let uuids = [
        (&comp_a, "01234567-89ab-4cde-8f01-000000000001"),
        (&comp_b, "01234567-89ab-4cde-8f01-000000000002"),
    ];
    for (path, uuid) in uuids {
        create_composite(
            path,
            uuid,
            vec![ComponentAddInput {
                id: "shared".to_string(),
                name: "Shared".to_string(),
                role: "backbone".to_string(),
                format: "gguf".to_string(),
                required: true,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::PackedFile(a.clone()),
            }],
            vec![],
            vec![],
            serde_json::json!({"schema_version": 1}),
            &store,
            None,
        )
        .unwrap();
    }
    remove_component(&comp_a, "shared", None, &store, None).unwrap();
    assert!(
        store.blob_path(&id1.sha256).unwrap().exists(),
        "removing a component from one composite must not delete the shared store blob"
    );

    // An explicit prune pass with only composite B live removes nothing shared.
    let mut live = BTreeSet::new();
    live.insert(id1.sha256.clone());
    let report = store.prune_unreferenced(&live, true).unwrap();
    assert!(
        report.candidates.contains(&id3.sha256),
        "the unshared blob is a candidate"
    );
    assert!(
        !report.candidates.contains(&id1.sha256),
        "the shared blob is kept"
    );
    let report = store.prune_unreferenced(&live, false).unwrap();
    assert_eq!(report.deleted, vec![id3.sha256.clone()]);
    assert!(store.blob_path(&id1.sha256).unwrap().exists());
    assert!(!store.blob_path(&id3.sha256).unwrap().exists());
}

// ----------------------------------------------------------------------------
// `UNX-CMP-03`: an invalid binding is refused with a reason.
// ----------------------------------------------------------------------------

/// The test chain in the `AG-03` composite vocabulary (the write gate refuses
/// page-03 roles like `vision-encoder`): `adapter` plays the vision encoder —
/// its contract gives `vision-features` — `mm-projector` bridges to
/// embeddings, and `backbone` plays the LLM.
fn chain_components() -> Vec<ComponentAddInput> {
    vec![
        ComponentAddInput {
            id: "vision".to_string(),
            name: "Vision".to_string(),
            role: "adapter".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "vision.gguf".to_string(),
            },
        },
        ComponentAddInput {
            id: "proj".to_string(),
            name: "Projector".to_string(),
            role: "mm-projector".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "proj.gguf".to_string(),
            },
        },
        ComponentAddInput {
            id: "llm".to_string(),
            name: "LLM".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "llm.gguf".to_string(),
            },
        },
    ]
}

#[test]
fn invalid_bindings_and_pipelines_are_refused_with_a_reason() {
    let root = temp_test_dir("cmp03");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in [
        "vision.gguf",
        "proj.gguf",
        "llm.gguf",
        "vae.gguf",
        "draft.gguf",
    ] {
        fs::write(ext.join(n), vec![0x11u8; 2048]).unwrap();
    }
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    // Valid chain accepted, with its pipeline.
    let ok = root.join("vlm.nxm");
    let opened = create_composite(
        &ok,
        "01234567-89ab-4cde-8f01-000000000003",
        chain_components(),
        vec![CompositeBinding {
            from_component: "vision".to_string(),
            to_component: "proj".to_string(),
            contract: "vision-features".to_string(),
            verified: false,
        }],
        vec![CompositePipeline {
            id: "vlm-chat".to_string(),
            capability: "image-question-answering".to_string(),
            stages: vec!["vision".to_string(), "proj".to_string(), "llm".to_string()],
        }],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    assert_eq!(opened.directory.identity.pipelines.len(), 1);

    // 1. Unknown endpoint component -> refused with the id named.
    let err = create_composite(
        &root.join("bad1.nxm"),
        "01234567-89ab-4cde-8f01-000000000004",
        chain_components(),
        vec![CompositeBinding {
            from_component: "ghost".to_string(),
            to_component: "proj".to_string(),
            contract: "vision-features".to_string(),
            verified: false,
        }],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("unknown component 'ghost'"),
        "{err}"
    );

    // 2. Contract names a medium the `from` role does not give -> refused.
    let err = create_composite(
        &root.join("bad2.nxm"),
        "01234567-89ab-4cde-8f01-000000000005",
        chain_components(),
        vec![CompositeBinding {
            from_component: "vision".to_string(),
            to_component: "proj".to_string(),
            contract: "pixels".to_string(),
            verified: false,
        }],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("gives") && err.to_string().contains("pixels"),
        "the reason names what the role gives: {err}"
    );

    // 3. A pipeline whose stages do not connect -> refused with the break named
    //    (draft gives tokens, which mm-projector does not take).
    let mut comps = chain_components();
    comps.push(ComponentAddInput {
        id: "draft".to_string(),
        name: "Draft".to_string(),
        role: "draft".to_string(),
        format: "gguf".to_string(),
        required: false,
        view: None,
        props: BTreeMap::new(),
        tag_record: None,
        license: None,
        source: ComponentSource::LinkedFile {
            root_alias: "models".to_string(),
            rel_path: "draft.gguf".to_string(),
        },
    });
    let err = create_composite(
        &root.join("bad3.nxm"),
        "01234567-89ab-4cde-8f01-000000000006",
        comps,
        vec![],
        vec![CompositePipeline {
            id: "broken".to_string(),
            capability: "anything".to_string(),
            stages: vec!["draft".to_string(), "proj".to_string()],
        }],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("no medium connects"),
        "the reason names the broken link: {err}"
    );

    // 4. A production-input role is never bound into a run pipeline (page 03
    //    §6/§7). The `AG-03` write gate refuses such roles on write before the
    //    table validator runs, so the backstop is exercised directly against
    //    `validate_composite_tables`.
    let mk = |id: &str, role: &str| CompositeComponent {
        id: id.to_string(),
        name: id.to_string(),
        role: role.to_string(),
        format: "jsonl".to_string(),
        blob_sha256: "0".repeat(64),
        required: false,
        view: None,
        props: BTreeMap::new(),
        tag_record: None,
    };
    let comps = vec![mk("dataset", "training-set"), mk("proj", "mm-projector")];
    let err = validate_composite_tables(
        &comps,
        &[CompositeBinding {
            from_component: "dataset".to_string(),
            to_component: "proj".to_string(),
            contract: "vision-features".to_string(),
            verified: false,
        }],
        &[],
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("never bound into a run pipeline"),
        "{err}"
    );
}

// ----------------------------------------------------------------------------
// `UNX-CMP-05`: a swapped file blocks its capabilities until accepted.
// ----------------------------------------------------------------------------

#[test]
fn changed_linked_file_blocks_until_accepted() {
    let root = temp_test_dir("cmp05");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    let linked = ext.join("backbone.gguf");
    fs::write(&linked, vec![0x42u8; 4096]).unwrap();

    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    let path = root.join("linked.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000008",
        vec![ComponentAddInput {
            id: "backbone".to_string(),
            name: "Backbone".to_string(),
            role: "backbone".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "backbone.gguf".to_string(),
            },
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();

    // Baseline: verified, unblocked.
    let st = check_linked_components(&path, &store).unwrap();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].state, "verified");
    assert!(!st[0].capabilities_blocked);

    // Swap the bytes: changed, blocked, not accepted; the directory still
    // holds the old digest.
    fs::write(&linked, vec![0x99u8; 4096]).unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    assert_eq!(st[0].state, "changed");
    assert!(st[0].capabilities_blocked);
    assert!(!st[0].accepted);
    let actual = st[0].actual_sha256.clone().unwrap();
    let opened = open_composite(&path).unwrap();
    assert_ne!(
        opened.directory.identity.components[0].blob_sha256, actual,
        "the directory still records the original digest"
    );

    // Acceptance unblocks exactly this change.
    store
        .accept_changed_component("01234567-89ab-4cde-8f01-000000000008", "backbone", &actual)
        .unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    assert_eq!(st[0].state, "changed");
    assert!(st[0].accepted);
    assert!(!st[0].capabilities_blocked);

    // A further change is a new event and blocks again.
    fs::write(&linked, vec![0x77u8; 4096]).unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    assert_eq!(st[0].state, "changed");
    assert!(st[0].capabilities_blocked);

    // A moved file is missing, which also blocks a required component.
    fs::remove_file(&linked).unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    assert_eq!(st[0].state, "missing");
    assert!(st[0].capabilities_blocked);
}

// ----------------------------------------------------------------------------
// `UNX-CMP-08`: a pipeline moves between composites as data.
// ----------------------------------------------------------------------------

#[test]
fn pipelines_export_and_import_between_composites() {
    let root = temp_test_dir("cmp08");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in ["vision.gguf", "proj.gguf", "llm.gguf"] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    let src = root.join("source.nxm");
    create_composite(
        &src,
        "01234567-89ab-4cde-8f01-000000000009",
        chain_components(),
        vec![CompositeBinding {
            from_component: "vision".to_string(),
            to_component: "proj".to_string(),
            contract: "vision-features".to_string(),
            verified: true,
        }],
        vec![CompositePipeline {
            id: "vlm-chat".to_string(),
            capability: "image-question-answering".to_string(),
            stages: vec!["vision".to_string(), "proj".to_string(), "llm".to_string()],
        }],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();

    let target = root.join("target.nxm");
    create_composite(
        &target,
        "01234567-89ab-4cde-8f01-00000000000a",
        chain_components(),
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let before = open_composite(&target).unwrap().locator.generation;

    // Export from the source, import into the target: a new generation with
    // the same tables.
    let export = export_pipelines(&src).unwrap();
    assert_eq!(export.pipelines.len(), 1);
    assert_eq!(export.bindings.len(), 1);
    let opened = import_pipelines(&target, &export, &store, None).unwrap();
    assert_eq!(opened.locator.generation, before + 1);
    assert_eq!(opened.directory.identity.pipelines.len(), 1);
    assert_eq!(opened.directory.identity.bindings.len(), 1);
    assert_eq!(opened.directory.identity.pipelines[0].id, "vlm-chat");

    // The ledger records the import with its provenance.
    let last = opened.directory.ledger.entries.last().unwrap();
    assert_eq!(last.action, "import-pipelines");
    assert!(
        last.summary.contains("comp"),
        "the ledger names the source composite"
    );

    // An export with an unknown stage is refused and appends nothing.
    let mut bad = export.clone();
    bad.pipelines[0].stages.push("ghost".to_string());
    let err = import_pipelines(&target, &bad, &store, None).unwrap_err();
    assert!(
        err.to_string().contains("unknown component 'ghost'"),
        "{err}"
    );
    let after = open_composite(&target).unwrap();
    assert_eq!(after.locator.generation, before + 1, "nothing was appended");
    assert_eq!(after.directory.identity.pipelines[0].stages.len(), 3);
}

// ----------------------------------------------------------------------------
// `UNX-CMP-02`: replace is a removal plus an addition in one generation;
// unpack writes packed passthrough components back out with their original
// digests.
// ----------------------------------------------------------------------------

#[test]
fn replace_component_is_one_generation_and_refuses_breaking_replacements() {
    let root = temp_test_dir("cmp02a");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in [
        "vision.gguf",
        "proj.gguf",
        "llm.gguf",
        "proj_v2.gguf",
        "vae.gguf",
        "draft.gguf",
    ] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    let path = root.join("chain.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-00000000000b",
        chain_components(),
        vec![],
        vec![CompositePipeline {
            id: "vlm-chat".to_string(),
            capability: "image-question-answering".to_string(),
            stages: vec!["vision".to_string(), "proj".to_string(), "llm".to_string()],
        }],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let before = open_composite(&path).unwrap();

    // A replacement with an out-of-vocabulary role (`vae`) is refused by the
    // `AG-03` write gate before the container is even opened.
    let err = replace_component(
        &path,
        "proj",
        ComponentAddInput {
            id: "proj".to_string(),
            name: "VAE".to_string(),
            role: "vae".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "vae.gguf".to_string(),
            },
        },
        None,
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("unsupported component role"),
        "the write gate names the allowed roles: {err}"
    );

    // A writable but incompatible role breaks the pipeline (draft gives
    // tokens, which `vision` does not give on the vision -> proj edge):
    // refused by the re-validated tables with a reason, nothing appended.
    let err = replace_component(
        &path,
        "proj",
        ComponentAddInput {
            id: "proj".to_string(),
            name: "Draft".to_string(),
            role: "draft".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "draft.gguf".to_string(),
            },
        },
        None,
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("no medium connects"),
        "the reason names the broken pipeline: {err}"
    );
    assert_eq!(
        open_composite(&path).unwrap().locator.generation,
        before.locator.generation
    );

    // A compatible replacement (same id, same role, new bytes) appends one
    // generation whose ledger names the swap.
    let opened = replace_component(
        &path,
        "proj",
        ComponentAddInput {
            id: "proj".to_string(),
            name: "Projector v2".to_string(),
            role: "mm-projector".to_string(),
            format: "gguf".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::LinkedFile {
                root_alias: "models".to_string(),
                rel_path: "proj_v2.gguf".to_string(),
            },
        },
        None,
        &store,
        None,
    )
    .unwrap();
    assert_eq!(opened.locator.generation, before.locator.generation + 1);
    assert_eq!(opened.directory.identity.components.len(), 3);
    let comp = opened
        .directory
        .identity
        .components
        .iter()
        .find(|c| c.id == "proj")
        .unwrap();
    assert_eq!(comp.name, "Projector v2");
    let last = opened.directory.ledger.entries.last().unwrap();
    assert_eq!(last.action, "replace-component");
    assert!(last.summary.contains("'proj'"));
}

#[test]
fn unpack_writes_packed_components_back_out_with_original_digests() {
    let root = temp_test_dir("cmp02b");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    let linked_src = ext.join("linked.gguf");
    fs::write(&linked_src, vec![0x5au8; 4096]).unwrap();

    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    let packed_a = blob_file(&root, "packed_a.gguf", 0x42, 8192);
    let packed_b = blob_file(&root, "packed_b.safetensors", 0x24, 4096);
    let a_id = store.ingest_file(&packed_a, 64 * 1024).unwrap();
    let b_id = store.ingest_file(&packed_b, 64 * 1024).unwrap();

    let path = root.join("bundle.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-00000000000c",
        vec![
            ComponentAddInput {
                id: "packed_a".to_string(),
                name: "Packed A".to_string(),
                role: "backbone".to_string(),
                format: "gguf".to_string(),
                required: true,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::PackedFile(packed_a.clone()),
            },
            ComponentAddInput {
                id: "packed_b".to_string(),
                name: "Packed B".to_string(),
                role: "adapter".to_string(),
                format: "safetensors".to_string(),
                required: true,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::PackedFile(packed_b.clone()),
            },
            ComponentAddInput {
                id: "linked".to_string(),
                name: "Linked".to_string(),
                role: "tokenizer".to_string(),
                format: "gguf".to_string(),
                required: false,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::LinkedFile {
                    root_alias: "models".to_string(),
                    rel_path: "linked.gguf".to_string(),
                },
            },
        ],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();

    let out_dir = root.join("unpacked");
    let report = unpack_composite(&path, &out_dir, &store).unwrap();
    assert_eq!(report.written.len(), 2);
    assert_eq!(report.skipped_linked, vec!["linked".to_string()]);

    // Each written file carries the original digest and the right extension.
    let wa = report
        .written
        .iter()
        .find(|w| w.component_id == "packed_a")
        .unwrap();
    assert_eq!(wa.sha256, a_id.sha256);
    assert!(wa.path.ends_with("packed_a.gguf"));
    let wb = report
        .written
        .iter()
        .find(|w| w.component_id == "packed_b")
        .unwrap();
    assert_eq!(wb.sha256, b_id.sha256);
    assert!(wb.path.ends_with("packed_b.safetensors"));
    assert!(fs::metadata(&wa.path).unwrap().len() == a_id.byte_len.parse::<u64>().unwrap());

    // A corrupted packed blob region aborts the unpack and leaves no file.
    let opened = open_composite(&path).unwrap();
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == a_id.sha256)
        .unwrap();
    let off: u64 = loc.offset.as_deref().unwrap().parse().unwrap();
    {
        let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(off)).unwrap();
        f.write_all(&[0x00u8; 512]).unwrap();
        f.sync_all().unwrap();
    }
    let out_dir2 = root.join("unpacked2");
    let err = unpack_composite(&path, &out_dir2, &store).unwrap_err();
    assert!(
        err.to_string()
            .contains("do not match the directory digest"),
        "{err}"
    );
    let leftovers = fs::read_dir(&out_dir2).unwrap().count();
    assert_eq!(leftovers, 0, "no partial output survives an aborted unpack");
}

// ----------------------------------------------------------------------------
// `UNX-CMP-04`: one-step import of a folder or an Ollama model as a composite;
// the layout becomes components and bindings, custom code is refused.
// ----------------------------------------------------------------------------

/// Minimal well-formed `.safetensors` bytes (8-byte LE header length + JSON
/// header + data), so the Ollama primary-layer sniff resolves cleanly.
fn tiny_safetensors(fill: u8, data_len: usize) -> Vec<u8> {
    // Tile the full data buffer with no trailing bytes (`CWE-436` strict safetensors parser).
    let elems = data_len.max(4).div_ceil(4);
    let bytes = elems * 4;
    let header =
        format!(r#"{{"t": {{"dtype": "F32", "shape": [{elems}], "data_offsets": [0, {bytes}]}}}}"#);
    let header_bytes = header.as_bytes();
    let mut out = Vec::with_capacity(8 + header_bytes.len() + bytes);
    out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(header_bytes);
    out.resize(8 + header_bytes.len() + bytes, fill);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn folder_import_becomes_components_and_bindings_and_refuses_custom_code() {
    let root = temp_test_dir("cmp04a");
    let store = ComponentStore::open(root.join("store")).unwrap();
    let folder = root.join("hub-model");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("config.json"), br#"{"model_type": "tiny"}"#).unwrap();
    fs::write(folder.join("model.safetensors"), vec![0x42u8; 8192]).unwrap();
    fs::write(folder.join("tokenizer.json"), br#"{"version": "1.0"}"#).unwrap();
    fs::write(folder.join("README.md"), "# tiny\n").unwrap();

    let out = root.join("imported.nxm");
    let (opened, report) = import_folder_as_composite(
        &folder,
        &out,
        "01234567-89ab-4cde-8f01-00000000000d",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap();
    // The layout became components: backbone + tokenizer, and the small config.json is kept
    // as a `data` component so unpack returns the folder (RRB-W2-05b).
    let ids: Vec<&str> = opened
        .directory
        .identity
        .components
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(ids, ["config", "model", "tokenizer"]);
    let by_id = |id: &str| {
        opened
            .directory
            .identity
            .components
            .iter()
            .find(|c| c.id == id)
            .unwrap()
    };
    assert_eq!(
        by_id("model").role,
        "backbone",
        "the weight file is the backbone"
    );
    assert_eq!(by_id("config").role, "data");
    // Synthesized binding and pipeline over the connected pair.
    assert_eq!(report.bindings, vec!["tokenizer->model:tokens".to_string()]);
    assert_eq!(report.imported_from, "folder-layout:transformers-repo");
    assert_eq!(opened.directory.identity.pipelines[0].id, "imported-chain");
    assert_eq!(
        opened.directory.identity.pipelines[0].stages,
        vec!["tokenizer".to_string(), "model".to_string()]
    );
    // config.json is imported as data, not skipped.
    assert!(!report.skipped.iter().any(|s| s.starts_with("config.json ")));
    assert!(report.licence_family.is_none());
    // Packed blobs carry the store's digests.
    let blob = &by_id("model").blob_sha256;
    assert_eq!(blob, &sha256_hex(&vec![0x42u8; 8192]));

    // Custom Python code is refused (page 04 4.2), nothing written.
    fs::write(folder.join("modeling_tiny.py"), b"class Tiny: pass").unwrap();
    let err = import_folder_as_composite(
        &folder,
        &root.join("bad-custom.nxm"),
        "01234567-89ab-4cde-8f01-00000000000e",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("custom code present"), "{err}");
    assert!(!root.join("bad-custom.nxm").exists());

    // `auto_map` in the config is custom-code evidence too.
    fs::remove_file(folder.join("modeling_tiny.py")).unwrap();
    fs::write(
        folder.join("config.json"),
        br#"{"auto_map": {"AutoModel": "modeling_tiny.AutoModel"}}"#,
    )
    .unwrap();
    let err = import_folder_as_composite(
        &folder,
        &root.join("bad-automap.nxm"),
        "01234567-89ab-4cde-8f01-00000000000f",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("custom code present"), "{err}");
    fs::write(folder.join("config.json"), br#"{"model_type": "tiny"}"#).unwrap();

    // No recognisable layout -> refused with the reason.
    let empty = root.join("empty-model");
    fs::create_dir_all(&empty).unwrap();
    fs::write(empty.join("README.md"), "# nothing").unwrap();
    let err = import_folder_as_composite(
        &empty,
        &root.join("bad-unknown.nxm"),
        "01234567-89ab-4cde-8f01-000000000010",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("no known folder layout"), "{err}");
}

#[test]
fn ollama_import_keeps_projector_and_licence_and_verifies_digests() {
    let root = temp_test_dir("cmp04b");
    let store = ComponentStore::open(root.join("store")).unwrap();
    let ostore = root.join("ollama-store");
    fs::create_dir_all(ostore.join("manifests/registry.ollama.ai/library/llama-vision")).unwrap();
    fs::create_dir_all(ostore.join("blobs")).unwrap();

    let model_bytes = tiny_safetensors(0x42, 8192);
    let projector_bytes = vec![0x77u8; 4096];
    let licence_text = b"Permission is hereby granted, free of charge, to any person\nobtaining a copy of this software.\n";
    let template_text = b"{{ messages }}";

    let m_hex = sha256_hex(&model_bytes);
    let p_hex = sha256_hex(&projector_bytes);
    let l_hex = sha256_hex(licence_text);
    let t_hex = sha256_hex(template_text);
    fs::write(ostore.join(format!("blobs/sha256-{m_hex}")), &model_bytes).unwrap();
    fs::write(
        ostore.join(format!("blobs/sha256-{p_hex}")),
        &projector_bytes,
    )
    .unwrap();
    fs::write(ostore.join(format!("blobs/sha256-{l_hex}")), licence_text).unwrap();
    fs::write(ostore.join(format!("blobs/sha256-{t_hex}")), template_text).unwrap();

    let manifest = serde_json::json!({
        "layers": [
            {"mediaType": "application/vnd.ollama.image.license",
             "digest": format!("sha256:{l_hex}"), "size": licence_text.len()},
            {"mediaType": "application/vnd.ollama.image.model",
             "digest": format!("sha256:{m_hex}"), "size": model_bytes.len()},
            {"mediaType": "application/vnd.ollama.image.projector",
             "digest": format!("sha256:{p_hex}"), "size": projector_bytes.len()},
            {"mediaType": "application/vnd.ollama.image.template",
             "digest": format!("sha256:{t_hex}"), "size": template_text.len()},
        ]
    });
    fs::write(
        ostore.join("manifests/registry.ollama.ai/library/llama-vision/latest"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let out = root.join("vision.nxm");
    let (opened, report) = import_ollama_model_as_composite(
        &ostore,
        "llama-vision:latest",
        &out,
        "01234567-89ab-4cde-8f01-000000000011",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap();
    // Model and projector layers bound; template skipped with the reason.
    let ids: Vec<&str> = opened
        .directory
        .identity
        .components
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "llama-vision-latest-backbone",
            "llama-vision-latest-mm-projector"
        ]
    );
    assert_eq!(
        report.bindings,
        vec![
            "llama-vision-latest-mm-projector->llama-vision-latest-backbone:embeddings".to_string()
        ]
    );
    assert_eq!(
        opened.directory.identity.pipelines[0].stages,
        vec![
            "llama-vision-latest-mm-projector".to_string(),
            "llama-vision-latest-backbone".to_string()
        ]
    );
    assert_eq!(report.imported_from, "ollama:llama-vision:latest");
    assert!(report
        .skipped
        .iter()
        .any(|s| s.contains("template or params text layer")));
    // The licence text blob became a component licence with its SPDX family.
    assert_eq!(report.licence_family.as_deref(), Some("mit"));
    assert_eq!(opened.directory.identity.licenses.len(), 1);
    assert_eq!(opened.directory.identity.licenses[0].spdx_or_family, "mit");
    assert_eq!(
        opened.directory.identity.licenses[0].component_id,
        "llama-vision-latest-backbone"
    );

    // A blob whose bytes no longer match the manifest is refused (fail closed).
    fs::write(
        ostore.join(format!("blobs/sha256-{p_hex}")),
        vec![0x00u8; 4096],
    )
    .unwrap();
    let err = import_ollama_model_as_composite(
        &ostore,
        "llama-vision:latest",
        &root.join("bad-digest.nxm"),
        "01234567-89ab-4cde-8f01-000000000012",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err}");
    assert!(!root.join("bad-digest.nxm").exists());

    // An unknown model reference is refused with the reason.
    let err = import_ollama_model_as_composite(
        &ostore,
        "no-such-model:9b",
        &root.join("bad-ref.nxm"),
        "01234567-89ab-4cde-8f01-000000000013",
        serde_json::json!({}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not found in the store"), "{err}");
}

// ----------------------------------------------------------------------------
// `UNX-CMP-07`: an interrupted download resumes; a wrong byte is caught.
// ----------------------------------------------------------------------------

#[test]
fn interrupted_download_resumes_and_a_wrong_byte_is_caught() {
    let root = temp_test_dir("cmp07");
    let store = ComponentStore::open(root.join("store")).unwrap();

    let first = vec![0xaau8; 4096];
    let second = vec![0xbbu8; 2048];
    let mut all = first.clone();
    all.extend_from_slice(&second);
    let digest = sha256_hex(&all);

    // Begin, append the first chunk, then "crash" (drop the session).
    let mut session = store.begin_download(&digest, all.len() as u64).unwrap();
    assert_eq!(session.bytes_written, 0);
    store.append_download_chunk(&mut session, &first).unwrap();
    assert_eq!(session.bytes_written, first.len() as u64);
    drop(session);

    // Resume: the persisted partial is re-hashed and accepted.
    let mut session = store.begin_download(&digest, all.len() as u64).unwrap();
    assert_eq!(
        session.bytes_written,
        first.len() as u64,
        "resumed at the recorded length"
    );
    store.append_download_chunk(&mut session, &second).unwrap();

    // Finalize: the full digest holds and the blob lands in the store.
    let report = store.finish_download(&mut session).unwrap();
    assert_eq!(report.sha256, digest);
    assert_eq!(report.byte_len, all.len() as u64);
    assert!(!report.already_stored);
    assert!(store.blob_path(&digest).unwrap().exists());
    assert!(
        !store
            .downloads_dir()
            .join(format!("{digest}.part"))
            .exists(),
        "the partial is consumed by the ingest"
    );
    // Re-fetching the same bytes dedups into the existing blob.
    let mut session = store.begin_download(&digest, all.len() as u64).unwrap();
    store.append_download_chunk(&mut session, &all).unwrap();
    let report = store.finish_download(&mut session).unwrap();
    assert!(report.already_stored, "the store dedups the second finish");

    // A wrong byte in the tail is caught at finalize; the partial is
    // discarded and the blob is NOT ingested.
    let bad_digest = {
        let mut d = all.clone();
        d[6000] ^= 0xff;
        sha256_hex(&d)
    };
    let mut session = store.begin_download(&bad_digest, all.len() as u64).unwrap();
    store.append_download_chunk(&mut session, &all).unwrap();
    let err = store.finish_download(&mut session).unwrap_err();
    assert!(
        err.to_string().contains("do not match the expected digest"),
        "{err}"
    );
    assert!(!store.blob_path(&bad_digest).unwrap().exists());
    assert!(
        !store
            .downloads_dir()
            .join(format!("{bad_digest}.part"))
            .exists(),
        "the corrupt partial is discarded"
    );

    // A tampered partial file refuses the resume (prefix re-hash) and is
    // discarded instead of being appended to.
    let mut session = store.begin_download(&digest, all.len() as u64).unwrap();
    store.append_download_chunk(&mut session, &first).unwrap();
    let part = store.downloads_dir().join(format!("{digest}.part"));
    fs::write(&part, vec![0x00u8; 16]).unwrap();
    let err = store.begin_download(&digest, all.len() as u64).unwrap_err();
    assert!(
        err.to_string()
            .contains("does not match its recorded prefix digest"),
        "{err}"
    );
    assert!(!part.exists(), "the tampered partial is discarded");

    // A chunk that overruns the expected length is refused.
    let mut session = store.begin_download(&digest, all.len() as u64).unwrap();
    let err = store
        .append_download_chunk(&mut session, &vec![0u8; all.len() + 1])
        .unwrap_err();
    assert!(
        err.to_string().contains("overruns the expected length"),
        "{err}"
    );
    store.abort_download(&session).unwrap();
    assert!(!store
        .downloads_dir()
        .join(format!("{digest}.part"))
        .exists());
}

// ----------------------------------------------------------------------------
// `UNX-CON-04`/`UNX-CON-05`: a flipped bit anywhere in a composite is
// detected; a range verifies without hashing the whole blob; legacy files
// report "not covered".
// ----------------------------------------------------------------------------

#[test]
fn ranged_verification_hashes_only_its_range_and_names_bad_chunks() {
    let root = temp_test_dir("con05");
    let store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();

    // A three-chunk blob (default chunk size 4 MiB).
    let chunk = DEFAULT_CHUNK_SIZE_BYTES as usize;
    let blob_bytes = vec![0xaau8; chunk * 3 - 123];
    let blob_path = ext.join("big.bin");
    fs::write(&blob_path, &blob_bytes).unwrap();

    let path = root.join("ranged.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000014",
        vec![ComponentAddInput {
            id: "big".to_string(),
            name: "Big".to_string(),
            role: "backbone".to_string(),
            format: "bin".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(blob_path.clone()),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = open_composite(&path).unwrap();
    let identity = &opened.directory.identity.blobs[0];
    assert_eq!(identity.byte_len, (chunk * 3 - 123).to_string());
    let loc = &opened.directory.location.blob_locations[0];
    assert_eq!(loc.storage_mode, "packed");
    let blob_off: u64 = loc.offset.as_deref().unwrap().parse().unwrap();

    // The ingest persisted a leaf sidecar whose leaves re-derive the
    // recorded root; loading it succeeds.
    let leaves = load_blob_leaves(&store, identity).unwrap();
    assert_eq!(leaves.len(), 3);

    // A mid-blob range hashes exactly one chunk, not the blob.
    let mut container = fs::File::open(&path).unwrap();
    container.seek(SeekFrom::Start(blob_off)).unwrap();
    let report =
        verify_blob_range(&mut container, &store, identity, chunk as u64 + 100, 500).unwrap();
    assert_eq!(report.chunks_checked, 1);
    assert_eq!(report.chunks_verified, 1);
    assert!(report.failed_chunks.is_empty());
    assert_eq!(report.bytes_hashed, chunk as u64);
    assert!(!report.covered_whole_blob);

    // A range that spans the chunk boundary checks both chunks.
    let report =
        verify_blob_range(&mut container, &store, identity, chunk as u64 - 10, 20).unwrap();
    assert_eq!(report.chunks_checked, 2);
    assert_eq!(report.chunks_verified, 2);

    // Flip one byte inside chunk 0, far from the ranges above: the mid-blob
    // range still verifies (locality), a range covering chunk 0 names it,
    // and the full integrity state flips to covered-failed (`UNX-CON-04`:
    // a flipped bit anywhere is detected).
    {
        let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(blob_off + 10)).unwrap();
        f.write_all(&[0x00u8]).unwrap();
        f.sync_all().unwrap();
    }
    let mut container = fs::File::open(&path).unwrap();
    container.seek(SeekFrom::Start(blob_off)).unwrap();
    let report =
        verify_blob_range(&mut container, &store, identity, chunk as u64 + 100, 500).unwrap();
    assert_eq!(
        report.chunks_verified, 1,
        "distant corruption does not fail this range"
    );
    let report = verify_blob_range(&mut container, &store, identity, 0, chunk as u64).unwrap();
    assert_eq!(report.failed_chunks, vec![0], "the flipped chunk is named");
    let st = file_integrity_state(&path, &store).unwrap();
    assert_eq!(st.state, "covered-failed", "{:?}", st.detail);
    assert_eq!(st.kind, "nexus-v2.1-composite");

    // Restore the byte: covered again, whole-blob range verifies.
    {
        let mut f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(blob_off + 10)).unwrap();
        f.write_all(&[0xaau8]).unwrap();
        f.sync_all().unwrap();
    }
    let st = file_integrity_state(&path, &store).unwrap();
    assert_eq!(st.state, "covered-verified");
    assert_eq!(st.verified_blobs, 1);
    let mut container = fs::File::open(&path).unwrap();
    container.seek(SeekFrom::Start(blob_off)).unwrap();
    let report = verify_blob_range(
        &mut container,
        &store,
        identity,
        0,
        (chunk * 3 - 123) as u64,
    )
    .unwrap();
    assert!(report.covered_whole_blob);
    assert_eq!(report.chunks_verified, 3);

    // A tampered sidecar refuses before any byte is read (fail closed).
    let leaves_path = root
        .join("store")
        .join("blobs")
        .join("sha256")
        .join(format!("{}.leaves.json", identity.sha256));
    let mut sidecar: serde_json::Value =
        serde_json::from_slice(&fs::read(&leaves_path).unwrap()).unwrap();
    sidecar["leaves"][1] = serde_json::json!(hex::encode([0xeeu8; 32]));
    fs::write(&leaves_path, serde_json::to_vec(&sidecar).unwrap()).unwrap();
    let err = load_blob_leaves(&store, identity).unwrap_err();
    assert!(
        err.to_string()
            .contains("does not re-derive the recorded chunk tree root"),
        "{err}"
    );
    let mut container = fs::File::open(&path).unwrap();
    container.seek(SeekFrom::Start(blob_off)).unwrap();
    let err = verify_blob_range(&mut container, &store, identity, 0, 16).unwrap_err();
    assert!(err.to_string().contains("does not re-derive"), "{err}");

    // A range past the end is refused, not silently truncated.
    let err =
        verify_blob_range(&mut container, &store, identity, 0, (chunk * 10) as u64).unwrap_err();
    assert!(err.to_string().contains("exceeds blob length"), "{err}");
}

#[test]
fn integrity_state_reports_covered_and_not_covered() {
    let root = temp_test_dir("con04");
    let store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    let src = blob_file(&root, "comp.bin", 0x31, 4096);

    let path = root.join("state.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000015",
        vec![ComponentAddInput {
            id: "c".to_string(),
            name: "C".to_string(),
            role: "tokenizer".to_string(),
            format: "bin".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(src.clone()),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let st = file_integrity_state(&path, &store).unwrap();
    assert_eq!(st.state, "covered-verified");
    assert_eq!(st.kind, "nexus-v2.1-composite");
    assert_eq!(st.verified_blobs, 1);

    // A legacy `.nexus` v1 file reports not-covered, never guessed.
    let v1 = root.join("legacy.nexus");
    let mut v1_bytes = Vec::new();
    v1_bytes.extend_from_slice(&nexus_ollama::nexus_format::NEXUS_MAGIC);
    v1_bytes.extend_from_slice(&vec![0x11u8; 256]);
    fs::write(&v1, &v1_bytes).unwrap();
    let st = file_integrity_state(&v1, &store).unwrap();
    assert_eq!(st.state, "not-covered");
    assert_eq!(st.kind, "nexus-v1");
    assert!(st.detail.contains("no composite integrity root"));

    // Unrecognised bytes are not-covered too.
    let other = root.join("other.bin");
    fs::write(&other, vec![0x00u8; 64]).unwrap();
    let st = file_integrity_state(&other, &store).unwrap();
    assert_eq!(st.state, "not-covered");
    assert_eq!(st.kind, "unrecognised");

    // A truncated composite (locator magic but a broken page 0) is
    // covered-failed, not not-covered: the format is recognised, the
    // integrity fails.
    let broken = root.join("broken.nxm");
    let mut broken_bytes = Vec::new();
    broken_bytes.extend_from_slice(LOCATOR_MAGIC);
    broken_bytes.extend_from_slice(&[0x00u8; 64]);
    fs::write(&broken, &broken_bytes).unwrap();
    let st = file_integrity_state(&broken, &store).unwrap();
    assert_eq!(st.state, "covered-failed");
    assert_eq!(st.kind, "nexus-v2.1-composite");
}

// ----------------------------------------------------------------------------
// `UNX-CON-09`: the directory superblock schema is versioned — additive keys
// keep old readers working, a foreign version refuses with the version named.
// `UNX-CON-12`: v2 warns on a non-zero mask; v2.1 refuses it.
// ----------------------------------------------------------------------------

#[test]
fn directory_superblock_is_versioned_and_forward_compatible() {
    let root = temp_test_dir("con09");
    let store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    let src = blob_file(&root, "sb.bin", 0x5b, 4096);
    let path = root.join("sb.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000016",
        vec![ComponentAddInput {
            id: "c".to_string(),
            name: "C".to_string(),
            role: "backbone".to_string(),
            format: "bin".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(src),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = open_composite(&path).unwrap();

    // Round-trip the directory through JCS: identical parse.
    let dir_val = serde_json::to_value(&opened.directory).unwrap();
    let canonical = crate_to_jcs(&dir_val);
    let reparsed = parse_directory_superblock(&canonical).unwrap();
    assert_eq!(
        reparsed.profile.file_uuid,
        opened.directory.profile.file_uuid
    );

    // An additive key from a future writer is ignored; existing keys keep
    // their meaning (`UNX-CON-09`).
    let mut future = dir_val.clone();
    future["future_writer_block"] = serde_json::json!({ "anything": [1, 2, 3] });
    let parsed = parse_directory_superblock(&crate_to_jcs(&future)).unwrap();
    assert_eq!(parsed.profile.file_uuid, opened.directory.profile.file_uuid);
    assert_eq!(parsed.identity.components.len(), 1);

    // A version this reader does not implement refuses, naming the version.
    let mut newer = dir_val;
    newer["profile"]["version"] = serde_json::json!("9.0");
    newer["profile"]["min_reader_version"] = serde_json::json!("9.0");
    let err = parse_directory_superblock(&crate_to_jcs(&newer)).unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported directory schema version '9.0'"),
        "{err}"
    );

    // A non-numeric generation is refused.
    let mut bad_gen = serde_json::to_value(&opened.directory).unwrap();
    bad_gen["profile"]["generation"] = serde_json::json!("not-a-number");
    let err = parse_directory_superblock(&crate_to_jcs(&bad_gen)).unwrap_err();
    assert!(
        err.to_string().contains("invalid profile.generation"),
        "{err}"
    );

    // `UNX-CON-12`: flipping the mask byte in Page 0 makes a v2.1 container
    // refuse outright.
    let mut bytes = fs::read(&path).unwrap();
    bytes[8] = 0x21;
    let masked = root.join("masked.nxm");
    fs::write(&masked, &bytes).unwrap();
    let err = open_composite(&masked).unwrap_err();
    assert!(
        err.to_string().contains("is forbidden in .nxm v2.1"),
        "v2.1 refuses a non-zero encrypted_segments_mask: {err}"
    );
}

/// JCS-canonical bytes via the crate's canonicalizer (used by the versioned
/// schema tests above).
fn crate_to_jcs(v: &serde_json::Value) -> Vec<u8> {
    nexus_ollama::crypto_p256_jcs::to_jcs_bytes(v).unwrap()
}

// ----------------------------------------------------------------------------
// `UNX-CON-14`: a sharded model and an ONNX model with external data are one
// component each, in both storage modes, with member offsets in packed mode
// and a folder view in linked mode.
// ----------------------------------------------------------------------------

#[test]
fn file_set_components_work_in_both_storage_modes() {
    let root = temp_test_dir("con14");
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    let onnx_dir = ext.join("onnx");
    fs::create_dir_all(&onnx_dir).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    // Sharded model: two shard files packed as ONE component.
    let shard1_bytes = vec![0xa1u8; 4096];
    let shard2_bytes = vec![0xb2u8; 8192];
    let shard1 = root.join("model-00001-of-00002.safetensors");
    let shard2 = root.join("model-00002-of-00002.safetensors");
    fs::write(&shard1, &shard1_bytes).unwrap();
    fs::write(&shard2, &shard2_bytes).unwrap();
    let mut set_hasher = Sha256::new();
    set_hasher.update(&shard1_bytes);
    set_hasher.update(&shard2_bytes);
    let expected_set_sha = hex::encode(set_hasher.finalize());

    // ONNX model with external data: two files under a folder, linked.
    let onnx_bytes = vec![0xc3u8; 2048];
    let onnx_data_bytes = vec![0xd4u8; 6144];
    fs::write(onnx_dir.join("model.onnx"), &onnx_bytes).unwrap();
    fs::write(onnx_dir.join("model.onnx.data"), &onnx_data_bytes).unwrap();
    let mut onnx_hasher = Sha256::new();
    onnx_hasher.update(&onnx_bytes);
    onnx_hasher.update(&onnx_data_bytes);
    let expected_onnx_sha = hex::encode(onnx_hasher.finalize());

    let path = root.join("sets.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000017",
        vec![
            ComponentAddInput {
                id: "sharded".to_string(),
                name: "Sharded".to_string(),
                role: "backbone".to_string(),
                format: "safetensors".to_string(),
                required: true,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::PackedFileSet(vec![shard2.clone(), shard1.clone()]),
            },
            ComponentAddInput {
                id: "onnx".to_string(),
                name: "Onnx".to_string(),
                role: "tokenizer".to_string(),
                format: "onnx".to_string(),
                required: true,
                view: None,
                props: BTreeMap::new(),
                tag_record: None,
                license: None,
                source: ComponentSource::LinkedFileSet {
                    root_alias: "models".to_string(),
                    rel_paths: vec![
                        "onnx/model.onnx.data".to_string(),
                        "onnx/model.onnx".to_string(),
                    ],
                },
            },
        ],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = open_composite(&path).unwrap();

    // Two components, two file-set blobs, member lists preserved.
    assert_eq!(opened.directory.identity.components.len(), 2);
    assert_eq!(opened.directory.identity.blobs.len(), 2);
    let packed = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == expected_set_sha)
        .expect("the packed shard set is one blob addressed by its concat digest");
    assert_eq!(packed.kind, "file-set");
    let members = packed.members.as_ref().unwrap();
    assert_eq!(
        members
            .iter()
            .map(|m| m.rel_name.as_str())
            .collect::<Vec<_>>(),
        [
            "model-00001-of-00002.safetensors",
            "model-00002-of-00002.safetensors"
        ],
        "canonical name-sorted member order"
    );

    // The linked set keeps the folder view and its own concat digest.
    let linked = opened
        .directory
        .identity
        .blobs
        .iter()
        .find(|b| b.sha256 == expected_onnx_sha)
        .expect("the linked ONNX set is one blob addressed by its concat digest");
    assert_eq!(linked.kind, "file-set");
    assert_eq!(
        linked
            .members
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.rel_name.as_str())
            .collect::<Vec<_>>(),
        ["onnx/model.onnx", "onnx/model.onnx.data"],
        "folder-preserving member view"
    );

    // Packed mode: every member records its absolute offset, and the bytes
    // at those offsets are the member bytes.
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == expected_set_sha)
        .unwrap();
    let set_off: u64 = loc.offset.as_deref().unwrap().parse().unwrap();
    assert_eq!(members[0].offset.as_deref().unwrap(), set_off.to_string());
    assert_eq!(
        members[1].offset.as_deref().unwrap(),
        (set_off + shard1_bytes.len() as u64).to_string()
    );
    {
        let mut f = fs::File::open(&path).unwrap();
        let mut buf = vec![0u8; shard1_bytes.len()];
        f.seek(SeekFrom::Start(
            members[0].offset.as_deref().unwrap().parse().unwrap(),
        ))
        .unwrap();
        f.read_exact(&mut buf).unwrap();
        assert_eq!(
            buf, shard1_bytes,
            "member 0 bytes live at its recorded offset"
        );
    }

    // The full machinery stays intact: verification passes with both sets.
    let opts = VerifyOptions {
        verify_all_blobs: true,
        trusted_pubkeys_hex: None,
        require_signature: false,
        allow_explicit_rollback: false,
    };
    let report = verify_composite(&path, &store, &opts).unwrap();
    assert!(report.valid, "the packed file-set verifies as one blob");

    // Linked mode: verified, then a changed member changes the whole set and
    // blocks until accepted, then restores.
    let st = check_linked_components(&path, &store).unwrap();
    let onnx_status = st.iter().find(|s| s.component_id == "onnx").unwrap();
    assert_eq!(onnx_status.state, "verified");

    fs::write(onnx_dir.join("model.onnx.data"), vec![0xd5u8; 6144]).unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    let onnx_status = st.iter().find(|s| s.component_id == "onnx").unwrap();
    assert_eq!(
        onnx_status.state, "changed",
        "one changed member changes the set"
    );
    assert!(onnx_status.capabilities_blocked);
    let actual = onnx_status.actual_sha256.clone().unwrap();
    store
        .accept_changed_component("01234567-89ab-4cde-8f01-000000000017", "onnx", &actual)
        .unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    let onnx_status = st.iter().find(|s| s.component_id == "onnx").unwrap();
    assert_eq!(onnx_status.state, "changed");
    assert!(onnx_status.accepted);
    assert!(!onnx_status.capabilities_blocked);

    // A missing member reports missing and blocks.
    fs::remove_file(onnx_dir.join("model.onnx.data")).unwrap();
    let st = check_linked_components(&path, &store).unwrap();
    let onnx_status = st.iter().find(|s| s.component_id == "onnx").unwrap();
    assert_eq!(onnx_status.state, "missing");
    assert!(onnx_status.capabilities_blocked);

    // Duplicate members are refused.
    let dup = root.join("dup.nxm");
    let err = create_composite(
        &dup,
        "01234567-89ab-4cde-8f01-000000000018",
        vec![ComponentAddInput {
            id: "d".to_string(),
            name: "D".to_string(),
            role: "backbone".to_string(),
            format: "bin".to_string(),
            required: true,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFileSet(vec![shard1.clone(), shard1.clone()]),
        }],
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("duplicate file-set member"),
        "{err}"
    );
}

// ----------------------------------------------------------------------------
// `UNX-DET-08`: every composite change re-derives the capability surface and
// records a diff on its ledger entry.
// ----------------------------------------------------------------------------

/// `UNX-CMP-06`: every ledger entry carries the composite licence union -
/// the strictest-wins summary plus the full flag set - so the ledger itself
/// displays the aggregate after every generation change.
#[test]
fn every_ledger_entry_carries_the_licence_aggregate() {
    let root = temp_test_dir("cmp06");
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in ["vision.gguf", "proj.gguf", "llm.gguf"] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    store.register_approved_root("models", &ext).unwrap();

    // Create with one licensed (commercial-allowed) component.
    let path = root.join("lic.nxm");
    let extra = blob_file(&root, "extra.bin", 0x61, 2048);
    let mut comps = chain_components();
    comps[0].license = Some(ComponentLicense {
        component_id: "vision".to_string(),
        spdx_or_family: "apache-2.0".to_string(),
        flags: vec!["commercial-allowed".to_string()],
    });
    let opened = create_composite(
        &path,
        "01234567-89ab-4cde-8f01-00000000001b",
        comps,
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let first = &opened.directory.ledger.entries[0];
    let agg = first
        .license_aggregate
        .as_ref()
        .expect("the create generation stamps the licence aggregate");
    assert_eq!(agg.summary, "apache-2.0");
    assert_eq!(agg.flags, vec!["commercial-allowed".to_string()]);

    // Add a non-commercial component: restrictive flags win, the
    // commercial-allowed flag is stripped from the union, and the summary
    // becomes the composite expression naming both families.
    let opened = add_component(
        &path,
        ComponentAddInput {
            id: "extra".to_string(),
            name: "Extra".to_string(),
            role: "adapter".to_string(),
            format: "bin".to_string(),
            required: false,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: Some(ComponentLicense {
                component_id: "extra".to_string(),
                spdx_or_family: "cc-by-nc-4.0".to_string(),
                flags: vec!["non-commercial".to_string()],
            }),
            source: ComponentSource::PackedFile(extra),
        },
        None,
        &store,
        None,
    )
    .unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let agg = last
        .license_aggregate
        .as_ref()
        .expect("the add generation stamps the licence aggregate");
    assert_eq!(agg.summary, "composite(apache-2.0 AND cc-by-nc-4.0)");
    assert!(agg.flags.contains(&"non-commercial".to_string()));
    assert!(
        !agg.flags.contains(&"commercial-allowed".to_string()),
        "restrictive flags win: commercial-allowed is stripped"
    );

    // Remove it again: the aggregate returns to the single-family union.
    let opened = remove_component(&path, "extra", None, &store, None).unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let agg = last
        .license_aggregate
        .as_ref()
        .expect("the remove generation stamps the licence aggregate");
    assert_eq!(agg.summary, "apache-2.0");
    assert_eq!(agg.flags, vec!["commercial-allowed".to_string()]);

    // Every entry in the final ledger carries an aggregate.
    for e in &opened.directory.ledger.entries {
        assert!(
            e.license_aggregate.is_some(),
            "entry {} lacks an aggregate",
            e.action
        );
    }
}

#[test]
fn every_composite_change_records_a_capability_diff() {
    let root = temp_test_dir("det08");
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in ["vision.gguf", "proj.gguf", "llm.gguf"] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    store.register_approved_root("models", &ext).unwrap();

    // Create: everything is added, nothing removed.
    let path = root.join("diffs.nxm");
    let extra = blob_file(&root, "extra.bin", 0x61, 2048);
    let _ = &extra;
    let opened = create_composite(
        &path,
        "01234567-89ab-4cde-8f01-000000000019",
        chain_components(),
        vec![CompositeBinding {
            from_component: "vision".to_string(),
            to_component: "proj".to_string(),
            contract: "vision-features".to_string(),
            verified: false,
        }],
        vec![CompositePipeline {
            id: "vlm-chat".to_string(),
            capability: "image-question-answering".to_string(),
            stages: vec!["vision".to_string(), "proj".to_string(), "llm".to_string()],
        }],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let create_diff = opened.directory.ledger.entries[0]
        .capability_diff
        .as_ref()
        .expect("the create generation records a capability diff");
    assert!(create_diff.removed.is_empty());
    for line in [
        "component:vision:adapter",
        "component:proj:mm-projector",
        "component:llm:backbone",
        "binding:vision->proj:vision-features",
        "pipeline:vlm-chat:image-question-answering:vision,proj,llm",
    ] {
        assert!(
            create_diff.added.iter().any(|l| l == line),
            "create diff misses '{line}': {:?}",
            create_diff.added
        );
    }

    // Add: one component line added.
    let opened = add_component(
        &path,
        ComponentAddInput {
            id: "extra".to_string(),
            name: "Extra".to_string(),
            role: "adapter".to_string(),
            format: "bin".to_string(),
            required: false,
            view: None,
            props: BTreeMap::new(),
            tag_record: None,
            license: None,
            source: ComponentSource::PackedFile(extra),
        },
        None,
        &store,
        None,
    )
    .unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let add_diff = last.capability_diff.as_ref().expect("add records a diff");
    assert_eq!(
        add_diff.added,
        vec!["component:extra:adapter:optional".to_string()]
    );
    assert!(add_diff.removed.is_empty());

    // Remove: the same line is removed.
    let opened = remove_component(&path, "extra", None, &store, None).unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let remove_diff = last
        .capability_diff
        .as_ref()
        .expect("remove records a diff");
    assert!(remove_diff.added.is_empty());
    assert_eq!(
        remove_diff.removed,
        vec!["component:extra:adapter:optional".to_string()]
    );

    // Import: the imported pipeline appears as an added line.
    let export = export_pipelines(&path).unwrap();
    let target = root.join("target.nxm");
    create_composite(
        &target,
        "01234567-89ab-4cde-8f01-00000000001a",
        chain_components(),
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = import_pipelines(&target, &export, &store, None).unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let import_diff = last
        .capability_diff
        .as_ref()
        .expect("import records a diff");
    assert_eq!(
        import_diff.added,
        vec![
            "binding:vision->proj:vision-features".to_string(),
            "pipeline:vlm-chat:image-question-answering:vision,proj,llm".to_string()
        ]
    );

    // Rollback: the imported surface is what the rollback removes.
    let opened = rollback_composite(&target, &store, None).unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    let rollback_diff = last
        .capability_diff
        .as_ref()
        .expect("rollback records a diff");
    assert!(rollback_diff.added.is_empty());
    assert_eq!(
        rollback_diff.removed, import_diff.added,
        "rollback removes what the import added"
    );

    // Old directories without the field still parse (serde default).
    let old_entry_json = serde_json::json!({
        "generation": "1",
        "action": "create",
        "summary": "legacy",
        "identity_root_sha256": "00"
    });
    let parsed: LedgerEntry = serde_json::from_value(old_entry_json).unwrap();
    assert!(parsed.capability_diff.is_none());
}

// ----------------------------------------------------------------------------
// `UNX-CON-06`: views onto parts of a blob; `UNX-CON-07`: honest removal
// wording; `UNX-CON-10`: v1 passthrough; `UNX-FMT-12`: the named encoding
// registry surfaced.
// ----------------------------------------------------------------------------

/// The legacy `.nexus` v1 container magic (`NEXUS\x00\x01\x00`).
fn v1_magic() -> Vec<u8> {
    vec![b'N', b'E', b'X', b'U', b'S', 0x00, 0x01, 0x00]
}

/// Builds a minimal single-shard `.safetensors` file with the given tensor
/// table (payload bytes follow the header).
fn write_safetensors(path: &PathBuf, tensors: serde_json::Value, payload_len: usize) {
    let mut bytes = Vec::new();
    let hdr = serde_json::to_vec(&tensors).unwrap();
    bytes.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&hdr);
    bytes.extend(vec![0u8; payload_len]);
    fs::write(path, bytes).unwrap();
}

#[test]
fn views_honest_removals_v1_passthrough_and_registry() {
    let root = temp_test_dir("con06");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in ["vision.gguf", "proj.gguf", "llm.gguf"] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    // ---- CON-07: packed removal says the bytes stay until pruned/compacted.
    let packed_path = root.join("packed.nxm");
    let packed_components: Vec<ComponentAddInput> = chain_components()
        .into_iter()
        .enumerate()
        .map(|(i, mut c)| {
            c.source = ComponentSource::PackedFile(
                ext.join(format!("{}.gguf", ["vision", "proj", "llm"][i])),
            );
            c
        })
        .collect();
    create_composite(
        &packed_path,
        "01234567-89ab-4cde-8f01-00000000001b",
        packed_components,
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = open_composite(&packed_path).unwrap();
    let proj_sha = opened
        .directory
        .identity
        .components
        .iter()
        .find(|c| c.id == "proj")
        .unwrap()
        .blob_sha256
        .clone();
    let blob_file_path = store.blob_path(&proj_sha).unwrap();
    assert!(
        blob_file_path.exists(),
        "packed blob is on disk before removal"
    );
    let opened = remove_component(&packed_path, "proj", None, &store, None).unwrap();
    let summary = opened
        .directory
        .ledger
        .entries
        .last()
        .unwrap()
        .summary
        .clone();
    assert!(
        summary.contains("remains in the store until pruned or compacted"),
        "packed removal must be honest: {summary}"
    );
    assert!(
        blob_file_path.exists(),
        "removal must not delete packed bytes"
    );

    // ---- CON-07: linked removal says the file is untouched.
    let linked_path = root.join("linked.nxm");
    create_composite(
        &linked_path,
        "01234567-89ab-4cde-8f01-00000000001c",
        chain_components(),
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = remove_component(&linked_path, "vision", None, &store, None).unwrap();
    let summary = opened
        .directory
        .ledger
        .entries
        .last()
        .unwrap()
        .summary
        .clone();
    assert!(
        summary.contains("linked file left untouched on disk"),
        "linked removal must be honest: {summary}"
    );
    assert!(
        ext.join("vision.gguf").exists(),
        "linked file still on disk"
    );

    // ---- CON-06: views onto parts of an all-in-one checkpoint.
    let payload_len = 32usize;
    let tensors = serde_json::json!({
        "enc.embed.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
        "enc.layers.0.weight": {"dtype": "F32", "shape": [1, 2], "data_offsets": [16, 24]},
        "dec.head.weight": {"dtype": "F32", "shape": [2, 1], "data_offsets": [24, 32]},
        "__metadata__": {"format": "pt"}
    });
    let hdr_len = 8usize + serde_json::to_vec(&tensors).unwrap().len();
    let aio = ext.join("all-in-one.safetensors");
    write_safetensors(&aio, tensors, payload_len);

    // Longest-prefix match: "enc.layers" wins over "enc" for the layer tensor.
    let report = derive_blob_views(
        &aio,
        &ViewSpec {
            tensor_prefixes: vec![
                "enc".to_string(),
                "enc.layers".to_string(),
                "dec.".to_string(),
            ],
            strip_prefix: None,
        },
    )
    .unwrap();
    assert_eq!(report.storage, "shared-blob-no-copy");
    assert_eq!(report.blob_sha256, {
        let mut hasher = Sha256::new();
        std::io::copy(&mut fs::File::open(&aio).unwrap(), &mut hasher).unwrap();
        hex::encode(hasher.finalize())
    });
    let names: Vec<&str> = report.parts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["enc", "enc.layers", "dec."],
        "parts keep caller order"
    );
    assert_eq!(report.parts[0].tensors, vec!["enc.embed.weight"]);
    assert_eq!(report.parts[1].tensors, vec!["enc.layers.0.weight"]);
    assert_eq!(report.parts[2].tensors, vec!["dec.head.weight"]);
    let base = hdr_len as u64;
    assert_eq!(report.parts[0].byte_offset, base);
    assert_eq!(report.parts[0].byte_len, 16);
    assert_eq!(report.parts[1].byte_offset, base + 16);
    assert_eq!(report.parts[1].byte_len, 8);
    assert_eq!(report.parts[2].byte_offset, base + 24);
    assert_eq!(report.parts[2].byte_len, 8);

    // strip_prefix applies to part names and tensor names.
    let report = derive_blob_views(
        &aio,
        &ViewSpec {
            tensor_prefixes: vec!["enc.".to_string(), "dec.".to_string()],
            strip_prefix: Some("enc.".to_string()),
        },
    )
    .unwrap();
    assert_eq!(report.parts[0].name, "");
    assert_eq!(
        report.parts[0].tensors,
        vec!["embed.weight", "layers.0.weight"]
    );
    assert_eq!(report.parts[1].name, "dec.");
    assert_eq!(
        report.parts[0].byte_offset, base,
        "parts are ranges of the same file, not copies"
    );

    // Refusals: empty prefixes, and a prefix matching nothing.
    let err = derive_blob_views(
        &aio,
        &ViewSpec {
            tensor_prefixes: vec![],
            strip_prefix: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("at least one tensor prefix"), "{err}");
    let err = derive_blob_views(
        &aio,
        &ViewSpec {
            tensor_prefixes: vec!["nope.".to_string()],
            strip_prefix: None,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("'nope.' matches no tensor"), "{err}");

    // ---- CON-10: v1 passthrough reporting.
    let v1 = root.join("legacy.nexus");
    let mut v1_bytes = v1_magic();
    v1_bytes.extend_from_slice(b"legacy-payload");
    fs::write(&v1, &v1_bytes).unwrap();
    let report = container_passthrough_report(&v1).unwrap();
    assert_eq!(report.format, "nexus-v1");
    assert!(report.stored_bit_for_bit);
    assert!(
        report.detail.contains("never rewritten in place"),
        "{:?}",
        report.detail
    );
    let report = container_passthrough_report(&linked_path).unwrap();
    assert_eq!(report.format, "nexus-v2.1-composite");
    assert!(!report.stored_bit_for_bit);
    let junk = root.join("junk.bin");
    fs::write(&junk, b"not a container at all").unwrap();
    let report = container_passthrough_report(&junk).unwrap();
    assert_eq!(report.format, "unrecognised");

    // ---- FMT-12: the registry is surfaced.
    let reg = nexus_ollama::ggml_ternary_bridge::encoding_registry();
    let native = reg
        .iter()
        .find(|d| d.codec == "nexus:ternary-2bit-grouped")
        .unwrap();
    assert!(native.native_executable);
    assert!(!native.passthrough_bit_exact);
    let f32 = reg.iter().find(|d| d.codec == "F32").unwrap();
    assert!(f32.passthrough_bit_exact);
    let mut classes: BTreeSet<String> = BTreeSet::new();
    for d in &reg {
        classes.insert(format!("{:?}", d.size_class));
    }
    assert!(
        classes.len() >= 6,
        "every size class represented: {classes:?}"
    );
    let foreign = nexus_ollama::ggml_ternary_bridge::describe_encoding("custom-weird-codec");
    assert!(foreign.passthrough_bit_exact);
    assert!(foreign.bits_per_weight.is_none());

    // ---- CON-10: a v1 file rides inside a composite bit-for-bit and unpacks
    // unchanged with the `.nexus` extension.
    let anchor_file = blob_file(&root, "anchor.gguf", 0x77, 1024);
    let base = vec![ComponentAddInput {
        id: "anchor".to_string(),
        name: "Anchor".to_string(),
        role: "data".to_string(),
        format: "gguf".to_string(),
        required: false,
        view: None,
        props: BTreeMap::new(),
        tag_record: None,
        license: None,
        source: ComponentSource::PackedFile(anchor_file),
    }];
    let pt_container = root.join("pt.nxm");
    create_composite(
        &pt_container,
        "01234567-89ab-4cde-8f01-00000000001d",
        base,
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let opened = add_v1_passthrough(&pt_container, &v1, "legacy-model", &store, None).unwrap();
    let comp = opened
        .directory
        .identity
        .components
        .iter()
        .find(|c| c.id == "legacy-model")
        .unwrap();
    assert_eq!(comp.format, "nexus-v1");
    assert_eq!(
        comp.props.get("passthrough"),
        Some(&serde_json::json!("nexus-v1"))
    );
    assert!(
        !comp.required,
        "a passthrough component is optional by default"
    );
    let out = root.join("unpacked");
    let report = unpack_composite(&pt_container, &out, &store).unwrap();
    assert!(report
        .written
        .iter()
        .any(|c| c.component_id == "legacy-model"));
    let restored = out.join("legacy-model.nexus");
    assert_eq!(
        fs::read(&restored).unwrap(),
        v1_bytes,
        "v1 bytes survive the round trip unchanged"
    );
    // A non-v1 file is refused by name.
    let err = add_v1_passthrough(&pt_container, &junk, "bad", &store, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing the NEXUS magic"), "{err}");
}

// ----------------------------------------------------------------------------
// `UNX-CON-11`: an optional parity section per packed blob; accidental damage
// in one extent is repaired.
// ----------------------------------------------------------------------------

#[test]
fn parity_section_repairs_a_damaged_extent() {
    let root = temp_test_dir("con11");
    let ext = root.join("models");
    fs::create_dir_all(&ext).unwrap();
    for n in ["vision.gguf", "proj.gguf", "llm.gguf"] {
        fs::write(ext.join(n), vec![0x42u8; 2048]).unwrap();
    }
    let mut store = ComponentStore::open(root.join("store")).unwrap();
    store.register_approved_root("models", &ext).unwrap();

    // A packed composite with a multi-chunk blob (ingest chunk size is the
    // store default, so 2048 bytes stay one chunk; build a bigger blob for
    // several chunks by filling a larger file).
    let big = ext.join("big.gguf");
    // 20 MiB = 5 chunks at the 4 MiB default chunk size: two parity stripes.
    fs::write(&big, vec![0x5au8; 20 * 1024 * 1024]).unwrap();
    let base = vec![ComponentAddInput {
        id: "big".to_string(),
        name: "Big".to_string(),
        role: "data".to_string(),
        format: "gguf".to_string(),
        required: false,
        view: None,
        props: BTreeMap::new(),
        tag_record: None,
        license: None,
        source: ComponentSource::PackedFile(big),
    }];
    let path = root.join("parity.nxm");
    create_composite(
        &path,
        "01234567-89ab-4cde-8f01-00000000001e",
        base,
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let pre_enable = open_composite(&path).unwrap();
    let pre_eof = pre_enable.locator.logical_eof;
    let opened = pre_enable;
    let sha = opened.directory.identity.blobs[0].sha256.clone();
    let chunk_size = opened.directory.identity.blobs[0].chunk_size_bytes as u64;
    assert_eq!(chunk_size, 4_194_304, "default chunk size");
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == sha)
        .unwrap()
        .clone();
    assert!(loc.parity_offset.is_none(), "no parity before enabling");
    let blob_off: u64 = loc.offset.as_deref().unwrap().parse().unwrap();

    // Enable parity: a new generation records the section on the location.
    let opened = enable_blob_parity(&path, &sha, &store).unwrap();
    assert_eq!(
        opened.locator.generation.to_string(),
        opened.directory.profile.generation
    );
    let last = opened.directory.ledger.entries.last().unwrap();
    assert_eq!(last.action, "enable-parity");
    assert!(
        last.summary.contains("one XOR parity chunk each"),
        "{}",
        last.summary
    );
    let diff = last.capability_diff.as_ref().unwrap();
    assert!(
        diff.added.is_empty() && diff.removed.is_empty(),
        "parity is not a capability change"
    );
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == sha)
        .unwrap()
        .clone();
    let parity_off: u64 = loc.parity_offset.as_deref().unwrap().parse().unwrap();
    let parity_len: u64 = loc.parity_len.as_deref().unwrap().parse().unwrap();
    let per: u64 = loc.stripe_chunks.as_deref().unwrap().parse().unwrap();
    assert_eq!(per, 4);
    let byte_len: u64 = opened.directory.identity.blobs[0].byte_len.parse().unwrap();
    let n_chunks = byte_len.div_ceil(chunk_size) as u64;
    let stripes = n_chunks.div_ceil(per);
    assert_eq!(
        parity_len,
        stripes * chunk_size,
        "one chunk-sized parity chunk per stripe"
    );
    assert!(
        parity_off >= pre_eof,
        "parity is appended past the previous logical EOF"
    );
    assert_eq!(parity_off % 4096, 0, "parity extent is page-aligned");

    // The composite still verifies end to end.
    let opts = VerifyOptions {
        verify_all_blobs: true,
        trusted_pubkeys_hex: None,
        require_signature: false,
        allow_explicit_rollback: false,
    };
    let report = verify_composite(&path, &store, &opts).unwrap();
    assert!(
        report.valid,
        "container verifies right after enabling parity"
    );

    // A clean check reports no damage; a no-op repair advances nothing.
    let check = check_blob_parity(&path, &sha, &store).unwrap();
    assert!(check.damaged_chunks.is_empty() && check.repairable);
    let noop = repair_blob_from_parity(&path, &sha, &store).unwrap();
    assert!(!noop.generation_advanced);
    assert_eq!(noop.generation, opened.locator.generation.to_string());

    // Damage exactly one chunk inside the packed extent, in the middle of
    // the first stripe.
    let damaged_byte = blob_off + 3;
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(damaged_byte)).unwrap();
        f.write_all(&[0x5au8 ^ 0xFF]).unwrap();
    }
    let check = check_blob_parity(&path, &sha, &store).unwrap();
    assert_eq!(check.damaged_chunks, vec![0]);
    assert!(check.repairable);
    // The container no longer verifies (the packed blob digest is broken).
    let broken = verify_composite(&path, &store, &opts).unwrap();
    assert!(!broken.valid, "damaged extent must fail verification");

    // Repair from parity and confirm the container verifies again.
    let repaired = repair_blob_from_parity(&path, &sha, &store).unwrap();
    assert_eq!(repaired.repaired_chunks, vec![0]);
    assert!(repaired.generation_advanced);
    let mut restored = vec![0x5au8; 20 * 1024 * 1024];
    restored[3] = 0x5au8;
    let mut f = fs::File::open(&path).unwrap();
    f.seek(SeekFrom::Start(blob_off)).unwrap();
    let mut blob_bytes = vec![0u8; byte_len as usize];
    f.read_exact(&mut blob_bytes).unwrap();
    assert_eq!(blob_bytes, restored, "repair restored the exact bytes");
    let report = verify_composite(&path, &store, &opts).unwrap();
    assert!(report.valid, "container verifies again after repair");
    let opened = open_composite(&path).unwrap();
    let last = opened.directory.ledger.entries.last().unwrap();
    assert_eq!(last.action, "repair-blob");
    assert!(
        last.summary.contains("Repaired damaged chunk(s) [0]"),
        "{}",
        last.summary
    );
    let diff = last.capability_diff.as_ref().unwrap();
    assert!(diff.added.is_empty() && diff.removed.is_empty());

    // Two damaged chunks in one stripe exceed what XOR parity can fix.
    let chunk1_start = blob_off + chunk_size;
    let chunk2_start = blob_off + chunk_size * 2;
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(chunk1_start)).unwrap();
        f.write_all(&[0x5Bu8]).unwrap();
        f.seek(SeekFrom::Start(chunk2_start)).unwrap();
        f.write_all(&[0x5Cu8]).unwrap();
    }
    let check = check_blob_parity(&path, &sha, &store).unwrap();
    assert!(
        !check.repairable,
        "two damaged chunks in one stripe are not repairable"
    );
    let err = repair_blob_from_parity(&path, &sha, &store)
        .unwrap_err()
        .to_string();
    assert!(err.contains("restore from a verified copy"), "{err}");
    // Parity enable is refused twice and over damage.
    let err = enable_blob_parity(&path, &sha, &store)
        .unwrap_err()
        .to_string();
    assert!(err.contains("already has a parity section"), "{err}");
    // A linked blob is refused for parity.
    let linked_path = root.join("linked.nxm");
    create_composite(
        &linked_path,
        "01234567-89ab-4cde-8f01-00000000001f",
        chain_components(),
        vec![],
        vec![],
        serde_json::json!({"schema_version": 1}),
        &store,
        None,
    )
    .unwrap();
    let linked = open_composite(&linked_path).unwrap();
    let linked_sha = linked.directory.identity.blobs[0].sha256.clone();
    let err = enable_blob_parity(&linked_path, &linked_sha, &store)
        .unwrap_err()
        .to_string();
    assert!(err.contains("packed blobs only"), "{err}");
}
