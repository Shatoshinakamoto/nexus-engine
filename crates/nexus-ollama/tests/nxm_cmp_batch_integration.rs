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
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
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
    let mut store = ComponentStore::open(root.join("store")).unwrap();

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
        for blob in fs::read_dir(shard.unwrap().path()).unwrap() {
            let name = blob.unwrap().file_name().to_string_lossy().to_string();
            if name.len() == 64 {
                on_disk += 1;
            }
        }
    }
    assert_eq!(on_disk, 2, "three ingests of two distinct contents store two blobs");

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
    assert!(report.candidates.contains(&id3.sha256), "the unshared blob is a candidate");
    assert!(!report.candidates.contains(&id1.sha256), "the shared blob is kept");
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
    for n in ["vision.gguf", "proj.gguf", "llm.gguf", "vae.gguf", "draft.gguf"] {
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
    assert!(err.to_string().contains("unknown component 'ghost'"), "{err}");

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
        opened.directory.identity.components[0].blob_sha256,
        actual,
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
    assert!(last.summary.contains("comp"), "the ledger names the source composite");

    // An export with an unknown stage is refused and appends nothing.
    let mut bad = export.clone();
    bad.pipelines[0].stages.push("ghost".to_string());
    let err = import_pipelines(&target, &bad, &store, None).unwrap_err();
    assert!(err.to_string().contains("unknown component 'ghost'"), "{err}");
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
    for n in ["vision.gguf", "proj.gguf", "proj_v2.gguf", "vae.gguf", "draft.gguf"] {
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
    assert_eq!(open_composite(&path).unwrap().locator.generation, before.locator.generation);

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
        err.to_string().contains("do not match the directory digest"),
        "{err}"
    );
    let leftovers = fs::read_dir(&out_dir2).unwrap().count();
    assert_eq!(leftovers, 0, "no partial output survives an aborted unpack");
}
