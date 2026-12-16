//! NXDB-50 bridge test: a model that exists only as an NXDB folder compiles to exactly what its GGUF compiles to,
//! and the scratch GGUF is gone afterwards. Run with `--features nxdb`.
#![cfg(feature = "nxdb")]

use nexus_ollama::compiler::{compile_gguf, CompileOptions};
use nexus_ollama::nxdb_model::{compile_nxdb_model, compile_nxdb_model_to_dbrt, ensure_compiled, is_nxdb_model_dir};
use nexus_ollama::synth::build_synthetic_transformer_gguf;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb50-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn leftovers(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".nxdb-scratch"))
        .collect()
}

#[test]
fn nxdb_folder_compiles_identically_to_its_gguf_and_prunes_scratch() {
    let d = tmp("ident");
    let gguf = build_synthetic_transformer_gguf(&d.join("m.gguf")).unwrap();
    let folder = d.join("m.nxdb");
    nxdb::model::import_gguf(&gguf, &folder).expect("import");
    assert!(is_nxdb_model_dir(&folder));

    let opts = CompileOptions::default();
    let direct = d.join("direct.nexus");
    compile_gguf(&gguf, &direct, &opts).unwrap();
    // The GGUF is deleted: from here the NXDB folder is the only source.
    std::fs::remove_file(&gguf).unwrap();

    let via = d.join("via.nexus");
    compile_nxdb_model(&folder, &via, &opts).unwrap();
    assert_eq!(std::fs::read(&direct).unwrap(), std::fs::read(&via).unwrap(), "same bytes => same logits");
    assert!(leftovers(&d).is_empty(), "scratch must be pruned");
}

#[test]
fn nxdb_folder_to_dbrt_and_cache() {
    let d = tmp("dbrt");
    let gguf = build_synthetic_transformer_gguf(&d.join("src.gguf")).unwrap();
    let folder = d.join("m.nxdb");
    nxdb::model::import_gguf(&gguf, &folder).unwrap();
    std::fs::remove_file(&gguf).unwrap();

    let opts = CompileOptions::default();
    let out = d.join("m.dbrt");
    compile_nxdb_model_to_dbrt(&folder, &out, &opts).unwrap();
    nexus_ollama::open_dbrt(&out).unwrap().verify_tensors().unwrap();

    let cache = d.join("cache");
    let a = ensure_compiled(&folder, &cache, &opts).unwrap();
    let b = ensure_compiled(&folder, &cache, &opts).unwrap();
    assert_eq!(a, b);
    assert!(leftovers(&cache).is_empty() && leftovers(&d).is_empty());
}

#[test]
fn tampered_partition_is_refused_and_nothing_is_left_behind() {
    let d = tmp("tamper");
    let gguf = build_synthetic_transformer_gguf(&d.join("src.gguf")).unwrap();
    let folder = d.join("m.nxdb");
    nxdb::model::import_gguf(&gguf, &folder).unwrap();
    let layer = folder.join("layers").join("l00000.nxdbp");
    let mut bytes = std::fs::read(&layer).unwrap();
    // Partition: 8 magic, 4 version, 4 flags, 8 manifest length, manifest JSON, then 4096-aligned segments.
    let mlen = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
    let manifest: serde_json::Value = serde_json::from_slice(&bytes[24..24 + mlen]).unwrap();
    let off = manifest["segments"][0]["offset"].as_u64().unwrap() as usize;
    bytes[off + 3] ^= 0xFF;
    std::fs::write(&layer, bytes).unwrap();
    let out = d.join("bad.nexus");
    assert!(compile_nxdb_model(&folder, &out, &CompileOptions::default()).is_err());
    assert!(!out.exists());
    assert!(leftovers(&d).is_empty());
}
