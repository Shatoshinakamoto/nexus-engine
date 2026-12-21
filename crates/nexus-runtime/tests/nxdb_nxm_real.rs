// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_nxm_real.rs
// Security: test-only code, never shipped; checks hash-verified unpack and tamper refusal (NIST SP 800-218 PW.8,
//           NIST SI-7, CWE-345).
// Scope: NXDB-44 (nexus-database plan: "the runtime loads a model from [an NXDB store declared in a `.nxm` v2.1
//        composite] with identical logits").
// Purpose: On a real GGUF, prove the whole chain GGUF -> NXDB model folder -> `.nxm` v2.1 declared component ->
//          runtime load gives the same model:
//            - `nxdb nxm pack` (`pack_folders`) embeds the folder; `open_nxm_nxdb_model` unpacks it once (every
//              hash checked) into a content-addressed cache folder and loads it;
//            - logits for 8 tokens are bit-identical to a direct load of the GGUF and of the folder itself;
//            - a second open reuses the cache (timed), and a changed byte in the cache is refused;
//            - a byte flipped inside the `.nxm` payload is refused at unpack (nothing published).
//          Second test (PC-NXDB-44-2): a real `.nexus` v1 compiled by nexus-ollama from the same GGUF reads through
//          nxdb's read-only `NexusView` as NXDB extents: every tensor's bytes equal the engine's own `NexusFile`
//          bytes, one layer kind per manifest layer, the payload hash verifies, and a flipped payload byte fails it.
//          Prints one JSON line with sizes and times. Skipped when `NEXUS_REAL_NXDB_GGUF` is not set.
// Inputs: `NEXUS_REAL_NXDB_GGUF` (a model GGUF, read-only). Outputs: scratch files under CARGO_TARGET_TMPDIR,
//         removed on drop.
// Security controls exercised: CWE-345 / NIST SI-7 (blob, chunk-tree and member hashes; cache re-hash),
//         CWE-434 / CWE-436 (strict composite reader), CWE-459 (scratch removed).
// Dependencies: nexus_runtime, nexus_ollama, nexus_nxdb (existing path dependency).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions, NexusFile};
use nexus_runtime::direct_load::{open_nxdb_model, open_nxm_nxdb_model};
use nexus_runtime::NexusEngine;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Logits of 8 fixed token ids (positions 0..8) from `file`.
fn logits(file: NexusFile) -> Vec<Vec<f32>> {
    let e = NexusEngine::from_direct_file(file, None).expect("engine");
    let vocab = e.tokenizer().vocab_size().max(1) as u32;
    let mut st = e.new_state().unwrap();
    [5u32, 9, 3, 17, 42, 7, 11, 13]
        .iter()
        .enumerate()
        .map(|(pos, t)| e.forward_token(t % vocab, pos, &mut st).unwrap())
        .collect()
}

/// Size of every regular file under `dir`.
fn bytes_under(dir: &Path) -> u64 {
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        n += if m.is_dir() {
            bytes_under(&e.path())
        } else {
            m.len()
        };
    }
    n
}

#[test]
fn a_model_loads_from_an_nxdb_component_of_an_nxm_with_identical_logits() {
    let Some(gguf) = std::env::var_os("NEXUS_REAL_NXDB_GGUF").map(PathBuf::from) else {
        eprintln!("skipped: NEXUS_REAL_NXDB_GGUF not set");
        return;
    };
    let base =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nxdb44-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _scratch = Scratch(base.clone());
    let opts = DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    };

    // GGUF -> NXDB model folder -> .nxm v2.1 with the folder as a declared component.
    let folder = base.join("model.nxdbm");
    nexus_nxdb::model::import_gguf(&gguf, &folder).expect("import");
    let nxm = base.join("model.nxm");
    let t = Instant::now();
    let rep = nexus_nxdb::nxm_interop::pack_folders(
        &[nexus_nxdb::nxm_interop::FolderInput {
            id: "model".into(),
            name: "model".into(),
            folder: folder.clone(),
        }],
        "0f6d4f6e-7a44-4c1b-9b3e-4e58c0d1a044",
        &nxm,
        &nexus_nxdb::nxm_interop::Limits::default(),
    )
    .expect("pack");
    let pack_s = t.elapsed().as_secs_f64();

    let want = logits(open_direct(&gguf, &opts).expect("gguf"));
    let from_folder = logits(open_nxdb_model(&folder, &opts).expect("folder"));
    assert!(from_folder == want, "folder logits differ from the GGUF");

    let cache = base.join("cache");
    let t = Instant::now();
    let first = open_nxm_nxdb_model(&nxm, "model", &cache, &opts).expect("first open from .nxm");
    let first_s = t.elapsed().as_secs_f64();
    assert!(
        logits(first) == want,
        "logits from the .nxm component differ from the GGUF"
    );
    let t = Instant::now();
    let again = open_nxm_nxdb_model(&nxm, "model", &cache, &opts).expect("cached open");
    let again_s = t.elapsed().as_secs_f64();
    assert!(
        logits(again) == want,
        "logits from the cached folder differ"
    );

    // A missing component is refused.
    assert!(open_nxm_nxdb_model(&nxm, "nope", &cache, &opts).is_err());

    // A changed byte in the cache folder is refused, never trusted.
    let cached = std::fs::read_dir(&cache)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let model_file = cached.join("model.nxdbp");
    let mut b = std::fs::read(&model_file).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    std::fs::write(&model_file, &b).unwrap();
    assert!(
        open_nxm_nxdb_model(&nxm, "model", &cache, &opts).is_err(),
        "a changed cache must be refused"
    );

    // A byte flipped inside the .nxm payload is refused at unpack, and nothing is published.
    let bad = base.join("bad.nxm");
    let mut nb = std::fs::read(&nxm).unwrap();
    let mid = (rep.file_bytes / 2) as usize;
    nb[mid] ^= 0x40;
    std::fs::write(&bad, &nb).unwrap();
    let cache2 = base.join("cache2");
    assert!(
        open_nxm_nxdb_model(&bad, "model", &cache2, &opts).is_err(),
        "a changed .nxm must be refused"
    );
    assert!(
        std::fs::read_dir(&cache2).map(|d| d.count()).unwrap_or(0) == 0,
        "nothing published"
    );

    println!(
        "{}",
        serde_json::json!({
            "model": gguf.file_name().unwrap().to_string_lossy(),
            "gguf_bytes": std::fs::metadata(&gguf).unwrap().len(),
            "folder_bytes": bytes_under(&folder),
            "nxm_bytes": rep.file_bytes,
            "pack_s": (pack_s * 100.0).round() / 100.0,
            "first_open_s (unpack + verify + load)": (first_s * 100.0).round() / 100.0,
            "cached_open_s (rehash + load)": (again_s * 100.0).round() / 100.0,
            "logits_bit_identical_to_gguf": true,
            "tokens": 8,
        })
    );
}

#[test]
fn a_real_nexus_file_reads_as_nxdb_extents() {
    let Some(gguf) = std::env::var_os("NEXUS_REAL_NXDB_GGUF").map(PathBuf::from) else {
        eprintln!("skipped: NEXUS_REAL_NXDB_GGUF not set");
        return;
    };
    let base =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nxdb44b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let _scratch = Scratch(base.clone());
    let nexus = base.join("model.nexus");
    let opts = nexus_ollama::CompileOptions {
        policy: nexus_ollama::QuantPolicy::Q8_0,
        ..nexus_ollama::CompileOptions::default()
    };
    nexus_ollama::compile_gguf(&gguf, &nexus, &opts).expect("compile .nexus");

    let engine_file = nexus_ollama::NexusFile::open(&nexus).expect("engine opens .nexus");
    let view =
        nexus_nxdb::nxm_interop::NexusView::open(&nexus).expect("NexusView opens a real .nexus");
    let m = engine_file.manifest();
    assert_eq!(
        view.layer_kinds.len(),
        m.layers.len(),
        "one layer kind per manifest layer"
    );
    assert_eq!(view.extents.len(), m.tensors.len(), "one extent per tensor");
    let mut checked = 0u64;
    for t in &m.tensors {
        let got = view.read_extent(&t.name, 1 << 32).expect("extent");
        assert!(
            got == engine_file.tensor_bytes(t).unwrap(),
            "bytes differ for {}",
            t.name
        );
        checked += got.len() as u64;
    }
    let with_layer = view.extents.iter().filter(|e| e.layer.is_some()).count();
    assert_eq!(
        view.verify_payload().unwrap(),
        Some(true),
        "payload hash verifies"
    );

    // A flipped byte inside the payload fails the payload check (the one integrity check `.nexus` offers).
    let first = view.extents.iter().map(|e| e.offset).min().unwrap() as usize;
    let mut b = std::fs::read(&nexus).unwrap();
    b[first + 7] ^= 1;
    let bad = base.join("bad.nexus");
    std::fs::write(&bad, &b).unwrap();
    let bad_view = nexus_nxdb::nxm_interop::NexusView::open(&bad).expect("structure is unchanged");
    assert_eq!(
        bad_view.verify_payload().unwrap(),
        Some(false),
        "a changed payload must fail"
    );
    println!(
        "{}",
        serde_json::json!({
            "model": gguf.file_name().unwrap().to_string_lossy(),
            "nexus_bytes": std::fs::metadata(&nexus).unwrap().len(),
            "family": view.family,
            "layers": view.layer_kinds.len(),
            "tensors": view.extents.len(),
            "tensors_named_by_a_layer": with_layer,
            "tensor_bytes_identical_to_engine": checked,
        })
    );
}
