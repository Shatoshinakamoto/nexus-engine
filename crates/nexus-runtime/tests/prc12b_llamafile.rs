// =============================================================================
// prc12b_llamafile.rs — PRC-12b (NFL-5): load the GGUF weights inside a llamafile in place
// =============================================================================
//
// Purpose: proves that a llamafile (program + ZIP with a STORED `.gguf` member) loads to exactly the same weights
//          and the same greedy tokens as the plain GGUF, without running the program part, and that the runtime
//          lists llamafiles only when `NEXUS_DIRECT_LLAMAFILE=1`.
// Real-file check: set `NEXUS_TEST_LLAMAFILE_DIR` to a folder holding one `*.gguf` and the `*.llamafile` built from
//          it (e.g. mofosyne/TinyLLama-v0-5M-F16-llamafile, Apache-2.0); without it that test only prints "skipped".
// Security checks covered: odd (non page-aligned) member offsets map correctly; the program part is never executed
//          (the fixture's program bytes are not valid code and the file is not executable).
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use nexus_ollama::llamafile::{build_stored_zip, find_gguf_member};
use nexus_ollama::{build_synthetic_transformer_gguf, open_direct, DirectLoadOptions, NexusFile};
use nexus_runtime::{GenParams, GenSession, NexusEngine, SpecOptions};
use std::fs;
use std::path::{Path, PathBuf};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> Scratch {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("prc12b_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    Scratch(p)
}

fn run(mut s: GenSession<'_>) -> Vec<u32> {
    while s.needs_prefill() {
        s.prefill(64).unwrap();
    }
    let mut ids = Vec::new();
    let mut cb = |t: u32, _: &str| {
        ids.push(t);
        true
    };
    for _ in 0..16 {
        if s.is_done() {
            break;
        }
        s.step(&mut cb).unwrap();
    }
    ids
}

/// Every tensor of `a` has the same name, dtype, shape and bytes in `b`.
fn same_weights(a: &NexusFile, b: &NexusFile) -> usize {
    let (ma, mb) = (a.manifest(), b.manifest());
    assert_eq!(ma.tensors.len(), mb.tensors.len());
    for (ta, tb) in ma.tensors.iter().zip(&mb.tensors) {
        assert_eq!(ta.name, tb.name);
        assert_eq!(ta.dtype, tb.dtype);
        assert_eq!(ta.shape, tb.shape);
        assert_eq!(
            a.tensor_bytes(ta).unwrap(),
            b.tensor_bytes(tb).unwrap(),
            "tensor {}",
            ta.name
        );
    }
    ma.tensors.len()
}

fn greedy(path: &Path, prompt: &[u32]) -> Vec<u32> {
    let engine = NexusEngine::load(path, Some(512)).unwrap();
    let p = GenParams {
        max_tokens: 16,
        temperature: 0.0,
        seed: 1,
        repetition_penalty: 1.0,
        ..GenParams::default()
    };
    run(engine
        .begin_session(prompt.to_vec(), &p, SpecOptions::off())
        .unwrap())
}

fn compare_pair(gguf: &Path, llamafile: &Path, prompt: &[u32]) -> (usize, Vec<u32>) {
    let opts = DirectLoadOptions::default();
    let a = open_direct(gguf, &opts).unwrap();
    let b = open_direct(llamafile, &opts).unwrap();
    let n = same_weights(&a, &b);
    let ta = greedy(gguf, prompt);
    let tb = greedy(llamafile, prompt);
    assert!(!ta.is_empty());
    assert_eq!(ta, tb, "same greedy tokens from the GGUF and the llamafile");
    (n, ta)
}

#[test]
fn synthetic_llamafile_loads_the_same_weights_and_tokens() {
    std::env::set_var("NEXUS_DIRECT_LOAD", "1");
    let s = scratch("syn");
    let gguf = s.0.join("dense.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let bytes = fs::read(&gguf).unwrap();
    // A 4,099-byte "program" so the member starts at an odd, non page-aligned offset.
    let mut prefix = b"MZqFpD='\n".to_vec();
    prefix.resize(4099, b'#');
    for zip64 in [false, true] {
        let lf = s.0.join(format!("dense-{zip64}.llamafile"));
        fs::write(
            &lf,
            build_stored_zip(
                &prefix,
                &[(".args", b"-m\ndense.gguf\n", 0), ("dense.gguf", &bytes, 0)],
                true,
                zip64,
            ),
        )
        .unwrap();
        let m = find_gguf_member(&lf).unwrap();
        assert_ne!(
            m.offset % 4096,
            0,
            "member offset is deliberately unaligned"
        );
        let (n, _) = compare_pair(&gguf, &lf, &[3, 17, 42, 9, 5]);
        assert!(n > 0);
    }
}

#[test]
fn runtime_lists_llamafiles_only_when_opted_in() {
    let s = scratch("list");
    let gguf = s.0.join("src.bin");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let bytes = fs::read(&gguf).unwrap();
    let _ = fs::remove_file(&gguf);
    fs::write(
        s.0.join("tiny.llamafile"),
        build_stored_zip(b"MZ", &[("tiny.gguf", &bytes, 0)], true, false),
    )
    .unwrap();
    std::env::remove_var("NEXUS_DIRECT_LLAMAFILE");
    assert!(!nexus_runtime::direct_load::list_direct_models(&s.0)
        .iter()
        .any(|m| m.name == "tiny"));
    std::env::set_var("NEXUS_DIRECT_LLAMAFILE", "1");
    let listed = nexus_runtime::direct_load::list_direct_models(&s.0);
    assert!(
        listed
            .iter()
            .any(|m| m.name == "tiny" && m.label == "tiny.llamafile"),
        "{listed:?}"
    );
    std::env::remove_var("NEXUS_DIRECT_LLAMAFILE");
}

#[test]
fn real_llamafile_matches_its_gguf_when_provided() {
    std::env::set_var("NEXUS_DIRECT_LOAD", "1");
    let Some(dir) = std::env::var_os("NEXUS_TEST_LLAMAFILE_DIR") else {
        eprintln!("skipped: NEXUS_TEST_LLAMAFILE_DIR not set");
        return;
    };
    let dir = PathBuf::from(dir);
    let pick = |ext: &str| {
        fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
            .unwrap_or_else(|| panic!("no .{ext} in NEXUS_TEST_LLAMAFILE_DIR"))
    };
    let (gguf, lf) = (pick("gguf"), pick("llamafile"));
    let m = find_gguf_member(&lf).unwrap();
    let (n, tokens) = compare_pair(&gguf, &lf, &[1, 450, 4996, 2381]);
    println!(
        "real llamafile: member '{}' at offset {} ({} bytes); {} tensors byte-identical; greedy tokens {:?}",
        m.name, m.offset, m.len, n, tokens
    );
}
