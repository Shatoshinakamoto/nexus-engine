// =============================================================================
// File: crates/nexus-runtime/tests/dbrt_load.rs
// Purpose: Tests for the `.dbrt` model container (`DBRT-NX-1`): every synthetic architecture the converter and the
//          engine support is compiled to `.nexus`, packed into `.dbrt`, loaded by the native engine through the
//          normal loader, and must give bit-identical logits; unpacking back to `.nexus` must reproduce the tensor
//          bytes. Also covers every storage dtype (F16, Q8_0, Q4_0, grouped ternary), direct GGUF / safetensors
//          packing, and hostile files (bit flips, stray extents, wrong extension, other dbrt kinds).
// Inputs: synthetic models built by `nexus_ollama::synth` in a per-test scratch folder; hostile files built here.
// Security checks covered: weight bit flip refused (CWE-345, NIST SI-7), manifest bit flip refused before parsing,
//          `.nexus` name on `.dbrt` bytes refused (CWE-436), stray `t/` extent refused (CWE-20), classifier-kind
//          `.dbrt` refused as a NEXUS model (CWE-754).
// Dependencies: none beyond the workspace crates. CPU only (no GPU work).
// =============================================================================

use nexus_ollama::{
    build_synthetic_deepseek2_gguf, build_synthetic_gemma4_moe_gguf,
    build_synthetic_hybrid_safetensors, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_packed_moe_gguf, build_synthetic_qwen35_gguf,
    build_synthetic_transformer_gguf, build_synthetic_variant_gguf, compile_gguf,
    compile_safetensors, open_dbrt, open_direct, write_dbrt, write_nexus, CompileOptions,
    DirectLoadOptions, NexusFile, QuantPolicy,
};
use nexus_runtime::NexusEngine;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Per-test scratch folder under the cargo target tmp dir, removed on drop.
struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "dbrt_{label}_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts(policy: QuantPolicy) -> CompileOptions {
    CompileOptions {
        policy,
        group_size: 128,
        verify_digest: false,
    }
}

/// Logits for a fixed token sequence (token ids folded into the vocabulary).
fn logits(engine: &NexusEngine, vocab: usize) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    [5u32, 9, 3, 17, 42]
        .iter()
        .enumerate()
        .map(|(pos, &t)| {
            engine
                .forward_token(t % vocab.max(1) as u32, pos, &mut st)
                .unwrap()
        })
        .collect()
}

/// Same names, shapes, dtypes and bytes for every tensor, in the same order.
fn assert_same_tensors(a: &NexusFile, b: &NexusFile) {
    let (ma, mb) = (a.manifest(), b.manifest());
    assert_eq!(ma.tensors.len(), mb.tensors.len());
    for (x, y) in ma.tensors.iter().zip(&mb.tensors) {
        assert_eq!(
            (
                &x.name,
                &x.shape,
                x.dtype,
                x.byte_len,
                x.group_size,
                x.scales_byte_len
            ),
            (
                &y.name,
                &y.shape,
                y.dtype,
                y.byte_len,
                y.group_size,
                y.scales_byte_len
            )
        );
        assert_eq!(
            a.tensor_file_bytes(x).unwrap(),
            b.tensor_file_bytes(y).unwrap(),
            "tensor {}",
            x.name
        );
    }
    assert_eq!(ma.architecture, mb.architecture);
    assert_eq!(ma.layers, mb.layers);
    assert_eq!(ma.tokenizer, mb.tokenizer);
}

/// `.nexus` -> `.dbrt` -> engine: identical logits; `.dbrt` -> `.nexus`: identical tensors. Returns the family.
fn roundtrip(dir: &Path, nexus: &Path) -> String {
    let src = NexusFile::open(nexus).unwrap();
    let dbrt = dir.join("model.dbrt");
    let report = write_dbrt(&src, &dbrt).unwrap();
    assert_eq!(report.tensors, src.manifest().tensors.len());

    let m = open_dbrt(&dbrt).unwrap();
    m.verify_tensors().unwrap();
    assert_same_tensors(&src, m.file());

    // The engine's normal loader (magic sniffing) runs the `.dbrt` file natively.
    let vocab = src.manifest().architecture.vocab_size;
    let a = logits(&NexusEngine::load(nexus, None).unwrap(), vocab);
    let b = logits(&NexusEngine::load(&dbrt, None).unwrap(), vocab);
    assert_eq!(
        a,
        b,
        "logits differ for {}",
        src.manifest().architecture.family
    );

    let back = dir.join("back.nexus");
    write_nexus(m.file(), &back).unwrap();
    let again = NexusFile::open(&back).unwrap();
    assert!(matches!(
        again.verify_payload_digest().unwrap(),
        nexus_ollama::PayloadVerification::Verified
    ));
    assert_same_tensors(&src, &again);
    src.manifest().architecture.family.clone()
}

fn gguf_case(
    label: &str,
    build: impl Fn(&Path) -> nexus_ollama::Result<PathBuf>,
    policy: QuantPolicy,
) -> String {
    let s = Scratch::new(label);
    let src = build(&s.path().join("model.gguf")).unwrap();
    let out = s.path().join("model.nexus");
    compile_gguf(&src, &out, &opts(policy)).unwrap();
    roundtrip(s.path(), &out)
}

fn st_case(
    label: &str,
    build: impl Fn(&Path) -> nexus_ollama::Result<PathBuf>,
    policy: QuantPolicy,
) -> String {
    let s = Scratch::new(label);
    let dir = build(&s.path().join("src")).unwrap();
    let out = s.path().join("model.nexus");
    compile_safetensors(&dir, &out, &opts(policy)).unwrap();
    roundtrip(s.path(), &out)
}

#[test]
fn dense_transformer_every_dtype() {
    for p in [
        QuantPolicy::F16,
        QuantPolicy::Q8_0,
        QuantPolicy::Q4_0,
        QuantPolicy::TernaryHybrid,
    ] {
        gguf_case("dense", build_synthetic_transformer_gguf, p);
    }
}

#[test]
fn transformer_variants() {
    for fam in ["gemma2", "granite", "granitemoe"] {
        let f = gguf_case(
            fam,
            |p| build_synthetic_variant_gguf(p, fam),
            QuantPolicy::Q8_0,
        );
        assert_eq!(f, fam);
    }
}

#[test]
fn moe_architectures() {
    gguf_case(
        "packed-moe",
        build_synthetic_packed_moe_gguf,
        QuantPolicy::Q8_0,
    );
    gguf_case(
        "deepseek2",
        |p| build_synthetic_deepseek2_gguf(p, false),
        QuantPolicy::F16,
    );
    gguf_case(
        "deepseek3",
        |p| build_synthetic_deepseek2_gguf(p, true),
        QuantPolicy::F16,
    );
    st_case("moe-st", build_synthetic_moe_safetensors, QuantPolicy::F16);
}

#[test]
fn qwen35_gated_delta_variants() {
    for (moe, fused) in [(false, false), (true, false), (true, true)] {
        gguf_case(
            "qwen35",
            |p| build_synthetic_qwen35_gguf(p, moe, fused),
            QuantPolicy::F16,
        );
    }
}

#[test]
fn state_space_and_hybrid() {
    st_case("mamba", build_synthetic_mamba_safetensors, QuantPolicy::F16);
    st_case(
        "hybrid",
        build_synthetic_hybrid_safetensors,
        QuantPolicy::F16,
    );
}

#[test]
fn gemma4_moe_from_direct_load() {
    // Gemma 4 MoE runs from a direct load only (the `.nexus` converter refuses it), so pack the direct model.
    let s = Scratch::new("gemma4");
    let src = build_synthetic_gemma4_moe_gguf(&s.path().join("g.gguf")).unwrap();
    let o = DirectLoadOptions {
        transcode: QuantPolicy::F16,
        ..DirectLoadOptions::default()
    };
    let file = open_direct(&src, &o).unwrap();
    let out = s.path().join("g.dbrt");
    write_dbrt(&file, &out).unwrap();
    let vocab = file.manifest().architecture.vocab_size;
    let a = logits(&NexusEngine::from_direct_file(file, None).unwrap(), vocab);
    let b = logits(&NexusEngine::load(&out, None).unwrap(), vocab);
    assert_eq!(a, b);
    let back = s.path().join("g.nexus");
    write_nexus(open_dbrt(&out).unwrap().file(), &back).unwrap();
    assert_eq!(logits(&NexusEngine::load(&back, None).unwrap(), vocab), b);
}

#[test]
fn direct_sources_pack_and_match_direct_load() {
    // GGUF and safetensors sources are packed from a direct load: the `.dbrt` file runs exactly like the direct model.
    let s = Scratch::new("direct");
    let gguf = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let st = s.path().join("st");
    build_synthetic_moe_safetensors(&st).unwrap();
    for (i, src) in [gguf, st].iter().enumerate() {
        let file = open_direct(src, &DirectLoadOptions::default()).unwrap();
        let out = s.path().join(format!("d{i}.dbrt"));
        write_dbrt(&file, &out).unwrap();
        let vocab = file.manifest().architecture.vocab_size;
        let a = logits(&NexusEngine::from_direct_file(file, None).unwrap(), vocab);
        let b = logits(&NexusEngine::load(&out, None).unwrap(), vocab);
        assert_eq!(a, b);
    }
}

/// Packs the dense synthetic model and returns (scratch, dbrt path, file bytes).
fn packed(label: &str) -> (Scratch, PathBuf, Vec<u8>) {
    let s = Scratch::new(label);
    let src = s.path().join("model.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let nexus = s.path().join("model.nexus");
    compile_gguf(&src, &nexus, &opts(QuantPolicy::Q8_0)).unwrap();
    let dbrt = s.path().join("model.dbrt");
    write_dbrt(&NexusFile::open(&nexus).unwrap(), &dbrt).unwrap();
    let bytes = fs::read(&dbrt).unwrap();
    (s, dbrt, bytes)
}

fn header_json(bytes: &[u8]) -> (usize, serde_json::Value) {
    let h = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    (h, serde_json::from_slice(&bytes[16..16 + h]).unwrap())
}

#[test]
fn flipped_weight_byte_is_refused_by_the_engine() {
    let (_s, dbrt, mut bytes) = packed("flip");
    let (_, hdr) = header_json(&bytes);
    let tensors = hdr["tensors"].as_object().unwrap();
    let (_, e) = tensors
        .iter()
        .find(|(n, e)| n.starts_with("t/") && e["nbytes"].as_u64().unwrap() > 0)
        .unwrap();
    let off = e["offset"].as_u64().unwrap() as usize;
    bytes[off] ^= 0x01;
    fs::write(&dbrt, &bytes).unwrap();
    assert!(open_dbrt(&dbrt).unwrap().verify_tensors().is_err());
    assert!(
        NexusEngine::load(&dbrt, None).is_err(),
        "engine must refuse a modified weight"
    );
}

#[test]
fn flipped_manifest_byte_is_refused_at_open() {
    let (_s, dbrt, mut bytes) = packed("mflip");
    let (_, hdr) = header_json(&bytes);
    let off = hdr["tensors"]["nexus/manifest"]["offset"].as_u64().unwrap() as usize;
    bytes[off + 10] ^= 0x20;
    fs::write(&dbrt, &bytes).unwrap();
    let err = open_dbrt(&dbrt).err().expect("refused").to_string();
    assert!(err.contains("digest"), "{err}");
}

#[test]
fn nexus_extension_on_dbrt_bytes_is_refused() {
    let (s, _dbrt, bytes) = packed("ext");
    let disguised = s.path().join("disguised.nexus");
    fs::write(&disguised, &bytes).unwrap();
    assert!(NexusEngine::load(&disguised, None).is_err());
}

/// Rewrites the header JSON in place (it must not grow past the reserved space).
fn rewrite_header(bytes: &mut [u8], edit: impl FnOnce(&mut serde_json::Value)) {
    let (h, mut hdr) = header_json(bytes);
    edit(&mut hdr);
    let new = serde_json::to_vec(&hdr).unwrap();
    let first = hdr["tensors"]
        .as_object()
        .unwrap()
        .values()
        .map(|e| e["offset"].as_u64().unwrap())
        .min()
        .unwrap() as usize;
    assert!(16 + new.len() <= first);
    bytes[8..16].copy_from_slice(&(new.len() as u64).to_le_bytes());
    bytes[16..16 + new.len()].copy_from_slice(&new);
    for b in &mut bytes[16 + new.len()..16 + h.max(new.len())] {
        *b = 0;
    }
}

#[test]
fn other_kinds_and_stray_extents_are_refused() {
    let (_s, dbrt, bytes) = packed("kind");
    let mut b = bytes.clone();
    rewrite_header(&mut b, |h| h["meta"]["kind"] = "dbrt-cnb-tree-v1".into());
    fs::write(&dbrt, &b).unwrap();
    let err = open_dbrt(&dbrt).err().expect("refused").to_string();
    assert!(err.contains("not a NEXUS model"), "{err}");

    // Rename one weight extent so the manifest no longer names it.
    let mut b = bytes.clone();
    rewrite_header(&mut b, |h| {
        let t = h["tensors"].as_object_mut().unwrap();
        let k = t.keys().find(|k| k.starts_with("t/")).unwrap().clone();
        let v = t.remove(&k).unwrap();
        t.insert(format!("{k}x"), v);
    });
    fs::write(&dbrt, &b).unwrap();
    assert!(open_dbrt(&dbrt).is_err());

    // Truncated file: extents past the end.
    fs::write(&dbrt, &bytes[..bytes.len() - 4096]).unwrap();
    assert!(open_dbrt(&dbrt).is_err());
}

#[test]
fn output_never_overwrites_its_input() {
    let (_s, dbrt, _) = packed("alias");
    let m = open_dbrt(&dbrt).unwrap();
    assert!(write_dbrt(m.file(), &dbrt).is_err());
}
