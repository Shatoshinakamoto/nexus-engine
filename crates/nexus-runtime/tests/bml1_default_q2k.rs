//! @security NIST SP 800-53 SI-10 / SI-7, OWASP ASVS L2 V5.1, CWE-20, CWE-704.
//! tests/bml1_default_q2k.rs -- BML-1: which GGUF files run on their stored low-bit blocks by default, and how to go
//! back (`nexus-ollama` `native_weights.rs`).
//!
//! Purpose: on a small model with the block mixture of a real `Q2_K` file, checked through the loader the server uses:
//!   1. without any switch the file runs in place, bit for bit as with both switches on, and holds the fewest bytes;
//!   2. `NEXUS_LOWBIT_NATIVE=0` alone gives the older Q8_0 copy of every tensor, `NEXUS_KQUANT_NATIVE=0` only of the
//!      K-quant tensors;
//!   3. a file whose main type is not `Q2_K` is still copied, and conversions never keep a low-bit type (CWE-704);
//!   4. the memory prediction (`fit_facts`) names the bytes each of these loads really holds.
//!
//! On a CPU without AVX2 the default is the copy; the test then expects that. Security: no network; files go to the
//! build's own temp folder; the environment is changed inside this single test function only.

use nexus_ollama::{
    build_synthetic_lowbit_gguf, open_gguf_direct, DirectLoadOptions, GgmlType, NexusFile,
    QuantPolicy,
};
use nexus_runtime::direct_load::DirectLoadSettings;
use nexus_runtime::fit_facts::{model_facts, RuntimeLayout};
use nexus_runtime::NexusEngine;
use std::collections::BTreeSet;
use std::path::Path;

const LOWBIT: &str = "NEXUS_LOWBIT_NATIVE";
const KQUANT: &str = "NEXUS_KQUANT_NATIVE";

/// Storage types of the matrices of a loaded file (the F32 norm vectors are the same in every load).
fn types(file: &NexusFile) -> BTreeSet<&'static str> {
    let m = file.manifest();
    let matrices = m.tensors.iter().filter(|t| t.shape.len() == 2);
    matrices.map(|t| t.dtype.as_str()).collect()
}

/// Loads `path` as the server does, with the two switches set as given, and checks the memory prediction.
fn serve(path: &Path, lowbit: Option<&str>, kquant: Option<&str>) -> NexusFile {
    for (name, value) in [(LOWBIT, lowbit), (KQUANT, kquant)] {
        match value {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        }
    }
    let file = open_gguf_direct(path, None, &DirectLoadSettings::default().options()).unwrap();
    let held: u64 = file.manifest().tensors.iter().map(|t| t.byte_len).sum();
    let predicted = model_facts(path, RuntimeLayout::Nexus).unwrap();
    assert_eq!(predicted.resident_bytes, held, "{lowbit:?} {kquant:?}");
    std::env::remove_var(LOWBIT);
    std::env::remove_var(KQUANT);
    file
}

/// Logits of a short fixed prompt, as raw bits.
fn logits(file: NexusFile) -> Vec<f32> {
    let engine = NexusEngine::from_direct_file(file, None).unwrap();
    let mut st = engine.new_state().unwrap();
    let mut out = Vec::new();
    for (pos, tok) in [1u32, 40, 7, 99, 15].into_iter().enumerate() {
        out.extend(engine.forward_token(tok, pos, &mut st).unwrap());
    }
    out
}

/// Largest difference, as a share of the range of `b`.
fn distance(a: &[f32], b: &[f32]) -> f32 {
    let (lo, hi) = b
        .iter()
        .fold((f32::MAX, f32::MIN), |(l, h), &x| (l.min(x), h.max(x)));
    let worst = a.iter().zip(b).map(|(x, y)| (x - y).abs());
    worst.fold(0.0, f32::max) / (hi - lo)
}

#[test]
fn q2k_files_run_in_place_by_default_and_one_switch_goes_back() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bml1_default_q2k");
    std::fs::create_dir_all(&dir).unwrap();
    let q2 = dir.join("main-q2k.gguf");
    let q3 = dir.join("main-q3k.gguf");
    build_synthetic_lowbit_gguf(&q2, GgmlType::Q2_K).unwrap();
    build_synthetic_lowbit_gguf(&q3, GgmlType::Q3_K).unwrap();
    let stored = BTreeSet::from(["Q2_K", "Q3_K", "Q4_K", "Q6_K"]);
    let copied = BTreeSet::from(["Q8_0"]);
    let fast_cpu = nexus_ternary_kernels::mount_probe::avx2_trusted();

    // 1. The default is the measured setting: every tensor in place, the same answers as with both switches on.
    let default = serve(&q2, None, None);
    let switched = serve(&q2, Some("1"), Some("1"));
    assert_eq!(types(&switched), stored);
    assert_eq!(switched.owned_bytes(), 0, "nothing is copied into RAM");
    let expected = if fast_cpu { &stored } else { &copied };
    assert_eq!(&types(&default), expected);

    // 2. The way back, and the K-quant switch on its own. An unknown value means off (CWE-20).
    let back = serve(&q2, Some("0"), None);
    assert_eq!(types(&back), copied);
    assert_eq!(types(&serve(&q2, Some("yes"), None)), copied);
    let k_off = types(&serve(&q2, None, Some("0")));
    if fast_cpu {
        assert_eq!(k_off, BTreeSet::from(["Q2_K", "Q3_K", "Q8_0"]));
        assert!(default.owned_bytes() == 0 && back.owned_bytes() > 0);
    }

    // 3. A main type without its own measurement is copied unless the switches ask, and a conversion of either file
    //    never holds a type that older readers do not know.
    assert_eq!(types(&serve(&q3, None, None)), copied);
    assert_eq!(
        types(&serve(&q3, Some("1"), None)),
        BTreeSet::from(["Q3_K", "Q8_0"])
    );
    let convert = open_gguf_direct(&q2, None, &DirectLoadOptions::default()).unwrap();
    assert_eq!(types(&convert), copied);

    // The answers: the default equals the switches bit for bit, the way back equals the plain Q8_0 copy bit for bit,
    // and in place is closer than that copy to the weights as stored (an F16 copy of the decoded blocks).
    let f16 = DirectLoadOptions {
        transcode: QuantPolicy::F16,
        ..DirectLoadOptions::default()
    };
    let reference = logits(open_gguf_direct(&q2, None, &f16).unwrap());
    let (default, switched) = (logits(default), logits(switched));
    let (back, convert) = (logits(back), logits(convert));
    if fast_cpu {
        assert_eq!(default, switched);
    }
    assert_eq!(back, convert);
    let (near, far) = (distance(&switched, &reference), distance(&back, &reference));
    assert!(near < far && near < 1e-2, "in place {near}, copy {far}");
    let _ = std::fs::remove_dir_all(&dir);
}
