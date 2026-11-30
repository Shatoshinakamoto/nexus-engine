//! Fuzz target: the `.nxu` update reader and verifier (roadmap NT-02,
//! `nexus_runtime::nxu`). Every byte is attacker-controlled: a file from any
//! peer. The parser, the canonical-JSON checks, the signature check, the
//! verifier against a base and the dense expansion must answer every input
//! with `Ok` or a `Refusal`, never a panic, a hang or an allocation driven by
//! an unchecked length (CWE-400, CWE-770, CWE-20).

#![no_main]

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use nexus_runtime::nxu::{self, BaseView, VerifyPolicy};

/// Fixed clock so validity windows are deterministic.
const NOW: i64 = 1_800_000_000;

/// A small in-memory base with two allowed targets.
struct Base(HashMap<&'static str, Vec<usize>>);

impl BaseView for Base {
    fn sha256(&self) -> &str {
        "abababababababababababababababababababababababababababababababab"
    }
    fn arch(&self) -> Option<&str> {
        Some("llama")
    }
    fn params(&self) -> Option<u64> {
        Some(1000)
    }
    fn shape(&self, name: &str) -> Option<Vec<usize>> {
        self.0.get(name).cloned()
    }
    fn frobenius(&self, name: &str) -> Option<f64> {
        self.0.get(name).map(|_| 10.0)
    }
}

fuzz_target!(|data: &[u8]| {
    let mut shapes = HashMap::new();
    shapes.insert("model.layers.0.self_attn.q_proj.weight", vec![16, 12]);
    shapes.insert("model.layers.0.mlp.down_proj.weight", vec![12, 16]);
    let base = Base(shapes);
    let policy = VerifyPolicy::at(NOW);
    if let Ok(p) = nxu::parse_and_authenticate(data, &policy) {
        let _ = nxu::check_against_base(data, &p, &base, &policy);
    }
    let _ = nxu::verify(data, &base, &policy);
    let _ = nxu::verified_deltas(data, &base, &policy, 1 << 16);
});
