// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_close.rs
// @security NIST SP 800-53 SI-10 / SA-11 / AU-10 / CM-3, NIST SSDF PW.8, OWASP ASVS L2 V5.1,
//           CWE-20 / CWE-74 / CWE-119 / CWE-345 / CWE-400 / CWE-682
// Purpose: FM-V contract tests for the Domain IX / X base capabilities closed on 2026-12-08
//          (CAP-330, 335, 336, 343, 352, 355, 370, 388, 395). Each test compares the feature
//          against an independent reference: rustc's own diagnostics (CAP-330), a plain
//          full forward pass (CAP-335), the scalar kernel (CAP-352), `cargo metadata`
//          (CAP-370), the published FIM prompt formats (CAP-343), or adversarial edits. The
//          FIRST doc line of each test names the CAP ids it verifies (FM-V rule).
// Scope:   contract level on synthetic or repository data; not a speed or model-quality claim.
// Inputs:  synthetic data, this repository's manifests and logs (read-only), temp files.
// Dependencies: the crate under test, serde_json, reqwest/tokio/axum (dev-dependencies), and
//          the `rustc` / `cargo` on PATH (the toolchain that builds this test).
// =============================================================================

use nexus_runtime::fourth_mode_assurance::*;
use nexus_runtime::fourth_mode_decode_controls::*;
use nexus_runtime::fourth_mode_type_trap::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn xs(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_fmv_close_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ---------------------------------------------------------------------------- CAP-330

const TWIN_SRC: &str = r#"pub struct NexusStore { pub path: String, pub open: bool }
impl NexusStore {
    pub fn open_in_memory() -> Result<Self, String> { Ok(NexusStore { path: String::new(), open: true }) }
    pub fn artifact_exists(&self, id: &str) -> bool { !id.is_empty() && self.open }
    pub fn get_artifact(&self, id: &str) -> Option<String> { if id.is_empty() { None } else { Some(self.path.clone()) } }
    pub fn put_artifact(&mut self, id: &str, b: &[u8]) -> usize { id.len() + b.len() }
}
pub struct Ledger { pub entries: Vec<u32>, pub sealed: bool }
impl Ledger {
    pub fn new() -> Self { Ledger { entries: Vec::new(), sealed: false } }
    pub fn push(&mut self, v: u32) { self.entries.push(v) }
    pub fn total(&self) -> u64 { self.entries.iter().map(|&v| v as u64).sum() }
}
pub enum Mode { Fast, Exact }
"#;

fn mutate(name: &str, r: &mut impl FnMut() -> u64) -> String {
    let mut c: Vec<char> = name.chars().collect();
    match r() % 3 {
        0 if c.len() > 3 => {
            let i = 1 + (r() as usize) % (c.len() - 2);
            c.remove(i);
        }
        1 => c.push('s'),
        _ => {
            let i = (r() as usize) % (c.len() - 1);
            c.swap(i, i + 1);
            if c.iter().collect::<String>() == name {
                c.push('x');
            }
        }
    }
    c.into_iter().collect()
}

/// rustc's E0599 / E0609 / E0599-variant error lines for a generated body appended to the twin.
fn rustc_error_lines(body: &str, dir: &Path, k: usize) -> BTreeSet<usize> {
    let src = format!("{TWIN_SRC}#[allow(unused)]\npub fn run() {{\n{body}}}\n");
    let offset = TWIN_SRC.lines().count() + 2;
    let f = dir.join(format!("gen{k}.rs"));
    std::fs::write(&f, &src).unwrap();
    let out = std::process::Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "--emit=metadata",
            "-A",
            "warnings",
            "--error-format=json",
            "-o",
        ])
        .arg(dir.join(format!("gen{k}.rmeta")))
        .arg(&f)
        .output()
        .expect("rustc on PATH");
    let mut lines = BTreeSet::new();
    for l in String::from_utf8_lossy(&out.stderr).lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        if v["level"] != "error" {
            continue;
        }
        let Some(code) = v["code"]["code"].as_str() else {
            continue;
        };
        assert!(
            matches!(code, "E0599" | "E0609"),
            "unexpected rustc error {code}: {}",
            v["message"]
        );
        let ln = v["spans"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["is_primary"] == true)
            .unwrap()["line_start"]
            .as_u64()
            .unwrap() as usize;
        lines.insert(ln - offset);
    }
    lines
}

/// CAP-330: incremental type trap. For 40 random generated function bodies over a project
/// twin (method calls, associated functions, enum variants and fields, about a third with a
/// mistyped name, fed in random chunks), the lines the checker traps are exactly the lines
/// where rustc reports "no method / associated item / field" (E0599 / E0609), each trap is
/// raised as soon as its statement closes (before any later line is fed), suggestions name
/// the real member, and the real NexusStore twin (crates/nexus-store) suggests
/// `artifact_exists` for a hallucinated `artifact_exist`.
#[test]
fn cap330_type_trap_matches_rustc_and_fires_on_the_line() {
    let mut twin = ProjectTwin::new();
    twin.index_source("src/store.rs", TWIN_SRC).unwrap();
    assert!(twin.types["NexusStore"].methods.contains("artifact_exists"));
    assert!(twin.types["NexusStore"].assoc.contains("open_in_memory"));
    assert_eq!(
        twin.types["NexusStore"].returns["open_in_memory"],
        "NexusStore"
    );
    assert!(twin.types["Ledger"].fields.contains("sealed"));
    assert!(twin.types["Mode"].assoc.contains("Exact"));
    let dir = tmp("cap330");
    let mut r = xs(330);
    let store_methods = [
        ("artifact_exists", "(\"a\")"),
        ("get_artifact", "(\"a\")"),
        ("put_artifact", "(\"a\", b\"x\")"),
    ];
    let ledger_methods = [("push", "(3)"), ("total", "()")];
    let mut trapped_total = 0;
    for k in 0..40 {
        let mut body = String::from("    let mut store = NexusStore::open_in_memory().unwrap();\n    let mut ledger = Ledger::new();\n");
        let mut expect_names: BTreeMap<usize, String> = BTreeMap::new();
        for _ in 0..(4 + r() % 10) {
            let typo = r().is_multiple_of(3);
            let line_no = body.lines().count() + 1;
            let (stmt, real) = match r() % 5 {
                0 | 1 => {
                    let (m, a) = store_methods[(r() % 3) as usize];
                    let n = if typo {
                        mutate(m, &mut r)
                    } else {
                        m.to_string()
                    };
                    (format!("    let _ = store.{n}{a};\n"), (n, m))
                }
                2 => {
                    let (m, a) = ledger_methods[(r() % 2) as usize];
                    let n = if typo {
                        mutate(m, &mut r)
                    } else {
                        m.to_string()
                    };
                    (format!("    let _ = ledger.{n}{a};\n"), (n, m))
                }
                3 => {
                    let f = if r().is_multiple_of(2) {
                        "path"
                    } else {
                        "open"
                    };
                    let n = if typo {
                        mutate(f, &mut r)
                    } else {
                        f.to_string()
                    };
                    (format!("    let _ = &store.{n};\n"), (n, f))
                }
                _ => {
                    let v = if r().is_multiple_of(2) {
                        "Fast"
                    } else {
                        "Exact"
                    };
                    let n = if typo {
                        mutate(v, &mut r)
                    } else {
                        v.to_string()
                    };
                    (format!("    let _m = Mode::{n};\n"), (n, v))
                }
            };
            if typo {
                expect_names.insert(line_no, real.1.to_string());
            }
            body.push_str(&stmt);
        }
        let reference = rustc_error_lines(&body, &dir, k);
        // Feed in random chunks; every trap must arrive no later than the chunk that closes its
        // statement, i.e. before any byte of the next line is fed.
        let mut ck = TypeTrapChecker::new(&twin);
        let bytes = body.as_bytes();
        let mut i = 0;
        let mut fired: BTreeMap<usize, (usize, usize, Vec<String>)> = BTreeMap::new();
        while i < bytes.len() {
            let mut j = (i + 1 + (r() as usize) % 17).min(bytes.len());
            while !body.is_char_boundary(j) {
                j += 1;
            }
            for t in ck.push(&body[i..j]).unwrap() {
                fired.insert(t.line, (i, j, t.suggestions.clone()));
                assert!(t.interrupt().starts_with("<TYPE_TRAP: "));
            }
            i = j;
        }
        let ours: BTreeSet<usize> = fired.keys().cloned().collect();
        assert_eq!(ours, reference, "body {k}:\n{body}");
        for (line, (from, to, sugg)) in &fired {
            // The trap comes back from the very push that delivered the `;` closing that line.
            let end_of_line: usize = body.lines().take(*line).map(|l| l.len() + 1).sum();
            let semi = end_of_line - 2;
            assert_eq!(body.as_bytes()[semi], b';');
            assert!(
                *from <= semi && semi < *to,
                "trap for line {line} came late"
            );
            if let Some(real) = expect_names.get(line) {
                assert_eq!(sugg.first(), Some(real), "suggestion for line {line}");
            }
        }
        trapped_total += ours.len();
    }
    assert!(
        trapped_total >= 20,
        "the corpus must contain real mistakes ({trapped_total})"
    );

    // The real project twin.
    let lib = std::fs::read_to_string(repo_root().join("crates/nexus-store/src/lib.rs")).unwrap();
    let mut real = ProjectTwin::new();
    real.index_source("crates/nexus-store/src/lib.rs", &lib)
        .unwrap();
    let mut ck = TypeTrapChecker::new(&real);
    let gen = "let store = NexusStore::open_in_memory()?;\nlet a = store.get_artifact(\"art_1\", 0)?;\nlet ok = store.artifact_exist(\"art_1\", 0)?;\n";
    let t = ck.push(gen).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].line, 3);
    assert_eq!(
        t[0].interrupt(),
        "<TYPE_TRAP: method artifact_exist not found on NexusStore; did you mean artifact_exists?>"
    );
    assert_eq!(
        t[0].defined_in,
        vec!["crates/nexus-store/src/lib.rs".to_string()]
    );
}

// ---------------------------------------------------------------------------- CAP-335 / 336

struct Synth {
    dim: usize,
    layers: Vec<Vec<f32>>, // per layer, dim x dim
    unembed: Vec<f32>,     // vocab x dim
    vocab: usize,
}

impl Synth {
    fn new(seed: u64, dim: usize, n: usize, vocab: usize) -> Self {
        let mut r = xs(seed);
        let mut f = move || ((r() % 2001) as f32 / 1000.0 - 1.0) * 0.3;
        Self {
            dim,
            layers: (0..n)
                .map(|_| (0..dim * dim).map(|_| f()).collect())
                .collect(),
            unembed: (0..vocab * dim).map(|_| f() * 3.0).collect(),
            vocab,
        }
    }
}

impl PonderStack for Synth {
    fn n_layers(&self) -> usize {
        self.layers.len()
    }
    fn layer(&self, l: usize, h: &mut [f32]) {
        // Residual tanh layer; dimension 0 is a "difficulty" channel the layers leave alone.
        let w = &self.layers[l];
        let x: Vec<f32> = h.to_vec();
        for i in 1..self.dim {
            let s: f32 = (0..self.dim)
                .map(|j| w[i * self.dim + j] * x[j].tanh())
                .sum();
            h[i] += s / (1.0 + l as f32);
        }
    }
    fn halt_confidence(&self, l: usize, h: &[f32]) -> f32 {
        if h[0].is_nan() {
            return f32::NAN;
        }
        // Easy tokens (small h[0]) become confident early; hard ones never.
        1.0 / (1.0 + (-(l as f32 - 10.0 * h[0])).exp())
    }
    fn think(&self, h: &mut [f32]) {
        // A recurrent step that sharpens towards the current argmax direction.
        let lg = self.logits(h);
        let (top, _) =
            lg.iter().enumerate().fold(
                (0, f32::NEG_INFINITY),
                |a, (i, &v)| if v > a.1 { (i, v) } else { a },
            );
        for i in 1..self.dim {
            h[i] += 0.8 * self.unembed[top * self.dim + i];
        }
    }
    fn logits(&self, h: &[f32]) -> Vec<f32> {
        (0..self.vocab)
            .map(|t| {
                (1..self.dim)
                    .map(|i| self.unembed[t * self.dim + i] * h[i])
                    .sum()
            })
            .collect()
    }
}

/// CAP-335 CAP-336: H_halt early exit and deep ponder. With early exit disabled every token runs
/// all layers and matches an independent full forward pass bit for bit; with tau = 0.9 easy
/// tokens leave after the H_halt gate fires (never before layer 4) and their logits equal the
/// output head applied to the hidden state at that layer, hard tokens run every layer, and a
/// NaN halt signal never skips. High-entropy tokens ponder 1..P_max recurrent steps and end
/// with lower entropy; low-entropy tokens do not ponder; repeated runs are identical.
#[test]
fn cap335_336_early_exit_and_ponder_controller() {
    let s = Synth::new(335, 12, 16, 40);
    let mut r = xs(336);
    let mut saved = 0usize;
    let mut pondered = 0usize;
    for k in 0..300 {
        let mut h: Vec<f32> = (0..12)
            .map(|_| (r() % 2001) as f32 / 1000.0 - 1.0)
            .collect();
        h[0] = if k % 2 == 0 {
            0.2 + (r() % 100) as f32 / 1000.0
        } else {
            3.0
        };
        // Reference: full forward.
        let mut full = h.clone();
        for l in 0..16 {
            s.layer(l, &mut full);
        }
        let mut a = h.clone();
        let no_exit = PonderConfig {
            tau_exit: 2.0,
            min_exit_layer: 4,
            ponder_entropy: f32::INFINITY,
            p_max: 0,
        };
        let t = ponder_decode_step(&s, &no_exit, &mut a).unwrap();
        assert_eq!(t.layers_run, 16);
        assert!(!t.exited_early);
        assert_eq!(t.logits, s.logits(&full));

        let cfg = PonderConfig {
            tau_exit: 0.9,
            min_exit_layer: 4,
            ponder_entropy: f32::INFINITY,
            p_max: 0,
        };
        let mut b = h.clone();
        let t = ponder_decode_step(&s, &cfg, &mut b).unwrap();
        // Independent: first layer l >= 4 whose confidence after layer l exceeds 0.9.
        let mut c = h.clone();
        let mut exit = 16;
        for l in 0..16 {
            s.layer(l, &mut c);
            if l + 1 < 16 && l >= 4 && s.halt_confidence(l, &c) > 0.9 {
                exit = l + 1;
                break;
            }
        }
        assert_eq!(t.layers_run, exit);
        assert!(t.layers_run >= 5);
        assert_eq!(t.logits, s.logits(&c));
        if k % 2 == 1 {
            assert_eq!(t.layers_run, 16, "hard tokens run every layer");
        }
        saved += 16 - t.layers_run;

        let mut nan = h.clone();
        nan[0] = f32::NAN;
        assert_eq!(
            ponder_decode_step(&s, &cfg, &mut nan).unwrap().layers_run,
            16
        );

        let pc = PonderConfig {
            tau_exit: 2.0,
            min_exit_layer: 4,
            ponder_entropy: 1.5,
            p_max: 4,
        };
        let mut p1 = h.clone();
        let t1 = ponder_decode_step(&s, &pc, &mut p1).unwrap();
        let mut p2 = h.clone();
        assert_eq!(ponder_decode_step(&s, &pc, &mut p2).unwrap(), t1);
        assert!((t1.entropy_before_ponder - entropy_nats(&s.logits(&full))).abs() < 1e-6);
        if t1.entropy_before_ponder > 1.5 {
            assert!((1..=4).contains(&t1.ponder_steps));
            assert!(t1.entropy_after_ponder < t1.entropy_before_ponder);
            assert!(t1.ponder_steps == 4 || t1.entropy_after_ponder <= 1.5);
            pondered += 1;
        } else {
            assert_eq!(t1.ponder_steps, 0);
        }
    }
    assert!(saved > 300, "easy tokens skip layers ({saved})");
    assert!(pondered > 10, "some tokens are high entropy ({pondered})");
    assert!(ponder_decode_step(
        &s,
        &PonderConfig {
            p_max: 65,
            ..Default::default()
        },
        &mut [0.0; 12]
    )
    .is_err());
}

// ---------------------------------------------------------------------------- CAP-343

/// CAP-343: fill-in-the-middle. Prompts match the formats the model families publish
/// (Qwen2.5-Coder, StarCoder, CodeLlama, DeepSeek-Coder) and refuse prefix / suffix text that
/// carries a sentinel. The suffix anchor, fed 300 simulated streams that write the true middle
/// and then re-emit the suffix (with changed whitespace) plus junk, stops at the suffix and
/// returns exactly the middle; prefix + middle + suffix then has balanced brackets; a closing
/// brace inside the middle that equals the suffix head does not stop it early.
#[test]
fn cap343_fim_prompts_and_suffix_anchor() {
    assert_eq!(
        fim_prompt(FimFamily::Qwen, "def f(", "):\n").unwrap(),
        "<|fim_prefix|>def f(<|fim_suffix|>):\n<|fim_middle|>"
    );
    assert_eq!(
        fim_prompt(FimFamily::StarCoder, "a", "b").unwrap(),
        "<fim_prefix>a<fim_suffix>b<fim_middle>"
    );
    assert_eq!(
        fim_prompt(FimFamily::CodeLlama, "a", "b").unwrap(),
        "<PRE> a <SUF>b <MID>"
    );
    assert_eq!(
        fim_prompt(FimFamily::DeepSeek, "a", "b").unwrap(),
        "<｜fim▁begin｜>a<｜fim▁hole｜>b<｜fim▁end｜>"
    );
    assert!(fim_prompt(FimFamily::Qwen, "x<|fim_suffix|>", "").is_err());
    assert!(fim_prompt(FimFamily::CodeLlama, "", "y <MID>").is_err());

    let mut r = xs(343);
    let bodies = [
        "    let total = items.iter().map(|x| x.cost).sum::<u64>();\n    if total > limit {\n        return Err(Over(total));\n    }\n",
        "    for (i, v) in values.iter().enumerate() {\n        out[i] = v * 2;\n    }\n",
        "    match mode {\n        Mode::Fast => run_fast(input),\n        Mode::Exact => run_exact(input),\n    }\n",
    ];
    for k in 0..300 {
        let prefix = "pub fn work(items: &[Item], limit: u64) -> Result<u64, Over> {\n";
        let middle = bodies[k % 3];
        let suffix = "    Ok(0)\n}\n\nfn next() {}\n";
        let mut a = SuffixAnchor::new(prefix, suffix, 6).unwrap();
        let repeat = if r().is_multiple_of(2) {
            suffix.to_string()
        } else {
            suffix.replace("    ", "\t").replace("\n\n", "\n")
        };
        let stream = format!("{middle}{repeat}// junk the model keeps writing\nfn more() {{}}\n");
        let mut i = 0;
        let mut stopped = false;
        while i < stream.len() {
            let j = (i + 1 + (r() as usize) % 9).min(stream.len());
            if a.push(&stream[i..j]) {
                stopped = true;
                break;
            }
            i = j;
        }
        assert!(stopped, "stream {k} never converged");
        assert_eq!(a.middle().trim_end(), middle.trim_end());
        assert!(a.balanced());
    }
    // A `}` inside the middle that equals the head of the suffix does not stop it.
    let mut a = SuffixAnchor::new("fn f() {\n", "}\n", 1).unwrap();
    assert!(!a.push("    if x { y(); }\n"));
    assert!(a.push("}\n"));
    assert_eq!(a.middle(), "    if x { y(); }\n");
}

// ---------------------------------------------------------------------------- CAP-352

/// CAP-352: packed grammar masks. Over 200 random masks on a 152,064-token vocabulary and on
/// odd sizes 1..200, the AVX2 kernel (used when the CPU has AVX2) leaves logits bit-identical
/// to the scalar reference, including NaN and infinite logits; the batched form equals row-by-
/// row application; malformed masks and out-of-vocabulary tokens are refused. The packed
/// 152,064-token mask is 4,752 words (19,008 bytes).
#[test]
fn cap352_simd_grammar_mask_matches_scalar() {
    let mut r = xs(352);
    let v = 152_064usize;
    let words = pack_mask(v, &[0, 5, 151_999]).unwrap();
    assert_eq!(words.len(), 4_752);
    assert_eq!(words.len() * 4, 19_008);
    let mut timing = Vec::new();
    for k in 0..200 {
        let n = if k % 2 == 0 {
            v
        } else {
            1 + (r() as usize) % 200
        };
        let allowed: Vec<u32> = (0..n as u32).filter(|_| r().is_multiple_of(3)).collect();
        let m = pack_mask(n, &allowed).unwrap();
        let mut a: Vec<f32> = (0..n)
            .map(|_| f32::from_bits((r() as u32) & 0x7FFF_FFFF | ((r() as u32) & 0x8000_0000)))
            .collect();
        if n > 3 {
            a[1] = f32::NAN;
            a[2] = f32::INFINITY;
        }
        let mut b = a.clone();
        apply_mask_scalar(&mut a, &m).unwrap();
        let t0 = std::time::Instant::now();
        let simd = apply_mask(&mut b, &m).unwrap();
        if n == v {
            timing.push(t0.elapsed());
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(simd, std::is_x86_feature_detected!("avx2"));
        let _ = simd;
        assert!(
            a.iter().zip(&b).all(|(x, y)| x.to_bits() == y.to_bits()),
            "mask {k} differs"
        );
        let allowed_set: BTreeSet<u32> = allowed.iter().cloned().collect();
        for (t, x) in b.iter().enumerate() {
            if !allowed_set.contains(&(t as u32)) {
                assert_eq!(*x, f32::NEG_INFINITY);
            }
        }
    }
    // Batch.
    let rows = 8;
    let masks: Vec<Vec<u32>> = (0..rows)
        .map(|_| {
            pack_mask(
                1000,
                &(0..1000u32)
                    .filter(|_| r().is_multiple_of(2))
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        })
        .collect();
    let base: Vec<f32> = (0..rows * 1000).map(|i| i as f32).collect();
    let mut batched = base.clone();
    apply_mask_batch(&mut batched, 1000, &masks).unwrap();
    let mut rowwise = base;
    for (row, m) in rowwise.chunks_mut(1000).zip(&masks) {
        apply_mask_scalar(row, m).unwrap();
    }
    assert_eq!(batched, rowwise);
    assert!(apply_mask(&mut vec![0.0; 64], &[0u32]).is_err());
    assert!(pack_mask(10, &[10]).is_err());
    timing.sort();
    println!(
        "cap352 debug-build median for 152,064 logits: {:?}",
        timing[timing.len() / 2]
    );
}

// ---------------------------------------------------------------------------- CAP-355

/// CAP-355: diagram fence gate mid-generation. A streamed Markdown answer (random chunking)
/// releases prose unchanged, holds each mermaid / dot / vega-lite block until its closing
/// fence, then releases the verifier's auto-quoted Mermaid labels, valid DOT and Vega-Lite as
/// verified, an invalid DOT block with a DIAGRAM_TRAP note, and a non-flowchart Mermaid block
/// as "unsupported" (unchanged). Output is identical for every chunking, and comment
/// injection through the error text is neutralised.
#[test]
fn cap355_diagram_fence_gate() {
    let md = "Here is the flow:\n\n```mermaid\nflowchart TD\n  A[Start] --> B[call f(x)]\n```\n\nAnd DOT:\n```dot\ndigraph { a -> b; }\n```\nBroken:\n```dot\ngraph { a -> b }\n```\nSequence:\n```mermaid\nsequenceDiagram\n  A->>B: hi\n```\nChart:\n```vega-lite\n{\"mark\":\"bar\",\"data\":{\"values\":[{\"a\":1}]},\"encoding\":{\"x\":{\"field\":\"a\",\"type\":\"quantitative\"}}}\n```\nend\n";
    let mut whole = DiagramFenceGate::new();
    let mut ref_out = whole.push(md).unwrap();
    ref_out.push_str(&whole.finish());
    let verdicts: Vec<&str> = whole.events.iter().map(|e| e.verdict.as_str()).collect();
    assert_eq!(
        verdicts,
        ["fixed", "verified", "invalid", "unsupported", "verified"]
    );
    assert!(ref_out.contains("B[\"call f(x)\"]"), "{ref_out}");
    assert!(ref_out.contains("<!-- DIAGRAM_TRAP: `->` used in an undirected graph -->"));
    assert!(ref_out.starts_with("Here is the flow:\n\n```mermaid\n"));
    assert!(ref_out.contains("sequenceDiagram\n  A->>B: hi\n```\n"));
    // The fixed Mermaid block passes the verifier unchanged.
    let fixed_block = ref_out
        .split("```mermaid\n")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    assert_eq!(
        nexus_runtime::fourth_mode_traps::verify_diagram(
            nexus_runtime::fourth_mode_traps::DiagramKind::Mermaid,
            fixed_block.trim_end(),
            false
        )
        .unwrap(),
        fixed_block.trim_end()
    );
    let mut r = xs(355);
    for _ in 0..200 {
        let mut g = DiagramFenceGate::new();
        let mut out = String::new();
        let mut i = 0;
        while i < md.len() {
            let mut j = (i + 1 + (r() as usize) % 13).min(md.len());
            while !md.is_char_boundary(j) {
                j += 1;
            }
            out.push_str(&g.push(&md[i..j]).unwrap());
            i = j;
        }
        out.push_str(&g.finish());
        assert_eq!(out, ref_out);
    }
    let mut g = DiagramFenceGate::new();
    let mut o = g.push("```dot\ngraph { a -> b }\n```\n").unwrap();
    o.push_str(&g.finish());
    assert_eq!(
        o.matches("-->").count(),
        1,
        "only the gate's own comment closer"
    );
    let mut g = DiagramFenceGate::new();
    let _ = g.push("```mermaid\nflowchart TD\n  A-->B\n").unwrap();
    assert!(g.finish().contains("DIAGRAM_TRAP: unclosed mermaid block"));
}

// ---------------------------------------------------------------------------- CAP-370

/// CAP-370: premise falsification against the project twin. For every crate in this repository
/// and every technology the checker knows, the premise "<crate> uses <technology>" is judged
/// exactly as `cargo metadata` (an independent parser of the same manifests) says; the
/// MongoDB question about nexus-store is refuted before answering, citing
/// crates/nexus-store/Cargo.toml and naming rusqlite; prompts without a crate name yield
/// nothing.
#[test]
fn cap370_premise_check_matches_cargo_metadata() {
    let root = repo_root();
    let twin = ManifestTwin::from_workspace(&root).unwrap();
    let out = std::process::Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo on PATH");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut checked = 0;
    let techs = [
        "mongodb", "postgres", "redis", "sqlite", "axum", "tokio", "ring", "rustls", "openssl",
        "candle", "kafka",
    ];
    let impls: BTreeMap<&str, &[&str]> = BTreeMap::from([
        ("mongodb", &["mongodb", "bson"][..]),
        (
            "postgres",
            &["postgres", "tokio-postgres", "sqlx", "diesel"][..],
        ),
        ("redis", &["redis", "fred"][..]),
        ("sqlite", &["rusqlite", "sqlx", "libsqlite3-sys"][..]),
        ("axum", &["axum"][..]),
        ("tokio", &["tokio"][..]),
        ("ring", &["ring"][..]),
        ("rustls", &["rustls"][..]),
        ("openssl", &["openssl", "openssl-sys"][..]),
        (
            "candle",
            &["candle-core", "candle-transformers", "candle-nn"][..],
        ),
        ("kafka", &["rdkafka", "kafka"][..]),
    ]);
    for p in meta["packages"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap();
        if !p["manifest_path"]
            .as_str()
            .unwrap()
            .replace('\\', "/")
            .contains("/crates/")
            || !twin.crates.contains_key(name)
        {
            continue;
        }
        let deps: BTreeSet<String> = p["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                d["rename"]
                    .as_str()
                    .unwrap_or(d["name"].as_str().unwrap())
                    .to_string()
            })
            .collect();
        for t in techs {
            let v = check_premises(&twin, &format!("Why does {name} use {t} under the hood?"));
            assert_eq!(v.len(), 1, "{name} {t}");
            let truth = impls[t].iter().any(|d| deps.contains(*d));
            assert_eq!(v[0].holds, truth, "{name} uses {t}?");
            assert!(v[0].manifest.ends_with(&format!(
                "{}/Cargo.toml",
                p["manifest_path"]
                    .as_str()
                    .unwrap()
                    .replace('\\', "/")
                    .rsplit("/crates/")
                    .next()
                    .unwrap()
                    .trim_end_matches("/Cargo.toml")
            )));
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
    let v = check_premises(&twin, "Why does nexus-store use MongoDB under the hood?");
    assert_eq!(v.len(), 1);
    assert!(!v[0].holds);
    assert_eq!(v[0].manifest, "crates/nexus-store/Cargo.toml");
    assert!(v[0].evidence.contains(&"rusqlite".to_string()));
    assert!(v[0].message.contains("does not use mongodb") && v[0].message.contains("rusqlite"));
    assert!(check_premises(&twin, "Why does my app use MongoDB?").is_empty());
}

// ---------------------------------------------------------------------------- CAP-388

fn log(entries: &[(&str, &str)]) -> String {
    let mut s = String::from("# Log\n\n");
    for (h, b) in entries {
        s.push_str(&format!("## {h}\n{b}\n\n"));
    }
    s
}

/// CAP-388: documentation sync gate with hash-chain sealed logs. A code change is allowed to
/// complete only with a new CHANGELOG entry (and, for security-relevant paths, a new
/// SECURITY-LOG entry); new entries go on top; editing, deleting or reordering any sealed
/// entry blocks completion and names the entry. Checked on synthetic logs and on this
/// repository's real docs/CHANGELOG.md and docs/SECURITY-LOG.md.
#[test]
fn cap388_doc_sync_gate_with_sealed_logs() {
    let base_cl = log(&[("2026-12-02 - b", "- two"), ("2026-12-01 - a", "- one")]);
    let base_sl = log(&[("2026-12-01 — x", "- hardening")]);
    let new_cl = format!("## 2026-12-08 - c\n- three\n\n{base_cl}");
    let new_cl =
        new_cl
            .replacen("# Log\n\n", "", 1)
            .replacen("## 2026-12-08", "# Log\n\n## 2026-12-08", 1);
    let new_sl = base_sl.replacen(
        "# Log\n\n",
        "# Log\n\n## 2026-12-08 — y\n- new control\n\n",
        1,
    );
    let ok = doc_sync_gate(
        &["crates/nexus-runtime/src/auth_guard.rs"],
        &base_cl,
        &new_cl,
        &base_sl,
        &new_sl,
    );
    assert!(ok.complete_allowed, "{:?}", ok.reasons);
    assert_eq!((ok.new_changelog_entries, ok.new_security_entries), (1, 1));
    let no_cl = doc_sync_gate(
        &["crates/nexus-runtime/src/engine.rs"],
        &base_cl,
        &base_cl,
        &base_sl,
        &base_sl,
    );
    assert!(
        !no_cl.complete_allowed && no_cl.reasons == ["code changed without a new CHANGELOG entry"]
    );
    let no_sl = doc_sync_gate(
        &["crates/nexus-airlock/src/lib.rs"],
        &base_cl,
        &new_cl,
        &base_sl,
        &base_sl,
    );
    assert!(!no_sl.complete_allowed && no_sl.reasons[0].contains("SECURITY-LOG"));
    let edited = new_cl.replace("- one", "- ONE");
    let e = doc_sync_gate(
        &["crates/x/src/a.rs"],
        &base_cl,
        &edited,
        &base_sl,
        &base_sl,
    );
    assert!(
        !e.complete_allowed && e.reasons[0].contains("2026-12-01 - a"),
        "{:?}",
        e.reasons
    );
    let docs_only = doc_sync_gate(
        &["docs/features/x.md"],
        &base_cl,
        &base_cl,
        &base_sl,
        &base_sl,
    );
    assert!(docs_only.complete_allowed);

    let root = repo_root();
    let cl = std::fs::read_to_string(root.join("docs/CHANGELOG.md")).unwrap();
    let sl = std::fs::read_to_string(root.join("docs/SECURITY-LOG.md")).unwrap();
    let cl2 = format!("## 2026-12-08 - FM-V gate check\n- test entry\n\n{cl}");
    // SECURITY: new entries go on TOP; the log has no title line, so the first heading is at
    // offset 0 (a search for "\n## " would skip it and insert below a sealed entry).
    let first = if sl.starts_with("## ") {
        0
    } else {
        sl.find("\n## ").unwrap() + 1
    };
    let sl2 = format!(
        "{}## 2026-12-08 — FM-V gate check\n- test\n\n{}",
        &sl[..first],
        &sl[first..]
    );
    let v = doc_sync_gate(
        &[
            "crates/nexus-runtime/src/fourth_mode_assurance.rs",
            "scripts/security_scan.py",
        ],
        &cl,
        &cl2,
        &sl,
        &sl2,
    );
    assert!(v.complete_allowed, "{:?}", v.reasons);
    // Edit an old real entry (the 20th heading) and the gate names it.
    let idx = cl.match_indices("\n## ").nth(19).unwrap().0;
    let line_end = idx + 1 + cl[idx + 1..].find('\n').unwrap();
    let mut tampered = cl2.clone();
    let off = tampered.len() - cl.len();
    tampered.insert(off + line_end + 1, 'X');
    let v = doc_sync_gate(&["crates/a/src/b.rs"], &cl, &tampered, &sl, &sl2);
    assert!(
        !v.complete_allowed && v.reasons[0].starts_with("CHANGELOG: sealed entry"),
        "{:?}",
        v.reasons
    );
}

// ---------------------------------------------------------------------------- CAP-395

fn ref_merkle(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    fn up(v: &[[u8; 32]]) -> [u8; 32] {
        if v.len() == 1 {
            return v[0];
        }
        // Largest power of two below len splits left; equivalent to pairwise promotion only for
        // full levels, so compute level by level instead (independent loop structure).
        let mut next = Vec::new();
        let mut i = 0;
        while i < v.len() {
            if i + 1 < v.len() {
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(v[i]);
                h.update(v[i + 1]);
                next.push(<[u8; 32]>::from(h.finalize()));
            } else {
                next.push(v[i]);
            }
            i += 2;
        }
        up(&next)
    }
    let leaves: Vec<[u8; 32]> = bytes
        .chunks(4 << 20)
        .map(|c| {
            let mut h = Sha256::new();
            h.update([0u8]);
            h.update(c);
            h.finalize().into()
        })
        .collect();
    if leaves.is_empty() {
        return hex::encode(Sha256::digest([]));
    }
    hex::encode(up(&leaves))
}

/// CAP-395: identity headers on every HTTP response. Every response of the runtime router
/// (a status route, an API route, a 404 and a refused management call) carries X-Nexus-Mode,
/// X-Nexus-Active-Slices, X-Nexus-Model-Merkle-Root and X-Nexus-Verified-Proof; the proof
/// verifies against the key from /v1/nexus/verify/key and fails if any header value is
/// changed; model Merkle roots in 4 MiB leaves equal an independent computation for 0-byte,
/// 1-byte, 4 MiB and 9 MiB files, and the background cache reports `pending` then the root.
#[tokio::test]
async fn cap395_identity_headers_on_every_response() {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    use std::sync::Arc;
    let dir = tmp("cap395");
    let mut st = RuntimeAppState::new(&dir, Some(512));
    st.management_token = Some("fmv-395-token".into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let key: Value = c
        .get(format!("{base}/v1/nexus/verify/key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = key["public_key"].as_str().unwrap().to_string();
    let reqs = vec![
        c.get(format!("{base}/health")),
        c.get(format!("{base}/v1/nexus/contracts/trap")),
        c.get(format!("{base}/no/such/route")),
        c.post(format!("{base}/v1/nexus/contracts/trap"))
            .json(&serde_json::json!({})),
    ];
    for rq in reqs {
        let r = rq.send().await.unwrap();
        let h = r.headers();
        let get = |k: &str| {
            h.get(k)
                .unwrap_or_else(|| panic!("missing {k} on {}", r.status()))
                .to_str()
                .unwrap()
                .to_string()
        };
        let (mode, slices, root, proof) = (
            get("x-nexus-mode"),
            get("x-nexus-active-slices"),
            get("x-nexus-model-merkle-root"),
            get("x-nexus-verified-proof"),
        );
        assert_eq!(slices, "none");
        assert_eq!(root, "none");
        assert!(verify_identity_proof(&mode, &slices, &root, &proof, &key));
        assert!(!verify_identity_proof(
            "other", &slices, &root, &proof, &key
        ));
        assert!(!verify_identity_proof(&mode, "all", &root, &proof, &key));
        assert!(!verify_identity_proof(
            &mode,
            &slices,
            &"0".repeat(64),
            &proof,
            &key
        ));
        if let Some(m) = h.get("x-nexus-runtime-mode") {
            assert_eq!(mode, m.to_str().unwrap());
        }
    }
    server.abort();

    let mut r = xs(395);
    for (k, n) in [0usize, 1, 4 << 20, (9 << 20) + 17].into_iter().enumerate() {
        let bytes: Vec<u8> = (0..n).map(|_| r() as u8).collect();
        let p = dir.join(format!("m{k}.bin"));
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(
            file_merkle_root(&p).unwrap(),
            ref_merkle(&bytes),
            "size {n}"
        );
        let first = model_root_cached(&p);
        assert_eq!(first, "pending");
        let mut v = first;
        for _ in 0..200 {
            v = model_root_cached(&p);
            if v != "pending" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(v, ref_merkle(&bytes));
    }
    assert_eq!(combined_root(&[]), "none");
    assert_eq!(combined_root(&[("a".into(), "pending".into())]), "pending");
    assert_ne!(
        combined_root(&[("a".into(), "1".into())]),
        combined_root(&[("b".into(), "1".into())])
    );
}
