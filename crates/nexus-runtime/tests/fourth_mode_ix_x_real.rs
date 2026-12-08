// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_real.rs
// @security NIST SP 800-53 SA-11 / SI-10, NIST SSDF PW.8, CWE-20 / CWE-400 / CWE-657 / CWE-1059
// Purpose: FM-V REAL-MODEL tests for CAP-340 (contrastive decoding with an expert / amateur model
//          pair) and CAP-382 (devil's advocate assumption audit). The CAP-340 real test runs two
//          REAL models with one tokenizer (Qwen2.5-Coder-1.5B-Instruct expert, Qwen2.5-0.5B-
//          Instruct amateur, pinned in scripts/real/fetch_models.py) through the native runtime.
// Real models: the real-model tests FAIL (never skip) when the models are missing, so an
//          evidence run without them cannot tick these ids. Fetch them with
//            NEXUS_REAL_MODELS=<dir> python3 -I scripts/real/fetch_models.py fetch \
//              qwen2.5-0.5b-instruct-gguf qwen2.5-coder-1.5b-instruct-gguf
//          and run with NEXUS_REAL_MODELS=<dir> cargo test --release -p nexus-runtime --test
//          fourth_mode_ix_x_real (a debug build of the runtime is too slow for real models).
// Dependencies: the crate under test only.
// =============================================================================

use nexus_runtime::fourth_mode_audit_slices::*;
use nexus_runtime::{GenParams, NexusEngine};
use std::path::PathBuf;
use std::sync::OnceLock;

fn real(id: &str, file: &str) -> PathBuf {
    let dir = std::env::var("NEXUS_REAL_MODELS").unwrap_or_else(|_| {
        panic!("NEXUS_REAL_MODELS is not set: fetch {id} with scripts/real/fetch_models.py (see file header)")
    });
    let p = PathBuf::from(dir).join(id).join(file);
    assert!(p.is_file(), "missing real model {} (fetch {id}, see file header)", p.display());
    p
}

fn pair() -> &'static (NexusEngine, NexusEngine) {
    static P: OnceLock<(NexusEngine, NexusEngine)> = OnceLock::new();
    P.get_or_init(|| {
        let e = NexusEngine::load_universal(real("qwen2.5-coder-1.5b-instruct-gguf", "qwen2.5-coder-1.5b-instruct-q8_0.gguf"), None).expect("load expert");
        let a = NexusEngine::load_universal(real("qwen2.5-0.5b-instruct-gguf", "qwen2.5-0.5b-instruct-q8_0.gguf"), None).expect("load amateur");
        (e, a)
    })
}

/// CAP-340: contrastive decoding runs a real expert (Qwen2.5-Coder-1.5B) against a real amateur (Qwen2.5-0.5B) that share one tokenizer; beta 0 equals the expert's own greedy output and every contrastive step matches an independent recomputation.
#[test]
fn cap340_contrastive_decoding_on_a_real_model_pair() {
    let (expert, amateur) = pair();
    let checked = check_shared_tokenizer(expert, amateur, true).expect("same tokenizer");
    assert!(checked > 150_000, "every id compared ({checked})");
    let prompts = [
        "def is_prime(n):\n    \"\"\"Return True if n is a prime number.\"\"\"\n",
        "// Rust: return the larger of two u32 values\nfn max_u32(a: u32, b: u32) -> u32 {\n",
        "The three most important properties of a good hash function are",
    ];
    let n = 32;
    for p in prompts {
        let ids = expert.tokenizer().encode(p, false);
        // beta 0 == the runtime's own greedy generation of the expert.
        let plain = contrastive_generate(expert, amateur, &ids, n, ContrastConfig { alpha: 0.1, beta: 0.0 }).unwrap();
        let params = GenParams { max_tokens: n, temperature: 0.0, ..GenParams::default() };
        let reference = expert.generate(p, &params, |_, _| true).unwrap();
        let k = plain.tokens.len().min(reference.token_ids.len());
        assert!(k >= 8, "too few tokens to compare");
        assert_eq!(plain.tokens[..k], reference.token_ids[..k], "beta=0 differs from expert greedy for {p:?}");

        let cfg = ContrastConfig::default();
        let cd = contrastive_generate(expert, amateur, &ids, n, cfg).unwrap();
        // Independent recomputation of every step with fresh states.
        let mut se = expert.new_state().unwrap();
        let mut sa = amateur.new_state().unwrap();
        let vocab = expert.tokenizer().vocab_size();
        let mut le = vec![];
        let mut la = vec![];
        for (pos, &t) in ids.iter().enumerate() {
            le = expert.forward_token(t, pos, &mut se).unwrap();
            la = amateur.forward_token(t, pos, &mut sa).unwrap();
        }
        let mut differs_from_greedy = 0;
        for (i, st) in cd.steps.iter().enumerate() {
            let s = contrastive_scores(&le[..vocab], &la[..vocab], cfg).unwrap();
            assert_eq!(argmax(&s), Some(st.token as usize), "step {i}");
            assert!(s[st.token as usize].is_finite(), "chosen token outside the plausible set");
            if st.token != st.expert_greedy {
                differs_from_greedy += 1;
            }
            if i < cd.tokens.len() {
                let pos = ids.len() + i;
                le = expert.forward_token(st.token, pos, &mut se).unwrap();
                la = amateur.forward_token(st.token, pos, &mut sa).unwrap();
            }
        }
        eprintln!(
            "CAP-340 prompt={p:?}\n  greedy rep4={:.3} text={:?}\n  contrastive rep4={:.3} changed_steps={differs_from_greedy}/{} text={:?}",
            repeated_ngram_rate(&plain.tokens, 4),
            plain.text,
            repeated_ngram_rate(&cd.tokens, 4),
            cd.steps.len(),
            cd.text
        );
    }
    // Same model as both sides is allowed (identical tokenizer) and degenerates to a uniform
    // score over the plausible set only when beta is huge; a too-long request is refused.
    let ids = expert.tokenizer().encode("x", false);
    assert!(contrastive_generate(expert, amateur, &ids, MAX_CONTRAST_TOKENS + 1, ContrastConfig::default()).is_err());
    assert!(contrastive_generate(expert, amateur, &[], 4, ContrastConfig::default()).is_err());
}

const PROPOSAL: &str = include_str!("fixtures/fm_cap382_proposal.txt");

struct Stub(SliceId, String);
impl Advocate for Stub {
    fn id(&self) -> SliceId {
        self.0.clone()
    }
    fn challenge(&mut self, _: &str, _: &[Assumption]) -> nexus_runtime::Result<String> {
        Ok(self.1.clone())
    }
}

/// CAP-382: the advocate slice must be orthogonal to the proposer (same slice refused), and a real model advocate (Qwen2.5-Coder-1.5B, proposer Qwen2.5-0.5B) adds parsed challenges, linked back to extracted assumptions where they overlap.
#[test]
fn cap382_orthogonal_advocate_slice_real_model() {
    let proposer = SliceId { model: "qwen2.5-0.5b-instruct".into(), slice: String::new() };
    let mut same = Stub(proposer.clone(), "1. x".into());
    assert!(devils_advocate(PROPOSAL, Some(&proposer), Some(&mut same)).is_err());
    let mut stub = Stub(
        SliceId { model: "other".into(), slice: "advocate".into() },
        "1. The single PostgreSQL instance is a point of failure for uploads.\n2. Nothing says what happens when the scanning API times out.\n3. Lunch is at noon on Fridays always.".into(),
    );
    let r = devils_advocate(PROPOSAL, Some(&proposer), Some(&mut stub)).unwrap();
    assert_eq!(r.advocate_challenges.len(), 3);
    assert_eq!(r.advocate_challenges[0].linked_kind.as_deref(), Some("single_point_of_failure"));
    assert!(r.advocate_challenges[1].linked_kind.is_some());

    let (expert, _) = pair();
    let mut adv = ModelAdvocate { engine: expert, id: SliceId { model: "qwen2.5-coder-1.5b-instruct".into(), slice: String::new() }, max_tokens: 160 };
    let t = std::time::Instant::now();
    let r = devils_advocate(PROPOSAL, Some(&proposer), Some(&mut adv)).unwrap();
    eprintln!("CAP-382 advocate ({:.1} s):", t.elapsed().as_secs_f64());
    for c in &r.advocate_challenges {
        eprintln!("  [{:?}] {}", c.linked_kind, c.text);
    }
    assert_eq!(r.advocate.as_ref().unwrap().model, "qwen2.5-coder-1.5b-instruct");
    assert!(!r.advocate_challenges.is_empty(), "the real advocate produced no challenges");
}

#[derive(serde::Deserialize)]
struct Pair {
    source: String,
    claim: String,
    label: String,
}

/// CAP-376: the native NLI cross-encoder (nli-MiniLM2-L6-H768) matches an independent float64 reference, separates supported from unsupported claims on a labelled set at the 0.75 entailment threshold, and flags an answer's citation whose cited file lines do not support the claim.
#[test]
fn cap376_citation_entailment_on_a_real_nli_model() {
    use nexus_runtime::fourth_mode_nli::*;
    let dir = real("nli-minilm2-l6-h768", "model.safetensors").parent().unwrap().to_path_buf();
    let model = NliModel::load(&dir).expect("load NLI model");
    assert_eq!(model.labels, vec!["contradiction", "entailment", "neutral"]);
    let pairs: Vec<Pair> = serde_json::from_str(include_str!("fixtures/fm_cap376_nli_pairs.json")).unwrap();

    // 1. Independent float64 reference (scripts/real/nli_ref.py) on every pair.
    let ids: Vec<Vec<u32>> = pairs.iter().map(|p| model.pair_ids(&p.source, &p.claim).unwrap()).collect();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut child = std::process::Command::new("python3")
        .arg("-I")
        .arg(root.join("scripts/real/nli_ref.py"))
        .arg(&dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3 with numpy");
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(serde_json::to_string(&ids).unwrap().as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "reference failed");
    let reference: Vec<Vec<f64>> = serde_json::from_slice(&out.stdout).unwrap();
    let mut max_diff = 0f64;
    for (i, r) in reference.iter().enumerate() {
        let ours = model.logits_for_ids(&ids[i]).unwrap();
        for (a, b) in ours.iter().zip(r) {
            max_diff = max_diff.max((*a as f64 - b).abs());
        }
    }
    eprintln!("CAP-376 max |logit - float64 reference| = {max_diff:.2e} over {} pairs", ids.len());
    assert!(max_diff < 2e-3, "native NLI drifts from the reference: {max_diff}");

    // 2. Labelled set at the capability's threshold.
    let mut correct = 0;
    let mut float_flags = vec![];
    for p in &pairs {
        let e = model.entailment(&p.source, &p.claim).unwrap();
        let flagged = e < ENTAILMENT_THRESHOLD;
        float_flags.push(flagged);
        if flagged == (p.label != "entail") {
            correct += 1;
        }
    }
    let acc = correct as f64 / pairs.len() as f64;
    eprintln!("CAP-376 float accuracy at 0.75: {correct}/{} = {acc:.3}", pairs.len());
    assert!(acc >= 0.85, "accuracy {acc}");

    // 3. End to end: an answer citing project files.
    let d = std::env::temp_dir().join(format!("fm376_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("docs")).unwrap();
    std::fs::write(d.join("docs/cache.md"), "# Cache\n\nThe cache stores at most 512 entries.\nIt evicts the least recently used entry when full.\nEntries expire after 10 minutes.\n").unwrap();
    let answer = "The cache evicts the least recently used entry when it is full [cache](docs/cache.md#L3-L4). \
Entries never expire [cache](docs/cache.md#L5). The sky is blue.";
    let claims = cited_claims(answer, &d).unwrap();
    assert_eq!(claims.len(), 2);
    assert_eq!(claims[1].source, "Entries expire after 10 minutes.");
    assert_eq!(claims[0].claim, "The cache evicts the least recently used entry when it is full.");
    let v = verify_citations(&model, &claims).unwrap();
    for x in &v {
        eprintln!("CAP-376 claim={:?} entail={:.3} contra={:.3} flagged={}", x.claim, x.entailment, x.contradiction, x.flagged);
    }
    assert!(!v[0].flagged, "supported claim flagged");
    assert!(v[1].flagged, "unsupported claim not flagged");
    let _ = std::fs::remove_dir_all(&d);

    // 4. 1.58-bit micro-cell (absmean ternary, no retraining): measured, not assumed.
    let mut tern = NliModel::load(&dir).unwrap();
    tern.ternarize();
    let mut agree = 0;
    let mut tcorrect = 0;
    for (p, ff) in pairs.iter().zip(&float_flags) {
        let flagged = tern.entailment(&p.source, &p.claim).unwrap() < ENTAILMENT_THRESHOLD;
        agree += usize::from(flagged == *ff);
        tcorrect += usize::from(flagged == (p.label != "entail"));
    }
    eprintln!("CAP-376 ternary (1.58-bit, no QAT): agreement with float {agree}/{n}, accuracy {tcorrect}/{n}", n = pairs.len());
}
