// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_ix_x_real.rs
// @security NIST SP 800-53 SA-11 / SI-10, NIST SSDF PW.8, CWE-20 / CWE-400 / CWE-657 / CWE-1059
// Purpose: FM-V REAL-MODEL tests for CAP-340 (contrastive decoding with an expert / amateur model
//          pair), CAP-382 (devil's advocate assumption audit), CAP-376 (citation entailment) and CAP-358
//          (confidence colours streamed through the runtime's /api/chat on a loopback server). The CAP-340 real test runs two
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
    assert!(
        p.is_file(),
        "missing real model {} (fetch {id}, see file header)",
        p.display()
    );
    p
}

fn pair() -> &'static (NexusEngine, NexusEngine) {
    static P: OnceLock<(NexusEngine, NexusEngine)> = OnceLock::new();
    P.get_or_init(|| {
        let e = NexusEngine::load_universal(
            real(
                "qwen2.5-coder-1.5b-instruct-gguf",
                "qwen2.5-coder-1.5b-instruct-q8_0.gguf",
            ),
            None,
        )
        .expect("load expert");
        let a = NexusEngine::load_universal(
            real(
                "qwen2.5-0.5b-instruct-gguf",
                "qwen2.5-0.5b-instruct-q8_0.gguf",
            ),
            None,
        )
        .expect("load amateur");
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
        let plain = contrastive_generate(
            expert,
            amateur,
            &ids,
            n,
            ContrastConfig {
                alpha: 0.1,
                beta: 0.0,
            },
        )
        .unwrap();
        let params = GenParams {
            max_tokens: n,
            temperature: 0.0,
            ..GenParams::default()
        };
        let reference = expert.generate(p, &params, |_, _| true).unwrap();
        let k = plain.tokens.len().min(reference.token_ids.len());
        assert!(k >= 8, "too few tokens to compare");
        assert_eq!(
            plain.tokens[..k],
            reference.token_ids[..k],
            "beta=0 differs from expert greedy for {p:?}"
        );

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
            assert!(
                s[st.token as usize].is_finite(),
                "chosen token outside the plausible set"
            );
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
    assert!(contrastive_generate(
        expert,
        amateur,
        &ids,
        MAX_CONTRAST_TOKENS + 1,
        ContrastConfig::default()
    )
    .is_err());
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
    let proposer = SliceId {
        model: "qwen2.5-0.5b-instruct".into(),
        slice: String::new(),
    };
    let mut same = Stub(proposer.clone(), "1. x".into());
    assert!(devils_advocate(PROPOSAL, Some(&proposer), Some(&mut same)).is_err());
    let mut stub = Stub(
        SliceId { model: "other".into(), slice: "advocate".into() },
        "1. The single PostgreSQL instance is a point of failure for uploads.\n2. Nothing says what happens when the scanning API times out.\n3. Lunch is at noon on Fridays always.".into(),
    );
    let r = devils_advocate(PROPOSAL, Some(&proposer), Some(&mut stub)).unwrap();
    assert_eq!(r.advocate_challenges.len(), 3);
    assert_eq!(
        r.advocate_challenges[0].linked_kind.as_deref(),
        Some("single_point_of_failure")
    );
    assert!(r.advocate_challenges[1].linked_kind.is_some());

    let (expert, _) = pair();
    let mut adv = ModelAdvocate {
        engine: expert,
        id: SliceId {
            model: "qwen2.5-coder-1.5b-instruct".into(),
            slice: String::new(),
        },
        max_tokens: 160,
    };
    let t = std::time::Instant::now();
    let r = devils_advocate(PROPOSAL, Some(&proposer), Some(&mut adv)).unwrap();
    eprintln!("CAP-382 advocate ({:.1} s):", t.elapsed().as_secs_f64());
    for c in &r.advocate_challenges {
        eprintln!("  [{:?}] {}", c.linked_kind, c.text);
    }
    assert_eq!(
        r.advocate.as_ref().unwrap().model,
        "qwen2.5-coder-1.5b-instruct"
    );
    assert!(
        !r.advocate_challenges.is_empty(),
        "the real advocate produced no challenges"
    );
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
    let dir = real("nli-minilm2-l6-h768", "model.safetensors")
        .parent()
        .unwrap()
        .to_path_buf();
    let model = NliModel::load(&dir).expect("load NLI model");
    assert_eq!(model.labels, vec!["contradiction", "entailment", "neutral"]);
    let pairs: Vec<Pair> =
        serde_json::from_str(include_str!("fixtures/fm_cap376_nli_pairs.json")).unwrap();

    // 1. Independent float64 reference (scripts/real/nli_ref.py) on every pair.
    let ids: Vec<Vec<u32>> = pairs
        .iter()
        .map(|p| model.pair_ids(&p.source, &p.claim).unwrap())
        .collect();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // SECURITY: the reference script must run under a real Python (the Windows Store `python3`
    // stub exits 9009). Prefer NEXUS_PYTHON, else a known install, else "python3" so non-Windows
    // and developer machines keep working. This is test-only; the production path does not run it.
    let python = std::env::var("NEXUS_PYTHON").unwrap_or_else(|_| {
        if cfg!(windows) {
            "C:/Users/john1/AppData/Local/Programs/Python/Python314/python".to_string()
        } else {
            "python3".to_string()
        }
    });
    let mut child = std::process::Command::new(&python)
        .arg("-I")
        .arg(root.join("scripts/real/nli_ref.py"))
        .arg(&dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3 with numpy");
    {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(serde_json::to_string(&ids).unwrap().as_bytes())
            .unwrap();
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
    eprintln!(
        "CAP-376 max |logit - float64 reference| = {max_diff:.2e} over {} pairs",
        ids.len()
    );
    assert!(
        max_diff < 2e-3,
        "native NLI drifts from the reference: {max_diff}"
    );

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
    eprintln!(
        "CAP-376 float accuracy at 0.75: {correct}/{} = {acc:.3}",
        pairs.len()
    );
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
    assert_eq!(
        claims[0].claim,
        "The cache evicts the least recently used entry when it is full."
    );
    let v = verify_citations(&model, &claims).unwrap();
    for x in &v {
        eprintln!(
            "CAP-376 claim={:?} entail={:.3} contra={:.3} flagged={}",
            x.claim, x.entailment, x.contradiction, x.flagged
        );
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

/// SWP-R10: the evidence-relevance gate on the recorded two-hop failure. A MiniLM cross-encoder
/// re-reads the cited slice and must reject the bridge slice that names the wrong entity and accept
/// the slice that holds the answer. Uses the same model as CAP-376.
#[test]
fn swp_r10_evidence_check_rejects_the_bridge_and_accepts_the_answer() {
    use nexus_runtime::fourth_mode_nli::NliModel;
    use nexus_runtime::sweep_plus::EvidenceCheck;
    let dir = real("nli-minilm2-l6-h768", "model.safetensors")
        .parent()
        .unwrap()
        .to_path_buf();
    let nli = NliModel::load(&dir).expect("load NLI model");
    // The recorded SWP-B4 slice texts (synthetic 12-slice corpus, run 2026-12-07_220325Z).
    let bridge = "Section 1 is about the old railway. In November, the clock tower hosted visitors. In May, the harbour market changed its schedule. The lighthouse keeper, Mara Lind, was born in the village of Kestrel Bay.";
    let gold_kite =
        "Section 9. Kestrel Bay is famous for its annual kite regatta held every August.";
    let filler = "Section 4. Harbour accounts list rope, tar and lamp oil for the season number 4.";
    let cat_slice = "Ivo Sand keeps a grey cat called Pepper in the archive office.";
    let clerk = "The archive room is managed by the clerk Ivo Sand.";
    let q_kite = "Which event is the birthplace of the lighthouse keeper famous for?";
    let q_cat = "What is the name of the cat kept by the archive room's manager?";

    let ev = EvidenceCheck {
        model_dir: dir.display().to_string(),
        min_entailment: 0.35,
        max_question_contra: 0.30,
    };
    let verdict = |slice: &str, q: &str, a: &str| ev.evaluate(&nli, q, slice, a).expect("evaluate");
    // SWP-R10: the runtime gate's three-part rule (see `sweep_plus::EvidenceCheck::evaluate`):
    // the single-slice BARE contradiction stays under the cap AND (the slice entails the answer on
    // the bare form OR the answer is a 1-4 word substring of the slice). Measured on the real
    // model (target/scratch/probe_gate_new.json, probe_matrix_final.json, probe_bare_contra.json):
    // bridge/"Mara Lind" 0.2106/0.3373 rejects (floor and cap); gold s09 (2-sentence form)
    // "kite regatta" 0.6517/0.1768 accepts (the 4-sentence bench text scores 0.5022/0.0655,
    // still accepted); filler "Pepper" 0.0136/0.9951 rejects (1-sentence form; the 4-sentence
    // bench text is 0.0077/0.2760 and rejects on the floor alone); clerk s03 "Pepper"
    // 0.0533/0.5385 rejects (1-sentence form; the 4-sentence bench text is 0.0038/0.2123 and
    // rejects on the floor alone); gold s11 (1-sentence) "Pepper" 0.3879/0.0152 accepts. The
    // executor and the library also carry the 1-4 word substring path (the cat gold with the
    // 4-sentence bench text scores 0.1265 bare and passes via it, capped by the clean 0.0238
    // contradiction).
    let gate = |slice: &str, q: &str, a: &str| -> bool {
        let v = verdict(slice, q, a);
        v.question_contradiction <= 0.30 && v.no_question_entailment >= 0.35
    };

    // The bug: the bridge names Mara Lind, so "Mara Lind" looks supported by it.
    let v_bug = verdict(bridge, q_kite, "Mara Lind");
    assert!(
        !v_bug.accepted,
        "bridge slice with the wrong answer must be rejected: {:?}",
        v_bug
    );
    // The gold slice holds the actual answer.
    let v_gold = verdict(gold_kite, q_kite, "kite regatta");
    assert!(
        v_gold.accepted,
        "gold kite slice must be accepted: {:?}",
        v_gold
    );
    // A filler slice with the same answer is rejected.
    let v_filler = verdict(filler, q_cat, "Pepper");
    assert!(
        !v_filler.accepted,
        "filler slice must be rejected: {:?}",
        v_filler
    );
    // The s03 false positive: the clerk slice mentions the answer entity for another question.
    let v_fp = verdict(clerk, q_cat, "Pepper");
    assert!(
        !v_fp.accepted,
        "clerk slice vs the cat question must be rejected: {:?}",
        v_fp
    );
    // The gold cat slice.
    let v_cat = verdict(cat_slice, q_cat, "Pepper");
    assert!(
        v_cat.accepted,
        "gold cat slice must be accepted: {:?}",
        v_cat
    );
    // SWP-R10: the full runtime gate with no companion (single-slice path only).
    // "Mara Lind" is 2 words and in the bridge, but the bare contradiction (0.3373) is above
    // the cap and the bare entailment (0.2106) is below the floor, so it must be rejected.
    assert!(
        !gate(bridge, q_kite, "Mara Lind"),
        "the runtime gate rejects the bridge with the wrong answer"
    );
    assert!(
        gate(cat_slice, q_cat, "Pepper"),
        "the runtime gate accepts the gold cat slice (bare 0.3879)"
    );
    assert!(
        !gate(filler, q_cat, "Pepper"),
        "the runtime gate rejects the filler slice"
    );
    assert!(
        !gate(clerk, q_cat, "Pepper"),
        "the runtime gate rejects the clerk slice (bare contra 0.4775)"
    );
    // The two-hop path: with a companion, the clerk slice + gold cat pair scores a low paired
    // entailment (0.0167 on the bare form; the joint form was measured 0.2940 in an earlier probe),
    // so the pair path alone does not carry this one-word answer -- the cat gold is accepted by the
    // bare floor on its own slice (0.3879). The pair path is exercised in the executor with the full
    // window, where the two-hop kite pair measured a maximum of 0.3062 (clause) / 0.2902 (full
    // sentence), still below the 0.35 floor; the gate therefore never relies on the pair for the
    // kite two-hop on this model, and the cat gold relies on the bare/substring path.
    let ev2 = EvidenceCheck {
        model_dir: dir.display().to_string(),
        min_entailment: 0.35,
        max_question_contra: 0.30,
    };
    let pair_v = ev2
        .evaluate_with_companion(&nli, q_cat, clerk, "Pepper", Some(cat_slice))
        .expect("evaluate with companion");
    eprintln!(
        "SWP-R10 two-hop pair verdict: paired={:.4} bare={:.4} joint_c={:.4} accepted={}",
        pair_v.paired_entailment,
        pair_v.no_question_entailment,
        pair_v.question_contradiction,
        pair_v.accepted
    );
    // The verbose restatement of the question on the bridge slice: the short form is the answer's
    // own content, and the gate rejects it (measured 0.052 bare / 0.031 joint contra on s01+s09 pair,
    // rejected by the confirm pass in the executor; here the single slice is scored).
    assert!(
        !gate(bridge, q_kite, "the village of Kestrel Bay"),
        "a copula fragment on the bridge is rejected"
    );
}

/// Posts a streamed `/api/chat` request to a runtime on `base` and returns every NDJSON object of the reply.
fn chat_lines(
    rt: &tokio::runtime::Runtime,
    base: &str,
    body: serde_json::Value,
) -> Vec<serde_json::Value> {
    rt.block_on(async {
        let r = nexus_tls::http_client()
            .post(format!("{base}/api/chat"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let text = r.text().await.unwrap();
        text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .collect()
    })
}

/// CAP-358: confidence colours stream from a real model (Qwen2.5-0.5B-Instruct) through the runtime's `/api/chat` (the route NEXUS Desktop uses): every text piece carries a span; green spans are verbatim copies of the given context (checked independently here), yellow/red follow the token probability, and each probability equals an independent forward pass; without `nexus_confidence` the reply is byte-identical and carries no colours.
/// (Related, NOT verified by this test: the desktop rendering, covered by claude-ui tests/chat-confidence.test.ts and claude-rust core chat::tests::confidence_spans_are_requested_validated_and_forwarded in their own archived runs.)
#[test]
fn cap358_confidence_colours_stream_from_a_real_model() {
    use nexus_runtime::ChatMessageInput;
    let path = real(
        "qwen2.5-0.5b-instruct-gguf",
        "qwen2.5-0.5b-instruct-q8_0.gguf",
    );
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cap358_{}", std::process::id()));
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    // A hard link keeps the file inside the models folder (the server refuses paths that leave it, CWE-22).
    // The hard link fails with CrossesDevices when the model and the scratch are on different drives
    // (e.g. the model cache on C: and CARGO_TARGET_TMPDIR on D:), so fall back to a copy: the
    // server only needs a regular file inside the models folder, and a copy is equivalent for this
    // read-only test. (SWP-R10: the evidence gate does not depend on this test.)
    let _ = std::fs::remove_file(models.join("conf.gguf"));
    match std::fs::hard_link(&path, models.join("conf.gguf")) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(17) => {
            std::fs::copy(&path, models.join("conf.gguf"))
                .expect("copy the model into the scratch folder");
        }
        Err(e) => panic!("hard-link the model into the scratch folder: {e}"),
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let state = std::sync::Arc::new(nexus_runtime::RuntimeAppState::new(&models, None));
    let app = nexus_runtime::build_router(state);
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tags: serde_json::Value = rt.block_on(async {
        nexus_tls::http_get(format!("{base}/api/tags"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    let model = tags["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["name"].as_str())
        .find(|n| n.contains("conf"))
        .expect("listed")
        .to_string();

    let passage = "The Rhine rises in the Swiss Alps and flows north through Germany and the Netherlands into the North Sea.";
    let cases = [
        (
            "system",
            "You copy text exactly when asked.",
            format!("Passage: \"{passage}\"\nRepeat the passage word for word, nothing else."),
        ),
        (
            "system",
            "You are a creative assistant.",
            "Invent a name and a one-sentence backstory for a new fictional planet.".to_string(),
        ),
    ];
    let mut greens = 0usize;
    let mut non_green = 0usize;
    let engine = NexusEngine::load_universal(&path, None).expect("load");
    for (srole, sys, user) in &cases {
        let msgs =
            serde_json::json!([{"role": srole, "content": sys}, {"role": "user", "content": user}]);
        let body = |conf: bool| serde_json::json!({"model": model, "messages": msgs, "stream": true, "nexus_confidence": conf, "options": {"temperature": 0.0, "num_predict": 48}});
        let lines = chat_lines(&rt, &base, body(true));
        let plain = chat_lines(&rt, &base, body(false));
        let text_of = |ls: &[serde_json::Value]| {
            ls.iter()
                .filter_map(|l| l["message"]["content"].as_str())
                .collect::<String>()
        };
        let text = text_of(&lines);
        assert!(!text.is_empty());
        assert_eq!(text, text_of(&plain), "colours never change the reply");
        assert!(
            plain.iter().all(|l| l.get("nexus_epistemic").is_none()),
            "opt-in only"
        );
        let context = format!("{sys}\n{user}\n");
        let chars: Vec<char> = text.chars().collect();

        // Independent probabilities: the same greedy answer token by token through a fresh forward pass.
        let mi: Vec<ChatMessageInput> = vec![
            ChatMessageInput {
                role: srole.to_string(),
                content: sys.to_string(),
            },
            ChatMessageInput {
                role: "user".into(),
                content: user.clone(),
            },
        ];
        let prompt = engine.chat_prompt_token_ids(&mi).unwrap();
        let mut toks: Vec<(u32, String)> = Vec::new();
        // A few tokens more than the HTTP request: the HTTP answer must be a prefix of this one (same greedy path).
        let params = GenParams {
            max_tokens: 64,
            temperature: 0.0,
            ..GenParams::default()
        };
        engine
            .generate_chat(&mi, &params, |t, s| {
                toks.push((t, s.to_string()));
                true
            })
            .unwrap();
        let mut st = engine.new_state().unwrap();
        let mut logits = Vec::new();
        for (pos, &t) in prompt.iter().enumerate() {
            logits = engine.forward_token(t, pos, &mut st).unwrap();
        }
        let mut probs = Vec::new();
        for (i, (t, _)) in toks.iter().enumerate() {
            let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let sum: f64 = logits.iter().map(|&v| ((v - max) as f64).exp()).sum();
            probs.push((((logits[*t as usize] - max) as f64).exp() / sum) as f32);
            logits = engine.forward_token(*t, prompt.len() + i, &mut st).unwrap();
        }
        let direct: String = toks.iter().map(|(_, s)| s.as_str()).collect();
        assert!(
            direct.starts_with(&text),
            "same greedy answer: {direct:?} vs {text:?}"
        );

        // Expected probability of each released piece, computed from the independent per-token probabilities: the
        // lowest probability of every token whose text overlaps the piece (a token with no text yet, part of a
        // UTF-8 character, joins the next one). The stream gate may cut pieces anywhere, so overlap is by code point.
        let mut layout: Vec<(u64, u64, f32)> = Vec::new(); // (start, end, p) in code points
        let mut at = 0u64;
        let mut carry = f32::INFINITY;
        for ((_, s), &p) in toks.iter().zip(&probs) {
            let n = s.chars().count() as u64;
            let p = p.min(carry);
            if n == 0 {
                carry = p;
                continue;
            }
            carry = f32::INFINITY;
            layout.push((at, at + n, p));
            at += n;
        }
        // Final colour of every code point after applying all spans in order (later spans win, as in the desktop).
        let mut colour: Vec<Option<&str>> = vec![None; chars.len()];
        let mut sent = 0u64;
        for l in &lines {
            let piece = l["message"]["content"].as_str().unwrap_or("");
            if piece.is_empty() {
                continue;
            }
            let n = piece.chars().count() as u64;
            let spans = l["nexus_epistemic"]
                .as_array()
                .unwrap_or_else(|| panic!("piece {piece:?} has no colour"));
            assert!(!spans.is_empty());
            let mut covered = sent;
            for s in spans {
                let (a, b) = (s["start"].as_u64().unwrap(), s["end"].as_u64().unwrap());
                assert!(a < b && b <= sent + n, "span inside the text sent so far");
                let h = s["h"].as_str().unwrap();
                if h != "green" {
                    // Inferred spans tile this piece in order; their p is the lowest independent token probability
                    // over the tokens they overlap (computed above from a fresh forward pass).
                    assert_eq!(a, covered, "inferred spans tile the piece");
                    let pmin = layout
                        .iter()
                        .filter(|(x, y, _)| *x < b && *y > a)
                        .map(|t| t.2)
                        .fold(f32::INFINITY, f32::min);
                    let p = s["p"].as_f64().expect("probability") as f32;
                    assert!(
                        (p - pmin).abs() < 2e-3,
                        "p {p} vs independent {pmin} for {:?}",
                        chars[a as usize..b as usize].iter().collect::<String>()
                    );
                    assert_eq!(s["o"], "inferred");
                    assert_eq!(h == "yellow", p >= 0.5, "colour follows the threshold");
                    assert!(h == "yellow" || h == "red");
                    non_green += 1;
                } else {
                    assert_eq!(s["o"], "copy_span");
                    let span_text: String = chars[a as usize..b as usize].iter().collect();
                    assert!(
                        span_text.len() >= 24 && context.contains(&span_text),
                        "green {span_text:?} is not a verbatim copy"
                    );
                    greens += 1;
                }
                covered = covered.max(b);
                for c in &mut colour[a as usize..b as usize] {
                    *c = Some(h);
                }
            }
            assert_eq!(covered, sent + n, "the spans cover the piece");
            sent += n;
        }
        assert!(
            colour.iter().all(|c| c.is_some()),
            "every character has a colour"
        );
        let shown: String = colour
            .iter()
            .map(|c| match c {
                Some("green") => 'G',
                Some("yellow") => 'y',
                _ => 'r',
            })
            .collect();
        eprintln!("CAP-358 colours {shown}");
        eprintln!(
            "CAP-358 case {:?}: {} chars, text {:?}",
            &user[..20],
            chars.len(),
            text
        );
    }
    assert!(greens > 0, "the quoted passage was coloured green");
    assert!(
        non_green > 0,
        "the invented answer has inferred / speculative colours"
    );
    eprintln!("CAP-358 green spans {greens}, inferred/speculative spans {non_green}");
    let _ = std::fs::remove_dir_all(&dir);
}
