// =============================================================================
// File: crates/nexus-runtime/tests/twil_dbrt_parity_real.rs
// Purpose: Real-model parity check for the NXDB TwIL-8B track (nexus-database plan rows TWL-2/TWL-3): the
//          TwIL-8B GGUF loaded directly and the same model packed into `.dbrt` (`nexus-ollama dbrt-pack`) must give
//          bit-identical logits over the full vocabulary for a fixed real token sequence. Bit-identical logits mean
//          any benchmark run with the same sampler and seed scores the same on both paths.
//          Second check (TWL-4b): the native chat prompt equals the text TwIL's own chat template renders.
// Inputs: env NEXUS_TWIL_GGUF (path to TwIL-8B GGUF) and NEXUS_TWIL_DBRT (path to its `.dbrt`). Both are local,
//         operator-supplied files; the test is #[ignore]d and skips (passes trivially) when either is unset.
// Security: read-only loads through the engine's normal verified loaders (digest checks, CWE-345); no network; the
//           two ~9 GB models are loaded one after the other to stay inside RAM (CWE-400).
// Dependencies: workspace crates only. CPU only (no GPU work).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::NexusEngine;

/// Real TwIL-8B token ids (a chat answer about Fibonacci, produced by `nexus-runtime run`), so the check exercises
/// real embeddings and the template tokens, not synthetic ids.
const TOKENS: [u32; 24] = [
    100274, 100275, 8586, 596, 264, 13325, 734, 430, 4780, 279, 308, 12, 339, 80783, 1396, 25, 198,
    198, 74694, 12958, 198, 755, 76798, 7,
];

/// Full-vocabulary logits for `TOKENS`, one row per position.
fn logits(engine: &NexusEngine) -> Vec<Vec<f32>> {
    let mut st = engine.new_state().unwrap();
    TOKENS
        .iter()
        .enumerate()
        .map(|(pos, &t)| engine.forward_token(t, pos, &mut st).unwrap())
        .collect()
}

#[test]
#[ignore = "needs NEXUS_TWIL_GGUF and NEXUS_TWIL_DBRT (real TwIL-8B files, ~9 GB RAM each, loaded one at a time)"]
fn twil_gguf_and_dbrt_logits_are_bit_identical() {
    let (Ok(gguf), Ok(dbrt)) = (
        std::env::var("NEXUS_TWIL_GGUF"),
        std::env::var("NEXUS_TWIL_DBRT"),
    ) else {
        eprintln!("skipped: set NEXUS_TWIL_GGUF and NEXUS_TWIL_DBRT");
        return;
    };
    let a = {
        let file = open_direct(std::path::Path::new(&gguf), &DirectLoadOptions::default()).unwrap();
        logits(&NexusEngine::from_direct_file(file, None).unwrap())
    }; // engine dropped here, RAM freed before the second load
    let b = logits(&NexusEngine::load(std::path::Path::new(&dbrt), None).unwrap());
    assert_eq!(a.len(), b.len());
    let mut max_abs = 0f32;
    let mut differing = 0usize;
    for (ra, rb) in a.iter().zip(&b) {
        assert_eq!(ra.len(), rb.len(), "vocab size differs");
        for (x, y) in ra.iter().zip(rb) {
            if x.to_bits() != y.to_bits() {
                differing += 1;
                max_abs = max_abs.max((x - y).abs());
            }
        }
    }
    let argmax = |r: &Vec<f32>| {
        r.iter()
            .enumerate()
            .max_by(|p, q| p.1.total_cmp(q.1))
            .map(|p| p.0)
            .unwrap()
    };
    let greedy_same = a.iter().zip(&b).all(|(ra, rb)| argmax(ra) == argmax(rb));
    println!(
        "positions={} vocab={} differing_values={} max_abs_diff={} greedy_argmax_identical={}",
        a.len(),
        a[0].len(),
        differing,
        max_abs,
        greedy_same
    );
    assert_eq!(
        differing, 0,
        "logits are not bit-identical (max abs diff {max_abs})"
    );
}

/// Renders `template` the way Hugging Face does for `messages` with a generation prompt (sandboxed minijinja).
fn render_template(template: &str, messages: &[(&str, &str)]) -> String {
    let mut env = minijinja::Environment::new();
    // Same environment settings as Hugging Face's chat template renderer.
    env.set_syntax(
        minijinja::syntax::SyntaxConfig::builder()
            .trim_blocks(true)
            .lstrip_blocks(true)
            .build()
            .unwrap(),
    );
    env.set_fuel(Some(2_000_000)); // SECURITY: bounded evaluation of model metadata (CWE-400)
    env.add_template("chat", template).unwrap();
    let msgs: Vec<std::collections::BTreeMap<String, String>> = messages
        .iter()
        .map(|(r, c)| {
            std::collections::BTreeMap::from([
                ("role".into(), r.to_string()),
                ("content".into(), c.to_string()),
            ])
        })
        .collect();
    env.get_template("chat")
        .unwrap()
        .render(minijinja::context! { messages => msgs, add_generation_prompt => true, bos_token => "", eos_token => "" })
        .unwrap()
}

/// TWL-4b on the real model: the native chat prompt for TwIL-8B is exactly the text its own template renders, with
/// the empty system turn and the `<think>\n` generation prefix (thinking on, the template default). Before TWL-4b the
/// prompt lacked both, so the model answered with an empty `<think></think>` (run 2026-12-12_124403Z_twil-dbrt).
/// Reads only the GGUF header and tokenizer (no tensors), so it runs in seconds.
#[test]
#[ignore = "needs NEXUS_TWIL_GGUF (real TwIL-8B GGUF; only its metadata is read)"]
fn twil_chat_prompt_matches_its_template() {
    let Ok(gguf) = std::env::var("NEXUS_TWIL_GGUF") else {
        eprintln!("skipped: set NEXUS_TWIL_GGUF");
        return;
    };
    chat_prompt_matches_template(&gguf);
}

/// The same check for any other ChatML GGUF (NEXUS_CHAT_GGUF), e.g. the Qwen2.5-Coder model of the LiveCodeBench
/// smoke runs, so TWL-4b is shown not to change models whose templates were already rendered right.
#[test]
#[ignore = "needs NEXUS_CHAT_GGUF (any GGUF with a ChatML template; only its metadata is read)"]
fn other_chatml_prompt_matches_its_template() {
    let Ok(gguf) = std::env::var("NEXUS_CHAT_GGUF") else {
        eprintln!("skipped: set NEXUS_CHAT_GGUF");
        return;
    };
    chat_prompt_matches_template(&gguf);
}

/// Native chat prompt == the model's own template text, for two conversations.
fn chat_prompt_matches_template(gguf: &str) {
    let file = nexus_ollama::GgufFile::open(&gguf).unwrap();
    let spec = file
        .extract_tokenizer()
        .expect("TwIL GGUF carries its tokenizer");
    let template = spec
        .chat_template
        .clone()
        .expect("TwIL GGUF carries its chat template");
    let tok = nexus_runtime::RuntimeTokenizer::from_manifest(&spec, spec.vocab.len());
    for conv in [
        vec![(
            "user",
            "Write a Python function that returns the n-th Fibonacci number.",
        )],
        vec![
            ("system", "You are a careful competitive programmer."),
            ("user", "Read N and print N*2."),
        ],
    ] {
        let msgs: Vec<nexus_runtime::ChatMessageInput> = conv
            .iter()
            .map(|(r, c)| nexus_runtime::ChatMessageInput {
                role: r.to_string(),
                content: c.to_string(),
            })
            .collect();
        let ids = tok.encode_chat(&msgs);
        let ours = tok.decode(&ids, false);
        let theirs = render_template(&template, &conv);
        println!(
            "rendered tail: {:?}",
            &theirs[theirs.len().saturating_sub(40)..]
        );
        assert_eq!(ours, theirs);
    }
}
