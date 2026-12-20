//! nli_gate_probe: measures a candidate evidence-relevance gate with the real MiniLM NLI
//! cross-encoder, using the exact slices and answers of the recorded SWP-R10 two-hop failure.
//!
//! Usage: nli_gate_probe NLI_DIR CASES.json
//! Each case in CASES.json: {"id": "...", "premise": "...", "hypothesis": "..."}
//! Prints one JSON line per pair with the three labels resolved by name.
//! Test tool, not shipped. Reads only the given paths (CWE-200: prints ids and texts).

use std::path::Path;

use nexus_runtime::fourth_mode_nli::NliModel;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = Path::new(
        args.first()
            .ok_or("usage: nli_gate_probe <nli_model_dir> <cases.json>")?,
    );
    let cases: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(args.get(1).ok_or("missing cases file")?)?)?;
    let model = NliModel::load(dir)?;
    let labels = &model.labels;
    println!("labels={labels:?}");
    for c in &cases {
        let id = c["id"].as_str().unwrap_or("?");
        let p = c["premise"].as_str().unwrap_or("");
        let h = c["hypothesis"].as_str().unwrap_or("");
        let probs = model.classify(p, h)?;
        let pick = |name: &str| probs[labels.iter().position(|l| l == name).unwrap_or(0)];
        println!(
            "{{\"id\":{id:?},\"entail\":{:.6},\"contra\":{:.6},\"neutral\":{:.6},\"premise\":{p:?},\"hypothesis\":{h:?}}}",
            pick("entailment"),
            pick("contradiction"),
            pick("neutral")
        );
    }
    Ok(())
}
