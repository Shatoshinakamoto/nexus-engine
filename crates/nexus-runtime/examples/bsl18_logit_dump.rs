//! BSL-18 feasibility lab (Basalt plan): dump the exact logits of greedy decoding so an offline script can test how
//! many LM-head rows an exact (error-bounded) 2-bit screen would still have to rescore.
//!
//! Usage: `bsl18_logit_dump MODEL OUT.f32 STEPS PROMPT_FILE...` (STEPS 1..=512 per prompt). Writes one little-endian
//! f32 row of `vocab` logits per generated token to OUT.f32 and prints a JSON line with the shape.
//!
//! Study tool only (not part of the product). Security: bounded steps and prompt length (CWE-400); the output path is
//! the operator's own; prompts are read as text and never executed.

use std::io::Write;
use std::path::Path;

use nexus_runtime::NexusEngine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        return Err("usage: bsl18_logit_dump MODEL OUT.f32 STEPS PROMPT_FILE...".into());
    }
    // SECURITY: bounded work (CWE-400).
    let steps: usize = args[2].parse::<usize>()?.clamp(1, 512);
    let engine = NexusEngine::load(Path::new(&args[0]), None)?;
    let mut out = std::io::BufWriter::new(std::fs::File::create(&args[1])?);
    let (mut rows, mut vocab) = (0usize, 0usize);
    for file in &args[3..] {
        let text = std::fs::read_to_string(file)?;
        let mut ids = engine.tokenizer().encode(&text, true);
        ids.truncate(2048);
        if ids.is_empty() {
            continue;
        }
        let mut state = engine.new_state()?;
        for (pos, &t) in ids[..ids.len() - 1].iter().enumerate() {
            engine.forward_token_no_logits(t, pos, &mut state)?;
        }
        let mut tok = *ids.last().unwrap_or(&0);
        let mut pos = ids.len() - 1;
        for _ in 0..steps {
            let logits = engine.forward_token(tok, pos, &mut state)?;
            vocab = logits.len();
            for v in &logits {
                out.write_all(&v.to_le_bytes())?;
            }
            rows += 1;
            tok = logits
                .iter()
                .enumerate()
                .fold((0usize, f32::NEG_INFINITY), |b, (i, &v)| {
                    if v > b.1 {
                        (i, v)
                    } else {
                        b
                    }
                })
                .0 as u32;
            pos += 1;
        }
    }
    out.flush()?;
    println!("{}", serde_json::json!({"rows": rows, "vocab": vocab}));
    Ok(())
}
