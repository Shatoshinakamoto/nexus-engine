//! confidence_auroc: how well the engine's top-1 probability flags wrong next tokens (arena lab L9, in-engine).
//!
//! Purpose: re-measure the lab's escalation signal on the real engine before relying on
//! `GenerationResult::confidence`. Teacher-forced over text files: at each position the engine's logits give the
//! top-1 probability (`nexus_runtime::confidence::top1_probability`) and whether the argmax equals the true next
//! token. Prints one JSON line per file and one summary line: error rate, AUROC of low top-1 probability for
//! "wrong", and the share of wrong tokens flagged by `top1 < 0.5` (recall) with its precision.
//!
//! Usage: `quant_ppl`-style: `confidence_auroc MODEL.nexus MAX_TOKENS FILE...`
//! Security: reads only the given paths; token count capped at 4096 per file (CWE-400); prints file names only
//! (CWE-200). Test tool, not shipped.

use std::path::Path;

use nexus_runtime::confidence::{top1_probability, LOW_TOP1};
use nexus_runtime::NexusEngine;

/// Mann-Whitney AUROC: probability that a random positive scores above a random negative (ties count half).
fn auroc(scores: &[(f32, bool)]) -> f64 {
    let mut v = scores.to_vec();
    v.sort_by(|a, b| a.0.total_cmp(&b.0));
    let (mut rank_sum, mut pos, mut i) = (0.0f64, 0usize, 0usize);
    while i < v.len() {
        let mut j = i;
        while j < v.len() && v[j].0 == v[i].0 {
            j += 1;
        }
        let avg = (i + j + 1) as f64 / 2.0; // mean of ranks i+1..=j
        for item in &v[i..j] {
            if item.1 {
                rank_sum += avg;
                pos += 1;
            }
        }
        i = j;
    }
    let neg = v.len() - pos;
    if pos == 0 || neg == 0 {
        return f64::NAN;
    }
    (rank_sum - (pos * (pos + 1)) as f64 / 2.0) / (pos * neg) as f64
}

fn summary(label: &str, rows: &[(f32, bool)]) -> serde_json::Value {
    let wrong = rows.iter().filter(|r| r.1).count();
    let flagged = rows.iter().filter(|r| r.0 < LOW_TOP1).count();
    let hit = rows.iter().filter(|r| r.1 && r.0 < LOW_TOP1).count();
    // Score = -top1 so that "less sure" ranks higher for the positive class "wrong".
    let neg: Vec<(f32, bool)> = rows.iter().map(|&(p, w)| (-p, w)).collect();
    serde_json::json!({
        "file": label, "positions": rows.len(), "error_rate": wrong as f64 / rows.len().max(1) as f64,
        "auroc_low_top1": auroc(&neg),
        "flag_recall": hit as f64 / wrong.max(1) as f64,
        "flag_precision": hit as f64 / flagged.max(1) as f64,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        return Err("usage: confidence_auroc MODEL.nexus MAX_TOKENS FILE...".into());
    }
    let max_tokens: usize = args[1].parse::<usize>()?.clamp(2, 4096);
    let engine = NexusEngine::load(Path::new(&args[0]), None)?;
    let mut all = Vec::new();
    for file in &args[2..] {
        let text = std::fs::read_to_string(file)?;
        let mut ids = engine.tokenizer().encode(&text, true);
        ids.truncate(max_tokens);
        let mut st = engine.new_state()?;
        let mut rows = Vec::new();
        for (p, &t) in ids.iter().enumerate() {
            let l = engine.forward_token(t, p, &mut st)?;
            if let (Some(&next), Some(top1)) = (ids.get(p + 1), top1_probability(&l)) {
                let arg = l
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|(i, _)| i as u32)
                    .unwrap_or(0);
                rows.push((top1, arg != next));
            }
        }
        let name = Path::new(file)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?");
        println!("{}", summary(name, &rows));
        all.extend(rows);
    }
    println!("{}", summary("ALL", &all));
    Ok(())
}
