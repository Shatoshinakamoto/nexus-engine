// =============================================================================
// File: crates/nexus-runtime/examples/runtime_rows_lab.rs
// @security CWE-20, CWE-200, CWE-400; NIST SI-10, SA-11: see "Security" below.
// Purpose: Real-model measurements for the rows closed on 2026-12-26. TEST TOOLING ONLY, nothing ships it.
//   exits   MODEL TEXT          SWP-W1: does an earlier layer already name the final next token, and how surely
//   experts MODEL TEXT          SWP-W5: can the next layer's experts be guessed before its attention runs
//   pages   MODEL [TOKENS]      SWP-R6: planted facts answered with all KV pages and with the best 50 / 25 / 10 %
//   shared  MODEL [TOKENS]      RTM-10: a decode step of 1..8 sessions on one shared prompt, batched and one by one
//   width   MODEL               RCR-9: speculative decoding with drafts from a narrower pass of the same model
//   answers MODEL               RTM-13: cost of k answers from one prompt against one answer
//   capped  MODEL [TOKENS]      RCR-7, SWP-W5: disk bytes and time per token of 1, 2 and 4 sessions. Run it in a memory
//                               cgroup smaller than the model; Linux only (reads /proc/self/io)
// Inputs / trust boundary: a model path and a text file the operator names; the model goes through the engine's own
//   bounded loaders. Output: JSON lines on stdout. No network, no writes.
// Security: sizes are clamped (CWE-400, CWE-20); only the model's file name is printed (CWE-200).
// Dependencies: nexus_runtime and serde_json (already dev-dependencies).
// Usage: cargo run --release -p nexus-runtime --example runtime_rows_lab -- exits MODEL.gguf TEXT.txt
// =============================================================================

use nexus_runtime::engine::{SpecOptions, WidthDraftOptions};
use nexus_runtime::superposed_drafts::run_alternatives;
use nexus_runtime::tokenizer::ChatMessageInput;
use nexus_runtime::{BatchToken, GenParams, InferenceState, NexusEngine};
use serde_json::json;
use std::time::Instant;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [mode, model, rest @ ..] = args.as_slice() else {
        return Err("usage: runtime_rows_lab MODE MODEL [ARG]".into());
    };
    let engine = NexusEngine::load(model, None)?;
    let name = std::path::Path::new(model)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    println!("{}", json!({ "mode": mode, "model": name }));
    let size = |default: usize| -> usize {
        rest.first()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
            .clamp(64, 16_384)
    };
    match mode.as_str() {
        "exits" | "experts" => {
            let text = std::fs::read_to_string(rest.first().ok_or("give a text file")?)?;
            let mut ids = engine.tokenizer().encode(&text, true);
            ids.truncate(400);
            if mode == "exits" {
                exits(&engine, &ids)
            } else {
                experts(&engine, &ids)
            }
        }
        "pages" => pages(&engine, size(2000)),
        "shared" => shared(&engine, size(4096)),
        "width" => width(&engine),
        "answers" => answers(&engine),
        "capped" => capped(&engine, size(64)),
        _ => Err("unknown mode".into()),
    }
}

/// SWP-W1. For each layer: agreement with the last layer over all positions, and over the positions where the layer is
/// at least 90 % sure (with their share), which is what an exit rule with a confidence bar would use.
fn exits(engine: &NexusEngine, ids: &[u32]) -> Res<()> {
    let p = engine.probe_layers(ids, 32)?;
    let layers = engine.manifest().layers.len();
    for l in 0..layers {
        let same = |e: &&Vec<nexus_runtime::layer_probe::ExitGuess>| {
            e.last().is_some_and(|last| last.token == e[l].token)
        };
        let sure: Vec<_> = p.exits.iter().filter(|e| e[l].probability >= 0.9).collect();
        println!(
            "{}",
            json!({
                "layer": l + 1, "depth": (l + 1) as f64 / layers as f64, "positions": p.exits.len(),
                "agreement": p.exits.iter().filter(same).count() as f64 / p.exits.len().max(1) as f64,
                "sure_share": sure.len() as f64 / p.exits.len().max(1) as f64,
                "sure_agreement": sure.iter().copied().filter(same).count() as f64 / sure.len().max(1) as f64,
            })
        );
    }
    Ok(())
}

fn experts(engine: &NexusEngine, ids: &[u32]) -> Res<()> {
    let p = engine.probe_layers(ids, usize::MAX)?;
    let sum = |f: fn(&nexus_runtime::layer_probe::ExpertHits) -> u64| {
        p.experts.iter().map(f).sum::<u64>()
    };
    let used = sum(|h| h.used).max(1) as f64;
    println!(
        "{}",
        json!({ "tokens": ids.len(), "guess_hit_rate": sum(|h| h.guessed) as f64 / used,
                "previous_token_hit_rate": sum(|h| h.repeated) as f64 / used, "layers": p.experts })
    );
    Ok(())
}

const PEOPLE: [&str; 12] = [
    "Mara", "Tobias", "Ines", "Olaf", "Priya", "Jonah", "Lucia", "Emre", "Freya", "Kofi", "Nadia",
    "Pavel",
];
const COLOURS: [&str; 12] = [
    "violet", "orange", "silver", "green", "yellow", "crimson", "white", "brown", "black", "pink",
    "blue", "golden",
];

/// SWP-R6: twelve facts spread over a long text, one question each. The score is right answers, and agreement is
/// "same first line as with every page".
fn pages(engine: &NexusEngine, tokens: usize) -> Res<()> {
    let filler =
        "The harbour office keeps a daily log of tides, wind and the ships that wait for cargo. ";
    let per = engine.tokenizer().encode(filler, false).len().max(1);
    let gap = (tokens / per / PEOPLE.len()).max(1);
    let mut text = String::new();
    for (who, colour) in PEOPLE.iter().zip(COLOURS) {
        text.push_str(&filler.repeat(gap));
        text.push_str(&format!("{who} keeps a {colour} boat at the pier. "));
    }
    let params = GenParams {
        max_tokens: 24,
        temperature: 0.0,
        ..GenParams::default()
    };
    // The long text is read once; every question then starts from its cached pages.
    engine.enable_prefix_cache(4, 65_536);
    let mut exact: Vec<String> = Vec::new();
    for percent in [0u8, 50, 25, 10] {
        engine.set_kv_page_select(percent);
        let (mut right, mut agree, mut decode_ms, mut made) = (0, 0, 0.0, 0usize);
        for (i, who) in PEOPLE.iter().enumerate() {
            let q = format!(
                "{text}\n\nWhat colour is the boat of {who}? Answer in one short sentence."
            );
            let ids = engine.chat_prompt_token_ids(&[ChatMessageInput {
                role: "user".into(),
                content: q,
            }])?;
            let mut s = engine.begin_session(ids, &params, SpecOptions::off())?;
            while !s.prefill(usize::MAX)? {}
            let t = Instant::now();
            let mut quiet = |_: u32, _: &str| true;
            while !s.is_done() {
                s.step(&mut quiet)?;
            }
            decode_ms += t.elapsed().as_secs_f64() * 1e3;
            let r = s.finish(&mut quiet);
            made += r.generated_tokens;
            right += usize::from(r.text.to_lowercase().contains(COLOURS[i]));
            if percent == 0 {
                exact.push(r.text.clone());
            }
            agree += usize::from(r.text == exact[i]);
        }
        println!(
            "{}",
            json!({ "percent": if percent == 0 { 100 } else { percent }, "right": right, "same_text": agree,
                    "of": PEOPLE.len(), "ms_per_token": decode_ms / made.max(1) as f64 })
        );
    }
    engine.set_kv_page_select(0);
    Ok(())
}

/// RTM-10: median step time of `n` sessions that share one prompt, and a checksum of their logits. Run it a second time
/// with `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK=18446744073709551615` for the per-session attention it is compared with.
fn shared(engine: &NexusEngine, tokens: usize) -> Res<()> {
    let vocab = engine.manifest().architecture.vocab_size as u32;
    let ids: Vec<u32> = (0..tokens as u32)
        .map(|i| 100 + (i * 7919) % (vocab - 200))
        .collect();
    let mut base = engine.new_state()?;
    engine.forward_chain(&ids, 0, &mut base, false)?;
    for n in [1usize, 2, 4, 8] {
        let before = nexus_runtime::engine::shared_tile_runs();
        let mut ms = Vec::new();
        let mut sum = 0u64;
        let mut states: Vec<InferenceState> = (0..n).map(|_| base.clone()).collect();
        for i in 0..16 {
            let items: Vec<BatchToken> = (0..n)
                .map(|s| BatchToken {
                    state: s,
                    token: 200 + (s * 31 + i) as u32,
                    pos: tokens + i,
                    want_logits: true,
                })
                .collect();
            let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
            let t = Instant::now();
            let out = engine.forward_batch(&mut refs, &items)?;
            ms.push(t.elapsed().as_secs_f64() * 1e3);
            for x in out.into_iter().flatten().flatten() {
                sum = sum.rotate_left(5) ^ u64::from(x.to_bits());
            }
        }
        ms.sort_by(f64::total_cmp);
        println!(
            "{}",
            json!({ "sessions": n, "prefix": tokens, "step_ms": ms[ms.len() / 2], "logits_checksum": sum,
                    "tiles_ran": nexus_runtime::engine::shared_tile_runs() > before })
        );
    }
    Ok(())
}

const TASKS: [&str; 3] = [
    "Write a Python function that returns the longest palindromic substring of a string.",
    "Explain in five sentences how a hash map handles collisions.",
    "List ten countries in Europe with their capitals, one per line.",
];

fn width(engine: &NexusEngine) -> Res<()> {
    let params = GenParams {
        max_tokens: 96,
        temperature: 0.0,
        ..GenParams::default()
    };
    let mixes = [
        (1.0, 0.25, 25u8),
        (1.0, 0.5, 0),
        (0.5, 0.5, 0),
        (0.67, 1.0, 0),
        (1.0, 0.1, 25),
    ];
    let run = |spec: &SpecOptions| -> Res<(Vec<Vec<u32>>, f64, usize, u64, u64)> {
        let (mut all, mut ms, mut n, mut proposed, mut accepted) = (Vec::new(), 0.0, 0, 0u64, 0u64);
        for task in TASKS {
            let ids = engine.chat_prompt_token_ids(&[ChatMessageInput {
                role: "user".into(),
                content: task.into(),
            }])?;
            let mut s = engine.begin_session(ids, &params, spec.clone())?;
            while !s.prefill(usize::MAX)? {}
            let t = Instant::now();
            let mut quiet = |_: u32, _: &str| true;
            while !s.is_done() {
                s.step(&mut quiet)?;
            }
            ms += t.elapsed().as_secs_f64() * 1e3;
            let r = s.finish(&mut quiet);
            n += r.generated_tokens;
            proposed += r.speculative.proposed;
            accepted += r.speculative.accepted;
            all.push(r.token_ids);
        }
        Ok((all, ms, n, proposed, accepted))
    };
    let (plain, plain_ms, n, _, _) = run(&SpecOptions::off())?;
    println!(
        "{}",
        json!({ "plain_ms_per_token": plain_ms / n.max(1) as f64, "tokens": n })
    );
    for (heads, ffn, page_percent) in mixes {
        let w = WidthDraftOptions {
            heads,
            ffn,
            page_percent,
        };
        let (got, ms, _, proposed, accepted) = run(&SpecOptions::width_draft(w, 4))?;
        println!(
            "{}",
            json!({ "heads": heads, "ffn": ffn, "pages": page_percent, "same_tokens": got == plain,
                    "speedup": plain_ms / ms, "proposed": proposed, "accepted": accepted,
                    "acceptance": accepted as f64 / proposed.max(1) as f64 })
        );
    }
    Ok(())
}

fn answers(engine: &NexusEngine) -> Res<()> {
    let params = GenParams {
        max_tokens: 96,
        temperature: 0.7,
        ..GenParams::default()
    };
    for task in TASKS {
        let ids = engine.chat_prompt_token_ids(&[ChatMessageInput {
            role: "user".into(),
            content: task.into(),
        }])?;
        let mut one = 0.0;
        for k in [1usize, 3, 5] {
            let seeds: Vec<u64> = (1..=k as u64).collect();
            let a = run_alternatives(engine, ids.clone(), &params, &seeds)?;
            // Answers stop at different lengths, so the comparison is per written token row of the longest answer.
            let steps = a
                .results
                .iter()
                .map(|r| r.generated_tokens)
                .max()
                .unwrap_or(1)
                .max(1);
            let per_step = a.decode_ms / steps as f64;
            if k == 1 {
                one = per_step;
            }
            println!(
                "{}",
                json!({ "k": k, "batched": a.batched, "prefill_ms": a.prefill_ms, "decode_ms": a.decode_ms,
                        "steps": steps, "step_cost_vs_one": per_step / one })
            );
        }
    }
    Ok(())
}

/// RCR-7 / SWP-W5: sessions with different prompts decode together while the model does not fit into memory. `size` sets
/// the prompt tokens; each case is warmed up by its prompts, then six steps are measured.
fn capped(engine: &NexusEngine, tokens: usize) -> Res<()> {
    let from_disk = || -> Res<u64> {
        let io = std::fs::read_to_string("/proc/self/io")?;
        let line = io.lines().find_map(|l| l.strip_prefix("read_bytes: "));
        Ok(line.ok_or("no read_bytes")?.trim().parse()?)
    };
    let vocab = engine.manifest().architecture.vocab_size as u32;
    for n in [1usize, 2, 4] {
        let mut states = Vec::new();
        for s in 0..n {
            let ids: Vec<u32> = (0..tokens.min(64) as u32)
                .map(|i| 100 + (i * 7919 + s as u32 * 104_729) % (vocab - 200))
                .collect();
            let mut st = engine.new_state()?;
            engine.forward_chain(&ids, 0, &mut st, false)?;
            states.push(st);
        }
        let steps = 6;
        let (before, t, mut sum) = (from_disk()?, Instant::now(), 0u64);
        for i in 0..steps {
            let items: Vec<BatchToken> = (0..n)
                .map(|s| BatchToken {
                    state: s,
                    token: 300 + (s * 977 + i * 131) as u32,
                    pos: tokens.min(64) + i,
                    want_logits: true,
                })
                .collect();
            let mut refs: Vec<&mut InferenceState> = states.iter_mut().collect();
            for x in engine
                .forward_batch(&mut refs, &items)?
                .into_iter()
                .flatten()
                .flatten()
            {
                sum = sum.rotate_left(5) ^ u64::from(x.to_bits());
            }
        }
        let made = (n * steps) as f64;
        println!(
            "{}",
            json!({ "sessions": n, "mib_read_per_token": (from_disk()? - before) as f64 / 1048576.0 / made,
                    "ms_per_token": t.elapsed().as_secs_f64() * 1e3 / made, "logits_checksum": sum })
        );
    }
    Ok(())
}
