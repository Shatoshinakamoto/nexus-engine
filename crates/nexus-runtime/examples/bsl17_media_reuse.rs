//! BSL-17 study: time follow-up questions about the same picture with the media prefix cache on and off, on a real
//! vision model, and check that the answers are identical.
//!
//! Usage: `cargo run --release -p nexus-runtime --example bsl17_media_reuse -- <model.gguf> <a.png> <b.png> [reps]`
//! (the vision projector next to the model is used, as `nexus-runtime run` does). Prints one line per request:
//! picture, question, cache on/off, time to the first token's logits (prefill, including picture encode), reused
//! tokens, and whether the reply equals the uncached reply.
//!
//! Security: reads only the paths given (a local model and two local PNGs); PNG decoding is the runtime's own checked
//! decoder (`image_codec`, CWE-20). No network, no writes.

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::decode_png_rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::time::Instant;

fn load(path: &str) -> NexusEngine {
    let file = open_direct(std::path::Path::new(path), &DirectLoadOptions::default())
        .expect("model opens");
    NexusEngine::from_direct_file(file, None).expect("engine loads")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: bsl17_media_reuse <model.gguf> <a.png> <b.png> [reps]");
        std::process::exit(2);
    }
    let reps: usize = args
        .get(4)
        .and_then(|r| r.parse().ok())
        .unwrap_or(3)
        .clamp(1, 20);
    let pics: Vec<_> = args[2..4]
        .iter()
        .map(|p| decode_png_rgb(&std::fs::read(p).expect("png")).expect("png"))
        .collect();
    let plain = load(&args[1]);
    let cached = load(&args[1]);
    cached.enable_prefix_cache(8, 16_384);
    std::env::set_var("NEXUS_PREFIX_MEDIA", "1");
    let qs = [
        "Describe this image briefly.",
        "What colors do you see?",
        "What shape is in the picture?",
    ];
    let params = GenParams {
        max_tokens: 24,
        temperature: 0.0,
        ..GenParams::default()
    };
    for rep in 0..reps {
        for (pi, pic) in pics.iter().enumerate() {
            for q in qs {
                let msgs = vec![ChatMessageInput {
                    role: "user".into(),
                    content: q.into(),
                }];
                let mut line = format!("rep={rep} pic={pi} q={q:?}");
                let mut texts = Vec::new();
                for (name, e) in [("off", &plain), ("on", &cached)] {
                    let before = e.prefix_cache_stats().reused_tokens;
                    let t0 = Instant::now();
                    let r = e
                        .generate_chat_images(&msgs, &[(0, pic.clone())], &params, |_, _| true)
                        .expect("reply");
                    let total = t0.elapsed().as_secs_f64() * 1e3;
                    let reused = e.prefix_cache_stats().reused_tokens - before;
                    line += &format!(
                        " {name}: ttft_ms={:.0} total_ms={total:.0} reused={reused}",
                        r.ttft_ms
                    );
                    texts.push(r.text);
                }
                line += &format!(" same={}", texts[0] == texts[1]);
                println!("{line}");
            }
        }
    }
}
