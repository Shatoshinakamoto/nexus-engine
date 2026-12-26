//! examples/latency_lab.rs -- latency measurement harness for the latency audit (LAT ids,
//! `docs/roadmap/LATENCY-PLAN.md`). TEST TOOLING ONLY: nothing in the runtime, server or desktop calls it, and deleting
//! this one file removes it (owner rule 2026-12-05: experimental code one file from removal).
//!
//! What it measures, on one real model file, with the shipped engine API only:
//! * `tokenize_ms`: time to encode a long synthetic text (about 24 KB) with the model's own tokenizer.
//! * `prefill`: time to first token for prompts of about 64, 512 and 1,536 tokens (greedy, one new token).
//! * `decode_short` / `decode_long`: greedy decode speed after a short and after a ~1,536-token prompt, measured as
//!   (generated - 1) tokens over (total - ttft) time, so prefill is not counted.
//! * `sampled`: decode speed with temperature 0.8, top-k 40, top-p 0.9 (the sampler on the hot path).
//! * Greedy token ids for every greedy row, so two builds can be compared for identical output.
//!
//! Inputs / trust boundary: a model path from the command line (a file the operator chose; parsed by the engine's own
//! bounded loaders, CWE-20/125) and two small integers. Output: one JSON object on stdout. No network, no writes.
//!
//! Security: lengths and repeat counts are clamped (CWE-400); no secrets or paths other than the model file name are
//! printed (CWE-200). Dependencies: only crates the runtime already uses (serde_json).
//!
//! Usage: cargo run --release -p nexus-runtime --example latency_lab -- MODEL.gguf [REPS]

use nexus_runtime::{GenParams, NexusEngine};
use std::time::Instant;

/// One paragraph of plain English repeated to build long prompts; varied words so BPE does real merging.
const PARA: &str = "The quick brown fox studies distributed systems at night, writing careful notes about caches, \
queues, and the latency of every request it sends across the network. Engineers measure before they optimise, \
because intuition about performance is often wrong; profiles, flame graphs and repeated runs tell the truth. ";

/// Builds a prompt of roughly `target_tokens` tokens for `engine` by repeating [`PARA`] and trimming by token count.
///
/// Security: the repeat count is capped at 400 paragraphs (CWE-400).
fn prompt_of(engine: &NexusEngine, target_tokens: usize) -> String {
    let mut text = String::from("Summarise the following notes in one sentence.\n\n");
    for _ in 0..400 {
        if engine.prompt_token_ids(&text).map(|v| v.len()).unwrap_or(0) >= target_tokens {
            break;
        }
        text.push_str(PARA);
    }
    text
}

/// Greedy parameters with `max_tokens` new tokens.
fn greedy(max_tokens: usize) -> GenParams {
    GenParams {
        max_tokens,
        temperature: 0.0,
        top_k: 40,
        top_p: 0.9,
        repetition_penalty: 1.0,
        seed: 42,
        stop_sequences: vec![],
    }
}

/// Runs one generation and returns (ttft_ms, decode tok/s, generated token ids).
fn run(engine: &NexusEngine, prompt: &str, p: &GenParams) -> (f64, f64, Vec<u32>, usize) {
    let r = engine.generate(prompt, p, |_, _| true).expect("generate");
    let dec_ms = (r.total_ms - r.ttft_ms).max(1e-9);
    let tps = if r.generated_tokens > 1 {
        (r.generated_tokens - 1) as f64 / (dec_ms / 1000.0)
    } else {
        0.0
    };
    (r.ttft_ms, tps, r.token_ids, r.prompt_tokens)
}

/// Asks the operating system to forget what it keeps of the file in memory, so that the model comes from the disk again.
/// Pages that another program uses stay. Works on Linux and Windows; elsewhere it stops the run instead of printing a
/// number that means nothing.
fn forget_cached_pages(path: &str) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path).expect("open the model");
        // SAFETY: an open descriptor and plain numbers. The call is a hint about the pages of this file and changes no
        // data. Length 0 means up to the end.
        let code =
            unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        assert_eq!(code, 0, "posix_fadvise failed");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Windows drops the cached pages of a file when it is opened without buffering and nobody else has it open.
        const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(path)
            .expect("open the model");
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    panic!("LAT_COLD works on Linux and Windows only; '{path}' was not touched");
}

/// Median time in microseconds to read 4 KiB, from 33 places spread over the file. A page that is still in memory takes a
/// few microseconds, one from an SSD 40 or more. The reads fetch a few MiB, which does not warm up a model.
fn page_read_us(path: &str) -> f64 {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).expect("open the model");
    let step = file.metadata().expect("size of the model").len() / 34;
    let mut page = [0u8; 4096];
    let times: Vec<f64> = (1..=33)
        .map(|place| {
            file.seek(SeekFrom::Start(place * step)).expect("seek");
            let t = Instant::now();
            // Fewer bytes than asked for are fine: only the time counts.
            let _ = file.read(&mut page).expect("read the model");
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    median(&times)
}

/// Median of a small sample (the sample is copied, not modified).
fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    s[s.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // LAT_ONLY=sse (LAT-14): cost of the server hop for one streamed token, no model needed. Measures, per chunk,
    // (a) building the OpenAI `chat.completion.chunk` JSON the way server.rs does (json! value, then to_string),
    // (b) the same bytes from a prebuilt prefix/suffix with only the text escaped by serde_json,
    // (c) handing an SSE `Event` through a bounded tokio mpsc channel (blocking_send) to an async reader.
    // Median ns of 20,000 chunks each, 5 rounds. Reads no input beyond env switches (no trust boundary).
    if std::env::var("LAT_ONLY").as_deref() == Ok("sse") {
        use axum::response::sse::Event;
        let n = 20_000usize;
        let id = "chatcmpl-0123456789abcdef".to_string();
        let model = "qwen2.5-0.5b-instruct-q8_0".to_string();
        let pieces: Vec<String> = (0..n).map(|i| format!(" tok{}\"\n", i % 97)).collect();
        let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        for _ in 0..5 {
            // (a) current pattern.
            let t = Instant::now();
            let mut bytes = 0usize;
            for p in &pieces {
                let ch = serde_json::json!({
                    "id": id, "object": "chat.completion.chunk", "created": 1_700_000_000u64, "model": model,
                    "choices": [{ "index": 0, "delta": { "role": "assistant", "content": p }, "finish_reason": serde_json::Value::Null }]
                });
                bytes += ch.to_string().len();
            }
            a.push(t.elapsed().as_nanos() as f64 / n as f64);
            // (b) template: identical bytes (serde_json sorts no keys here: json! keeps insertion order only with
            // preserve_order; we compare lengths below so a mismatch is visible).
            let prefix = "{\"choices\":[{\"delta\":{\"content\":".to_string();
            let suffix = format!(
                ",\"role\":\"assistant\"}},\"finish_reason\":null,\"index\":0}}],\"created\":1700000000,\"id\":{},\"model\":{},\"object\":\"chat.completion.chunk\"}}",
                serde_json::to_string(&id).unwrap(),
                serde_json::to_string(&model).unwrap()
            );
            let t = Instant::now();
            let mut bytes_b = 0usize;
            for p in &pieces {
                let mut s = String::with_capacity(prefix.len() + suffix.len() + p.len() + 8);
                s.push_str(&prefix);
                s.push_str(&serde_json::to_string(p.as_str()).unwrap());
                s.push_str(&suffix);
                bytes_b += s.len();
            }
            b.push(t.elapsed().as_nanos() as f64 / n as f64);
            assert_eq!(bytes, bytes_b, "template must produce the same bytes");
            // (c) channel hop with an async reader, like Sse::new(ReceiverStream).
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Event>(64);
            let reader = rt.spawn(async move {
                let mut k = 0usize;
                while rx.recv().await.is_some() {
                    k += 1;
                }
                k
            });
            let t = Instant::now();
            for p in &pieces {
                tx.blocking_send(Event::default().data(p.as_str()))
                    .expect("send");
            }
            drop(tx);
            let got = rt.block_on(reader).expect("join");
            c.push(t.elapsed().as_nanos() as f64 / n as f64);
            assert_eq!(got, n);
        }
        println!(
            "{}",
            serde_json::json!({"chunk_json_ns": median(&a), "chunk_template_ns": median(&b), "channel_hop_ns": median(&c),
                "all_json": a, "all_template": b, "all_channel": c})
        );
        return;
    }
    // LAT_ONLY=sampler: cost of one sampling step over a Qwen-sized vocabulary (151,936 logits; no model needed),
    // greedy and with temperature 0.8 / top-k 40 / top-p 0.95 / repetition penalty 1.1, median of 200 calls each.
    if std::env::var("LAT_ONLY").as_deref() == Ok("sampler") {
        use nexus_runtime::{GenParams, Sampler};
        let vocab = 151_936usize;
        // Deterministic pseudo-logits (no RNG dependency): a smooth hash spread over about -10..10.
        let logits: Vec<f32> = (0..vocab)
            .map(|i| {
                (((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as f32 / 16_777_216.0)
                    * 20.0
                    - 10.0
            })
            .collect();
        let history: Vec<u32> = (0..512u32)
            .map(|i| (i * 2654435761u32) % vocab as u32)
            .collect();
        let mut out = serde_json::Map::new();
        for (name, temp, rp) in [("greedy", 0.0f32, 1.0f32), ("sampled", 0.8, 1.1)] {
            let params = GenParams {
                temperature: temp,
                top_k: 40,
                top_p: 0.95,
                repetition_penalty: rp,
                ..GenParams::default()
            };
            let mut s = Sampler::new(7);
            let mut times = Vec::with_capacity(200);
            let mut ids = Vec::with_capacity(200);
            for _ in 0..200 {
                let t = Instant::now();
                ids.push(s.sample(&logits, &history, &params).expect("sample"));
                times.push(t.elapsed().as_secs_f64() * 1e6);
            }
            out.insert(format!("{name}_us"), serde_json::json!(median(&times)));
            out.insert(
                format!("{name}_ids_fnv1a"),
                serde_json::json!(format!(
                    "{:016x}",
                    ids.iter()
                        .fold(0xcbf2_9ce4_8422_2325u64, |h, &id| (h ^ u64::from(id))
                            .wrapping_mul(0x100_0000_01b3))
                )),
            );
        }
        println!("{}", serde_json::Value::Object(out));
        return;
    }
    // LAT_ONLY=pool: cost of one dispatch of four tiny jobs on the matvec pool (no model needed).
    if std::env::var("LAT_ONLY").as_deref() == Ok("pool") {
        for (inside, gap_us) in [
            (false, 0u64),
            (false, 20),
            (false, 200),
            (true, 0),
            (true, 20),
            (true, 200),
        ] {
            let body = move || {
                let mut total = 0.0;
                let n = 2000;
                for _ in 0..n {
                    if gap_us > 0 {
                        let t = Instant::now();
                        while t.elapsed().as_micros() < gap_us as u128 {
                            std::hint::spin_loop();
                        }
                    }
                    let t = Instant::now();
                    let mut out = [0u64; 4];
                    let items: Vec<&mut u64> = out.iter_mut().collect();
                    nexus_runtime::matvec_pool::run_shards(items, |o| {
                        *o += 1;
                        Ok(())
                    })
                    .expect("pool");
                    total += t.elapsed().as_secs_f64();
                }
                println!(
                    "{}",
                    serde_json::json!({"pool_dispatch_us": total / n as f64 * 1e6, "gap_us": gap_us, "from_worker": inside})
                );
            };
            if inside {
                nexus_runtime::matvec_pool::install_for_lab(body)
            } else {
                body()
            }
        }
        return;
    }
    let path = args.get(1).expect("usage: latency_lab MODEL [REPS]");
    // SECURITY: bounded repeat count (CWE-400).
    let reps: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3)
        .clamp(1, 10);
    // LAT_COLD=1: a cold start. Only the first run after it is cold, so there is one repeat. `cold` in the output says
    // what was measured, not what was asked for: a program that has the model open keeps its pages in memory.
    let mut cold = std::env::var("LAT_COLD").as_deref() == Ok("1");
    let reps = if cold { 1 } else { reps };
    if cold {
        forget_cached_pages(path);
        let us = page_read_us(path);
        cold = us > 20.0;
        eprintln!("[latency_lab] reading 4 KiB of the model takes {us:.1} microseconds, so it comes from {}",
            if cold { "the disk" } else { "memory: close every program that uses the file" });
    }
    let t = Instant::now();
    let engine = NexusEngine::load(path, None).expect("load");
    let load_ms = t.elapsed().as_secs_f64() * 1e3;

    // LAT_ONLY=prefill: one ~1,536-token prefill and the layer profile, for quick A/B splits.
    if std::env::var("LAT_ONLY").as_deref() == Ok("prefill") {
        // SECURITY: bounded prompt length (CWE-400).
        let target = std::env::var("LAT_TOKENS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1536usize)
            .clamp(16, 4096);
        let prompt = prompt_of(&engine, target);
        let (ttft, _, _, n) = run(&engine, &prompt, &greedy(1));
        if let Some(line) = nexus_runtime::engine::layer_profile::report() {
            eprintln!("{line}");
        }
        println!(
            "{}",
            serde_json::json!({"prompt_tokens": n, "ttft_ms": ttft, "cold": cold,
                "reader": engine.ordered_reader_stats()})
        );
        return;
    }

    // LAT_ONLY=decode: greedy decode after one prompt only (64 tokens, median of REPS), for quick A/B runs. LAT_TOKENS
    // sets the length of the prompt (default 16), because attention costs more the longer the context is.
    if std::env::var("LAT_ONLY").as_deref() == Ok("decode") {
        // SECURITY: bounded prompt length (CWE-400).
        let target = std::env::var("LAT_TOKENS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(16usize)
            .clamp(16, 4096);
        let prompt = prompt_of(&engine, target);
        let mut tps = Vec::new();
        let mut ttft = Vec::new();
        let mut ids = Vec::new();
        let mut prompt_tokens = 0;
        for _ in 0..reps {
            let (first, r, i, n) = run(&engine, &prompt, &greedy(64));
            ttft.push(first);
            tps.push(r);
            ids = i;
            prompt_tokens = n;
        }
        let fnv = ids.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &id| {
            (h ^ id as u64).wrapping_mul(0x100_0000_01b3)
        });
        println!(
            "{}",
            serde_json::json!({"decode_short_tok_s": median(&tps), "all": tps, "prompt_tokens": prompt_tokens,
                "ttft_ms": median(&ttft), "ids_fnv1a": format!("{fnv:016x}"), "cold": cold, "load_ms": load_ms,
                "reader": engine.ordered_reader_stats()})
        );
        return;
    }

    // LAT_ONLY=chat (LC-40): a 5-turn chat as the desktop sends it (the whole history every turn) after a long
    // system prompt (about 1,000 tokens); 32 greedy tokens per answer, answers fed back as assistant turns. Prints
    // the time to first token of every turn and the prefix-cache counters. Compare NEXUS_PREFIX_CACHE=0 with =8.
    if std::env::var("LAT_ONLY").as_deref() == Ok("chat") {
        use nexus_runtime::ChatMessageInput;
        let msg = |role: &str, content: String| ChatMessageInput {
            role: role.to_string(),
            content,
        };
        let system = "You are a careful assistant for a small software team. ".repeat(10)
            + &"Rules: answer briefly, cite the file you used, never invent APIs, prefer the standard library, and \
               say when you are unsure. "
                .repeat(25);
        let mut messages = vec![msg("system", system)];
        let questions = [
            "What is a mutex?",
            "And a semaphore?",
            "When would I pick one over the other?",
            "Give a one-line Rust example.",
            "Summarise in five words.",
        ];
        let mut ttft = Vec::new();
        let mut fnv = 0xcbf2_9ce4_8422_2325u64;
        for q in questions {
            messages.push(msg("user", q.to_string()));
            let r = engine
                .generate_chat(&messages, &greedy(32), |_, _| true)
                .expect("chat");
            ttft.push((r.ttft_ms * 10.0).round() / 10.0);
            for &id in &r.token_ids {
                fnv = (fnv ^ id as u64).wrapping_mul(0x100_0000_01b3);
            }
            messages.push(msg("assistant", r.text.clone()));
        }
        let st = engine.prefix_cache_stats();
        println!(
            "{}",
            serde_json::json!({"ttft_ms": ttft, "ttft_total_ms": ttft.iter().sum::<f64>(),
            "hits": st.hits, "misses": st.misses, "reused_tokens": st.reused_tokens, "ids_fnv1a": format!("{fnv:016x}")})
        );
        return;
    }

    // LAT_ONLY=served: N concurrent greedy requests (LAT_SESSIONS, default 4; 64 tokens each) through the batching
    // scheduler with a reading caller per request (`generate_ids_injectable`), median wall-clock tok/s of REPS.
    if std::env::var("LAT_ONLY").as_deref() == Ok("served") {
        let sessions = std::env::var("LAT_SESSIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 16);
        let engine = std::sync::Arc::new(engine);
        engine
            .enable_batching(nexus_runtime::serving::BatchingConfig {
                enabled: true,
                max_running: sessions,
                ..nexus_runtime::serving::BatchingConfig::default()
            })
            .expect("batching");
        let short = engine
            .prompt_token_ids(&prompt_of(&engine, 16))
            .expect("tokenize");
        let mut tps = Vec::new();
        let mut fnv = 0u64;
        for _ in 0..reps {
            let t = Instant::now();
            let handles: Vec<_> = (0..sessions)
                .map(|_| {
                    let e = std::sync::Arc::clone(&engine);
                    let p = short.clone();
                    std::thread::spawn(move || {
                        let inj = e.new_injector();
                        e.generate_ids_injectable(p, &greedy(64), &inj, |_, _| true)
                            .expect("served")
                            .token_ids
                    })
                })
                .collect();
            let mut total = 0usize;
            for h in handles {
                let ids = h.join().expect("join");
                total += ids.len();
                fnv = ids.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &id| {
                    (h ^ id as u64).wrapping_mul(0x100_0000_01b3)
                });
            }
            tps.push(total as f64 / t.elapsed().as_secs_f64());
        }
        println!(
            "{}",
            serde_json::json!({"sessions": sessions, "served_tok_s": median(&tps), "all": tps, "ids_fnv1a": format!("{fnv:016x}")})
        );
        return;
    }

    // Tokenizer on a ~24 KB text.
    let long_text: String = PARA.repeat(80);
    let mut tok_ms = Vec::new();
    let mut n_tok = 0;
    let mut ids_fnv = 0u64;
    for _ in 0..reps {
        let t = Instant::now();
        let ids = engine.prompt_token_ids(&long_text).expect("tokenize");
        tok_ms.push(t.elapsed().as_secs_f64() * 1e3);
        n_tok = ids.len();
        // FNV-1a over the ids: lets two builds prove they tokenize identically without printing the ids.
        ids_fnv = ids.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &id| {
            (h ^ id as u64).wrapping_mul(0x100_0000_01b3)
        });
    }

    // Prefill at three lengths.
    let mut prefill = Vec::new();
    for target in [64usize, 512, 1536] {
        let prompt = prompt_of(&engine, target);
        let mut ttfts = Vec::new();
        let mut n = 0;
        for _ in 0..reps {
            let (ttft, _, _, pt) = run(&engine, &prompt, &greedy(1));
            ttfts.push(ttft);
            n = pt;
        }
        prefill
            .push(serde_json::json!({"prompt_tokens": n, "ttft_ms": median(&ttfts), "all": ttfts}));
    }

    // Greedy decode, short and long context.
    let short = prompt_of(&engine, 16);
    let long = prompt_of(&engine, 1536);
    let mut rows = Vec::new();
    for (name, prompt, max) in [
        ("decode_short", &short, 64usize),
        ("decode_long", &long, 32usize),
    ] {
        let mut tps = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..reps {
            let (_, r, i, _) = run(&engine, prompt, &greedy(max));
            tps.push(r);
            ids = i;
        }
        rows.push(serde_json::json!({"row": name, "tok_s": median(&tps), "all": tps, "generated": ids.len(), "token_ids": ids}));
    }

    // Sampled decode (temperature > 0 puts the full sampler on the hot path).
    let sp = GenParams {
        temperature: 0.8,
        ..greedy(64)
    };
    let mut tps = Vec::new();
    let mut ids = Vec::new();
    for _ in 0..reps {
        let (_, r, i, _) = run(&engine, &short, &sp);
        tps.push(r);
        ids = i;
    }
    rows.push(serde_json::json!({"row": "sampled", "tok_s": median(&tps), "all": tps, "generated": ids.len(), "token_ids": ids}));

    let name = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let report = serde_json::json!({
        "model": name,
        "reps": reps,
        "load_ms": load_ms,
        "tokenize": {"chars": long_text.len(), "tokens": n_tok, "ids_fnv1a": format!("{ids_fnv:016x}"), "ms": median(&tok_ms), "all": tok_ms},
        "prefill": prefill,
        "decode": rows,
    });
    if let Some(line) = nexus_runtime::engine::layer_profile::report() {
        eprintln!("{line}");
    }
    println!("{}", serde_json::to_string(&report).expect("json"));
}
