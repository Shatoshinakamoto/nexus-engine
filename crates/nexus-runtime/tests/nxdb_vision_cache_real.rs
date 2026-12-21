// =============================================================================
// File: crates/nexus-runtime/tests/nxdb_vision_cache_real.rs
// Scope: NXDB-42 (nexus-database plan: vision inputs; "same answers as the runtime without NXDB on a vision set; a
//        second question about the same image skips the encoder (time measured); image lookup recall measured").
// Purpose: On a real vision GGUF pair (model + `mmproj*.gguf`):
//            - a vision set of 8 generated pictures x 2 questions is answered by (a) the GGUF pair with no NXDB and
//              (b) the model's NXDB folder with the NXDB encoder cache attached; every answer must be the same;
//            - (b) runs as two engines over one cache folder (a restart in between): the second question about each
//              picture is served from the cache (hits counted, encoder time vs cache time measured);
//            - a corrupted cache entry is detected (counted) and re-encoded, the answer unchanged;
//            - image lookup: mean-pooled real image tokens go into nxdb's `EmbeddingIndex`; each picture with
//              pixel noise added must find itself (recall@1, f32 and int8).
//          Prints one JSON line. Skipped when `NEXUS_REAL_VISION_GGUF` is not set.
// Inputs: `NEXUS_REAL_VISION_GGUF` (read-only). Pictures are generated here (no external file).
// Security controls exercised: CWE-345 / NIST SI-7 (chunk-verified cache reads; a bad entry is a miss), encoder id
//          bound to the vision weights (no cross-model hit), CWE-459 (scratch removed).
// Dependencies: nexus_runtime, nexus_ollama, nexus_nxdb (existing).
// =============================================================================

use nexus_ollama::{open_direct, DirectLoadOptions};
use nexus_runtime::image_codec::Rgb;
use nexus_runtime::{ChatMessageInput, GenParams, NexusEngine};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Picture `i` (0..8): a coloured shape on a coloured background, 224x224, deterministic.
fn picture(i: usize, noise: u8) -> Rgb {
    let colours: [[u8; 3]; 6] = [
        [220, 30, 30],
        [30, 200, 60],
        [40, 60, 210],
        [230, 210, 40],
        [250, 250, 250],
        [20, 20, 20],
    ];
    let fg = colours[i % colours.len()];
    let bg = colours[(i + 2 + i / 6) % colours.len()];
    let (w, h) = (224u32, 224u32);
    let mut pixels = Vec::with_capacity((w * h * 3) as usize);
    let mut seed = 0x9e37_79b9u32 ^ i as u32;
    for y in 0..h {
        for x in 0..w {
            let (cx, cy) = (x as i32 - 112, y as i32 - 112);
            let inside = match i % 4 {
                0 => cx.abs() < 60 && cy.abs() < 60,
                1 => cx * cx + cy * cy < 70 * 70,
                2 => cy.abs() < 20,
                _ => cx.abs() < 20,
            };
            let px = if inside { fg } else { bg };
            for c in px {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let n = if noise == 0 {
                    0
                } else {
                    (seed >> 24) as u8 % (2 * noise)
                };
                pixels.push(c.saturating_add(n).saturating_sub(noise));
            }
        }
    }
    Rgb {
        width: w,
        height: h,
        pixels,
    }
}

const QUESTIONS: [&str; 2] = [
    "Describe this image briefly.",
    "What is the main colour in this picture?",
];

fn answer(engine: &NexusEngine, pic: &Rgb, q: &str) -> String {
    let msgs = vec![ChatMessageInput {
        role: "user".into(),
        content: q.into(),
    }];
    let params = GenParams {
        max_tokens: 16,
        temperature: 0.0,
        ..GenParams::default()
    };
    engine
        .generate_chat_images(&msgs, &[(0, pic.clone())], &params, |_, _| true)
        .unwrap()
        .text
}

fn engine_from(path: &Path, opts: &DirectLoadOptions) -> NexusEngine {
    let f = nexus_runtime::direct_load::open_nxdb_model(path, opts).expect("NXDB folder");
    NexusEngine::from_direct_file(f, None).expect("engine")
}

#[test]
fn vision_answers_match_and_the_encoder_runs_once_per_picture() {
    let Ok(src) = std::env::var("NEXUS_REAL_VISION_GGUF") else {
        eprintln!("skipped: NEXUS_REAL_VISION_GGUF not set");
        return;
    };
    let src = PathBuf::from(src);
    let s = Scratch(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("nxdb42_{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&s.0);
    std::fs::create_dir_all(&s.0).unwrap();
    let folder = s.0.join("vlm.nxdbm");
    nexus_runtime::convert_repack::import_gguf_as_nxdb(&src, &folder, &s.0.join("staged")).unwrap();
    let opts = DirectLoadOptions {
        verify_digest: true,
        ..DirectLoadOptions::default()
    };
    let pics: Vec<Rgb> = (0..8).map(|i| picture(i, 0)).collect();

    // (a) The runtime without NXDB: the GGUF pair, no cache.
    let plain = NexusEngine::from_direct_file(open_direct(&src, &opts).unwrap(), None).unwrap();
    plain.set_reuse_caches(false);
    let want: Vec<[String; 2]> = pics
        .iter()
        .map(|p| {
            [
                answer(&plain, p, QUESTIONS[0]),
                answer(&plain, p, QUESTIONS[1]),
            ]
        })
        .collect();
    // Encoder time without any cache (each picture once, after a warm-up).
    let _ = plain.encode_image(&pics[0]).unwrap();
    let t = Instant::now();
    for p in &pics {
        let _ = plain.encode_image(p).unwrap();
    }
    let encode_ms = t.elapsed().as_secs_f64() * 1000.0 / pics.len() as f64;
    drop(plain);

    // (b) The NXDB folder with the NXDB encoder cache; first engine answers question 1 (misses, stores).
    let cache_dir = s.0.join("encoder-cache");
    let first = engine_from(&folder, &opts);
    first.set_reuse_caches(false);
    first
        .attach_nxdb_encoder_cache(&cache_dir, 1 << 30)
        .unwrap();
    for (i, p) in pics.iter().enumerate() {
        assert_eq!(
            answer(&first, p, QUESTIONS[0]),
            want[i][0],
            "picture {i}, question 1"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the cache folder is owner-only");
    }
    let c1 = first.nxdb_encoder_cache_stats().unwrap();
    assert_eq!(
        (c1.hits, c1.puts),
        (0, 8),
        "first run encodes and stores each picture once: {c1:?}"
    );
    drop(first);

    // A restart: a new engine over the same cache folder answers question 2 without running the encoder.
    let second = engine_from(&folder, &opts);
    second.set_reuse_caches(false);
    second
        .attach_nxdb_encoder_cache(&cache_dir, 1 << 30)
        .unwrap();
    for (i, p) in pics.iter().enumerate() {
        assert_eq!(
            answer(&second, p, QUESTIONS[1]),
            want[i][1],
            "picture {i}, question 2"
        );
    }
    let c2 = second.nxdb_encoder_cache_stats().unwrap();
    assert_eq!(
        (c2.hits, c2.puts),
        (8, 0),
        "every second question is a cache hit: {c2:?}"
    );
    let t = Instant::now();
    for p in &pics {
        let _ = second.encode_image(p).unwrap();
    }
    let hit_ms = t.elapsed().as_secs_f64() * 1000.0 / pics.len() as f64;

    // A corrupted entry is a miss: the picture is re-encoded and the answer does not change.
    let mut files: Vec<PathBuf> = walk(&cache_dir)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "nxdbp"))
        .collect();
    files.sort();
    let mut corrupted = 0;
    for f in &files {
        let mut b = std::fs::read(f).unwrap();
        if b.len() > 4096 + 64 {
            // The middle of the file lies inside the token data segment (about 147 KB per picture).
            let mid = b.len() / 2;
            b[mid] ^= 0x55;
            std::fs::write(f, &b).unwrap();
            corrupted += 1;
        }
    }
    let third = engine_from(&folder, &opts);
    third.set_reuse_caches(false);
    third
        .attach_nxdb_encoder_cache(&cache_dir, 1 << 30)
        .unwrap();
    assert_eq!(
        answer(&third, &pics[0], QUESTIONS[0]),
        want[0][0],
        "answer after a corrupted entry"
    );
    // Look up every other damaged picture too, so `corrupt` counts each damaged entry (PC-NXDB-42-2 showed
    // corrupt 1 for 8 damaged files: only pics[0] was looked up before).
    for p in &pics[1..] {
        let _ = third.encode_image(p).unwrap();
    }
    let c3 = third.nxdb_encoder_cache_stats().unwrap();
    // SECURITY: a damaged entry is never served and every one is detected (NIST SI-7).
    assert_eq!(c3.hits, 0, "a corrupted entry is never served: {c3:?}");
    assert_eq!(
        c3.corrupt as usize, corrupted,
        "every damaged entry is counted: {c3:?}"
    );

    // Image lookup by real embeddings: mean-pooled tokens; noisy copies must find their picture.
    let pool = |e: &NexusEngine, p: &Rgb| -> Vec<f32> {
        let t = e.encode_image(p).unwrap();
        let mut m = vec![0f32; t[0].len()];
        for r in &t {
            for (a, b) in m.iter_mut().zip(r) {
                *a += b;
            }
        }
        m
    };
    let mut recall = serde_json::Map::new();
    for (name, prec) in [
        ("f32", nexus_nxdb::vision::Precision::F32),
        ("int8", nexus_nxdb::vision::Precision::Int8),
    ] {
        let mut idx = None;
        for (i, p) in pics.iter().enumerate() {
            let v = pool(&second, p);
            let ix = idx.get_or_insert_with(|| {
                nexus_nxdb::vision::EmbeddingIndex::new(v.len(), prec).unwrap()
            });
            ix.add(&format!("{i:064x}"), &v).unwrap();
        }
        let ix = idx.unwrap();
        let mut found = 0;
        for i in 0..pics.len() {
            let q = pool(&second, &picture(i, 12));
            let top = ix.top_k(&q, 1).unwrap();
            found += usize::from(top[0].0 == format!("{i:064x}"));
        }
        recall.insert(
            name.into(),
            serde_json::json!(format!("{found}/{}", pics.len())),
        );
        assert!(
            found >= pics.len() - 1,
            "{name}: recall@1 {found}/{}",
            pics.len()
        );
    }

    println!(
        "{}",
        serde_json::json!({
            "model": src.file_name().unwrap().to_string_lossy(),
            "pictures": pics.len(),
            "questions": pics.len() * 2,
            "answers_identical_to_runtime_without_nxdb": true,
            "first_run": {"hits": c1.hits, "puts": c1.puts},
            "after_restart": {"hits": c2.hits, "puts": c2.puts},
            "encoder_ms_per_picture": (encode_ms * 10.0).round() / 10.0,
            "cache_hit_ms_per_picture": (hit_ms * 10.0).round() / 10.0,
            "corrupted_entries": corrupted,
            "after_corruption": {"hits": c3.hits, "corrupt": c3.corrupt},
            "image_lookup_recall_at_1_noise12": recall,
        })
    );
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
